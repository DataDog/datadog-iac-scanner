/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package tfeval

import (
	"context"
	"strings"

	tfaddress "github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/address"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
)

const (
	ScopedTypeModule   = "terraform.module"
	ScopedTypeVariable = "terraform.variable"
	ScopedTypeOutput   = "terraform.output"
)

// ScopedDeclaration represents a non-resource Terraform declaration block
// (`module`, `variable`, or `output`) projected into `input.resources` under
// `terraform.module`, `terraform.variable`, or `terraform.output`.
type ScopedDeclaration struct {
	Type          string
	ID            string
	Name          string
	Kind          string
	ModuleAddress string
	CallChain     []CallSite
	DefinedIn     string
	DefLine       int
	Body          *hclsyntax.Body
	Scope         *ModuleScope
	Attrs         map[string]any
	Unknowns      map[string]any
	Conditional   bool
	Refs          TypedEdgeMap
	InferredRefs  TypedEdgeMap
}

// ScopedDeclarations returns all `module`, `variable`, and `output` blocks
// declared in the root module and in every evaluated child module scope
// (including child modules that contain zero resources), using canonical
// Terraform addresses and preserving caller chains.
func (e *Evaluator) ScopedDeclarations(ctx context.Context, resources []ResolvedResource) []ScopedDeclaration {
	if e == nil {
		return nil
	}
	type scopeEntry struct {
		scope *ModuleScope
		chain []CallSite
	}
	scopes := make(map[string]scopeEntry)
	var scopeOrder []string
	var addScope func(modAddr string, sc *ModuleScope, chain []CallSite)
	addScope = func(modAddr string, sc *ModuleScope, chain []CallSite) {
		if sc == nil || ctx.Err() != nil {
			return
		}
		if _, exists := scopes[modAddr]; exists {
			return
		}
		scopes[modAddr] = scopeEntry{scope: sc, chain: chain}
		scopeOrder = append(scopeOrder, modAddr)
		for i := range sc.childCalls {
			cc := &sc.childCalls[i]
			childAddr := (moduleInstance{key: cc.callSite.InstanceKey}).address(modAddr, cc.callSite.ModuleName)
			nextChain := make([]CallSite, len(chain)+1)
			copy(nextChain, chain)
			nextChain[len(chain)] = cc.callSite
			addScope(childAddr, cc.scope, nextChain)
		}
	}
	addScope("", e.lastRootScope, nil)
	for i := range resources {
		addScope(resources[i].ModuleAddress, resources[i].Scope, resources[i].CallChain)
	}

	seen := make(map[string]bool)
	var out []ScopedDeclaration
	for _, modAddr := range scopeOrder {
		if ctx.Err() != nil {
			break
		}
		entry := scopes[modAddr]
		for _, body := range entry.scope.Bodies {
			if body == nil {
				continue
			}
			for _, blk := range body.Blocks {
				decl, ok := projectDeclarationBlock(modAddr, entry.chain, entry.scope, blk)
				if !ok || seen[decl.ID] {
					continue
				}
				seen[decl.ID] = true
				out = append(out, decl)
			}
		}
	}
	return out
}

func projectDeclarationBlock(modAddr string, chain []CallSite, sc *ModuleScope, blk *hclsyntax.Block) (ScopedDeclaration, bool) {
	if blk == nil || blk.Body == nil || len(blk.Labels) != 1 {
		return ScopedDeclaration{}, false
	}
	var scopedType, kind string
	switch blk.Type {
	case tfaddress.KindModule:
		scopedType, kind = ScopedTypeModule, tfaddress.KindModule
	case tfaddress.KindVariable:
		scopedType, kind = ScopedTypeVariable, tfaddress.KindVariable
	case tfaddress.KindOutput:
		scopedType, kind = ScopedTypeOutput, tfaddress.KindOutput
	default:
		return ScopedDeclaration{}, false
	}
	name := blk.Labels[0]
	id := tfaddress.Instance(modAddr, tfaddress.Block{Kind: kind, Name: name}, "")
	attrs, unknowns := evalDeclarationAttrs(kind, blk.Body, sc)
	conditional := HasUnknownCardinality(&ResolvedResource{CallChain: chain}) ||
		(kind == tfaddress.KindModule && (unknowns[metaArgCount] != nil || unknowns[metaArgForEach] != nil))
	return ScopedDeclaration{
		Type:          scopedType,
		ID:            id,
		Name:          name,
		Kind:          kind,
		ModuleAddress: modAddr,
		CallChain:     chain,
		DefinedIn:     blk.DefRange().Filename,
		DefLine:       blk.DefRange().Start.Line,
		Body:          blk.Body,
		Scope:         sc,
		Attrs:         attrs,
		Unknowns:      nilIfEmptyMap(unknowns),
		Conditional:   conditional,
	}, true
}

func evalDeclarationAttrs(kind string, body *hclsyntax.Body, sc *ModuleScope) (attrs, unknowns map[string]any) {
	attrs = make(map[string]any, len(body.Attributes))
	unknowns = make(map[string]any)
	var evalCtx *hcl.EvalContext
	if sc != nil {
		evalCtx = sc.evalCtx
	}
	for attrName, attr := range body.Attributes {
		if kind == tfaddress.KindVariable && attrName == scopedAttrType {
			if raw, ok := extractAttrRawSource(attr, sc); ok {
				attrs[scopedAttrType] = raw
			}
			continue
		}
		val, unk, hasVal := evalExprPartialScoped(attr.Expr, evalCtx)
		if hasVal && val != nil {
			attrs[attrName] = val
		}
		if unk != nil {
			unknowns[attrName] = unk
		}
	}
	return attrs, unknowns
}

func extractAttrRawSource(attr *hclsyntax.Attribute, sc *ModuleScope) (string, bool) {
	if attr == nil || sc == nil || sc.sources == nil {
		return "", false
	}
	rng := attr.Expr.Range()
	src := sc.sources[rng.Filename]
	if len(src) == 0 || rng.Start.Byte < 0 || rng.End.Byte > len(src) || rng.Start.Byte >= rng.End.Byte {
		return "", false
	}
	return strings.Trim(strings.TrimSpace(string(src[rng.Start.Byte:rng.End.Byte])), "\""), true
}

// AttachScopedDeclRefs traces forward reference edges from `terraform.output`
// (`value`) and `terraform.module` (input arguments) blocks to evaluated
// resources, populating each declaration's Refs/InferredRefs and updating the
// reverse adjacency maps on graph so rules querying `dd.linking(res,
// "terraform.output", ["value"])` or `dd.linking(res, "terraform.module", [arg])`
// work uniformly in O(1).
func AttachScopedDeclRefs(
	ctx context.Context,
	resIDs []string,
	resources []ResolvedResource,
	decls []ScopedDeclaration,
	graph *ScopedEdgeGraph,
) {
	if len(decls) == 0 || len(resources) == 0 || graph == nil {
		return
	}
	idx := newRootRefIndex(resources, resIDs)
	idxByID := make(map[string]int, len(resIDs))
	for i, id := range resIDs {
		idxByID[id] = i
	}
	for i := range decls {
		if ctx.Err() != nil {
			return
		}
		d := &decls[i]
		if d.Body == nil || (d.Type != ScopedTypeOutput && d.Type != ScopedTypeModule) {
			continue
		}
		if d.Type == ScopedTypeModule && isDeclModuleDisabled(d) {
			continue
		}
		var evalCtx *hcl.EvalContext
		if d.Scope != nil {
			evalCtx = d.Scope.evalCtx
		}
		isJSON := strings.HasSuffix(strings.ToLower(d.DefinedIn), ".json")
		traceBodyRefs(idx, d.ModuleAddress, d.Body, nil, "", evalCtx, d.Type, isJSON, &d.Refs, &d.InferredRefs, &graph.Incomplete)
		reverseRefs := graph.ReferencedByIndex
		if d.Conditional {
			reverseRefs = graph.InferredReferencedByIndex
			graph.Incomplete.MarkType(d.Type)
		}
		invertSingleForwardMap(d.ID, d.Type, d.Refs, idxByID, reverseRefs)
		invertSingleForwardMap(d.ID, d.Type, d.InferredRefs, idxByID, graph.InferredReferencedByIndex)
	}
}

func isDeclModuleDisabled(d *ScopedDeclaration) bool {
	if d == nil || d.Attrs == nil {
		return false
	}
	if cnt, ok := d.Attrs[metaArgCount]; ok {
		switch n := cnt.(type) {
		case int64:
			return n == 0
		case float64:
			return n == 0
		}
	}
	if fe, ok := d.Attrs[metaArgForEach]; ok {
		switch col := fe.(type) {
		case []any:
			return len(col) == 0
		case map[string]any:
			return len(col) == 0
		}
	}
	return false
}

func invertSingleForwardMap(
	srcID, srcType string,
	fwd TypedEdgeMap,
	idxByID map[string]int,
	reverse []TypedEdgeMap,
) {
	for _, byAttr := range fwd {
		for attrPath, targetIDs := range byAttr {
			for _, targetID := range targetIDs {
				if targetIdx, ok := idxByID[targetID]; ok {
					AddTypedEdge(&reverse[targetIdx], srcType, attrPath, srcID)
				}
			}
		}
	}
}

// StandaloneJSONConfig is the evaluation of one standalone JSON config file.
type StandaloneJSONConfig struct {
	Resources []ResolvedResource
	Decls     []ScopedDeclaration
	// ScopeComplete is false when part of the configuration could not be
	// evaluated, such as a module call whose source cannot be read.
	ScopeComplete bool
}

// EvaluateStandaloneJSONConfig evaluates a single CDKTF/Terraform JSON config
// file (whose filename may be plain `.json` rather than `.tf.json`) into
// resolved resources and declarations for scoped evaluation.
func EvaluateStandaloneJSONConfig(ctx context.Context, filename string, src []byte) (StandaloneJSONConfig, bool) {
	if _, ok := parseJSONAsHCLBody(src, filename); !ok {
		return StandaloneJSONConfig{}, false
	}
	mem := vfs.NewMemFS(map[string][]byte{"cdktf.tf.json": src})
	e := NewWithFS(mem)
	resources, _, _, err := e.EvaluateModule(ctx, ".", nil)
	if err != nil {
		return StandaloneJSONConfig{}, false
	}
	decls := e.ScopedDeclarations(ctx, resources)
	for i := range resources {
		resources[i].DefinedIn = filename
	}
	for i := range decls {
		decls[i].DefinedIn = filename
	}
	return StandaloneJSONConfig{Resources: resources, Decls: decls, ScopeComplete: e.ScopeComplete()}, true
}
