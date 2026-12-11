/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package tfengine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/DataDog/datadog-iac-scanner/pkg/engine"
	"github.com/DataDog/datadog-iac-scanner/pkg/logger"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	tfaddress "github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/address"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/registry"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/tfeval"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/planmap"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	tfjson "github.com/hashicorp/terraform-json"
	"github.com/zclconf/go-cty/cty"
)

// planHCLRoots holds, for one scan, the edges of the HCL roots its plans are
// made from, by root directory and plan variables: each is evaluated when a
// plan first needs it, at most once, whichever of the scan's services runs
// first. Without an address registry (see Orchestrator.SetAddressRegistry), it
// also registers the blocks of the roots the scan's HCL evaluation reaches,
// which plans are then resolved against.
type planHCLRoots struct {
	mu       sync.Mutex
	entries  map[string]*hclRootEntry // planHCLRootKey -> the root's edges
	registry *registry.AddressRegistry
	mapper   *planmap.Mapper
}

type hclRootEntry struct {
	evaluate sync.Once
	edges    *hclRootEdges // nil when the root cannot be built on
}

// hclRootEdges are the edges of an HCL root, as its evaluation traced them,
// and the addresses its configuration declares.
type hclRootEdges struct {
	resources map[string]hclResourceEdges // resource ID -> its forward edges
	openRefs  map[string]bool             // the root's incomplete.refs
	// declared holds the root module's resource, data source and module call
	// addresses ("aws_s3_bucket.logs", "data.aws_ami.a", "module.vpc").
	declared map[string]bool
	// unexpanded holds the IDs of the resources the HCL evaluation could not
	// expand because their own count or for_each is unknown: one ID, without
	// an instance key, stands for every instance of the block.
	unexpanded map[string]bool
}

type hclResourceEdges struct {
	resType        string
	refs, inferred tfeval.TypedEdgeMap
	// plainRefs maps an attribute written as a plain reference to an
	// unexpanded block (aws_network_acl.database[0].id) to that block's ID and
	// the static instance key the reference names ("" when it names none or a
	// dynamic one). The HCL evaluation can only make such a link possible, as
	// it does not know the block's instances; the plan does.
	plainRefs map[string]map[string]string
}

// planHCLRootKey identifies the evaluation of the root in dir with the plan
// variables whose digest is varsDigest.
func planHCLRootKey(dir, varsDigest string) string {
	return dir + "\x00" + varsDigest
}

// load returns the edges of the evaluation key names, evaluating them with
// evaluate the first time; concurrent loads of one key wait for that
// evaluation.
func (r *planHCLRoots) load(key string, evaluate func() *hclRootEdges) *hclRootEdges {
	r.mu.Lock()
	if r.entries == nil {
		r.entries = make(map[string]*hclRootEntry)
	}
	e := r.entries[key]
	if e == nil {
		e = &hclRootEntry{}
		r.entries[key] = e
	}
	r.mu.Unlock()
	e.evaluate.Do(func() { e.edges = evaluate() })
	return e.edges
}

// registersPlanRoots reports whether the HCL evaluation registers the roots
// it evaluates for plans to resolve against: without an address registry,
// when files hold a plan.
func (o *Orchestrator) registersPlanRoots(files model.FileMetadatas) bool {
	if o.addressRegistry != nil {
		return false
	}
	for _, f := range files {
		if f != nil && f.Kind == model.KindTerraformPlan && f.OriginalData != "" {
			return true
		}
	}
	return false
}

// registerPlanRoot registers the resource, data, module and variable blocks
// of the root the HCL evaluation evaluated into resources and decls, and of
// the modules it calls, each at its own file as the Terraform parser registers
// them for the plan finding mapper. A plan made from a module some root calls
// then matches that module's directory rather than the next best root.
func (o *Orchestrator) registerPlanRoot(
	ctx context.Context,
	repoPath string,
	rootBlocks []*hclsyntax.Block,
	resources []tfeval.ResolvedResource,
	decls []tfeval.ScopedDeclaration,
) {
	for _, b := range rootBlocks {
		if b != nil && len(b.Labels) >= 2 && (b.Type == tfaddress.KindResource || b.Type == tfaddress.KindData) {
			rng := b.DefRange()
			o.hclRoots.register(ctx, repoPath, tfaddress.Block{Kind: b.Type, Type: b.Labels[0], Name: b.Labels[1]},
				rng.Filename, rng.Start.Line, rng.Start.Column, b.Body)
		}
	}
	for i := range resources {
		if res := &resources[i]; res.ModuleAddress != "" {
			o.hclRoots.registerModuleResource(ctx, repoPath, res)
		}
	}
	for i := range decls {
		if d := &decls[i]; d.Kind == tfaddress.KindModule || d.Kind == tfaddress.KindVariable {
			o.hclRoots.register(ctx, repoPath, tfaddress.Block{Kind: d.Kind, Name: d.Name}, d.DefinedIn, d.DefLine, 0, d.Body)
		}
	}
}

// newHCLRootEdges copies the forward edges of resources and decls, the
// incomplete.refs of graph and the root module's declared addresses (from
// rootBlocks and decls). It returns nil, so plans of the root stay plan-only,
// when the root cannot tell its resources apart or misses some of them:
// duplicate IDs, duplicate declarations or configuration that failed to
// parse. A module call the scan cannot read is no reason: the HCL evaluation
// leaves the references into it open, and the merge keeps the plan's edges
// for open references.
func newHCLRootEdges(
	rootBlocks []*hclsyntax.Block,
	resources []tfeval.ResolvedResource,
	decls []tfeval.ScopedDeclaration,
	graph *terraformScopedGraph,
	parseComplete bool,
) *hclRootEdges {
	if graph.hasDupIDs || !uniqueRootDeclarations(rootBlocks) || !parseComplete {
		return nil
	}
	edges := &hclRootEdges{
		resources:  make(map[string]hclResourceEdges, len(resources)+len(decls)),
		openRefs:   maps.Clone(graph.edges.Incomplete.Refs),
		declared:   make(map[string]bool, len(rootBlocks)),
		unexpanded: unexpandedIDs(resources, graph.resIDs),
	}
	for _, b := range rootBlocks {
		if b != nil && len(b.Labels) >= 2 {
			edges.declared[tfaddress.Addr(tfaddress.Block{Kind: b.Type, Type: b.Labels[0], Name: b.Labels[1]})] = true
		}
	}
	add := func(id, resType string, refs, inferred tfeval.TypedEdgeMap) {
		if len(refs) > 0 || len(inferred) > 0 {
			edges.resources[id] = hclResourceEdges{resType: resType, refs: cloneTypedEdges(refs), inferred: cloneTypedEdges(inferred)}
		}
	}
	for i := range resources {
		id := graph.resIDs[i]
		add(id, tfeval.ScopedResourceType(&resources[i]), graph.edges.RefsByIndex[i], graph.edges.InferredRefsByIndex[i])
		if e, ok := edges.resources[id]; ok {
			e.plainRefs = plainUnexpandedRefs(id, resources[i].Body, edges.unexpanded, e.refs, e.inferred)
			edges.resources[id] = e
		}
	}
	for i := range decls {
		d := &decls[i]
		if d.Kind == tfaddress.KindModule && d.ModuleAddress == "" {
			edges.declared[tfaddress.Addr(tfaddress.Block{Kind: tfaddress.KindModule, Name: d.Name})] = true
		}
		add(d.ID, d.Type, d.Refs, d.InferredRefs)
	}
	return edges
}

// unexpandedIDs returns the IDs, parallel to resources, of the resources that
// stand for every instance of their block (see unexpandedInstance).
func unexpandedIDs(resources []tfeval.ResolvedResource, ids []string) map[string]bool {
	out := make(map[string]bool)
	for i := range resources {
		if unexpandedInstance(&resources[i]) {
			out[ids[i]] = true
		}
	}
	return out
}

// unexpandedInstance reports whether r stands for every instance of its block
// because its own count or for_each is unknown, the modules calling it being
// expanded.
func unexpandedInstance(r *tfeval.ResolvedResource) bool {
	if r.InstanceKey == cty.NilVal || r.InstanceKey.IsKnown() {
		return false
	}
	for i := range r.CallChain {
		if key := r.CallChain[i].InstanceKey; key != cty.NilVal && !key.IsKnown() {
			return false
		}
	}
	return true
}

// plainUnexpandedRefs returns, for the top-level attributes of the resource id
// declared by body that link to an unexpanded target, the target and the
// static instance key the attribute names, when the attribute is written as a
// plain reference to that target's block (see hclResourceEdges.plainRefs).
func plainUnexpandedRefs(
	id string, body *hclsyntax.Body, unexpanded map[string]bool, edges ...tfeval.TypedEdgeMap,
) map[string]map[string]string {
	if body == nil || len(unexpanded) == 0 {
		return nil
	}
	modulePath, _ := planmap.SplitModulePath(tfaddress.Config(id))
	var out map[string]map[string]string
	for _, m := range edges {
		for _, byAttr := range m {
			for attr, targets := range byAttr {
				expr, ok := body.Attributes[attr]
				if !ok {
					continue
				}
				for _, t := range targets {
					targetModule, local := planmap.SplitModulePath(t)
					if !unexpanded[t] || targetModule != modulePath {
						continue
					}
					if key, plain := plainBlockReference(expr.Expr, local); plain {
						if out == nil {
							out = make(map[string]map[string]string)
						}
						if out[attr] == nil {
							out[attr] = make(map[string]string)
						}
						out[attr][t] = key
					}
				}
			}
		}
	}
	return out
}

// plainBlockReference reports whether expr is a reference to the block at the
// address block ("aws_network_acl.database", "data.aws_ami.a") and nothing
// else, possibly in parentheses or as the only element of a list, and returns
// the static instance key it names ("[0]"), "" when it names none or a
// dynamic one.
func plainBlockReference(expr hclsyntax.Expression, block string) (key string, plain bool) {
	switch e := expr.(type) {
	case *hclsyntax.ParenthesesExpr:
		return plainBlockReference(e.Expression, block)
	case *hclsyntax.TupleConsExpr:
		if len(e.Exprs) == 1 {
			return plainBlockReference(e.Exprs[0], block)
		}
	case *hclsyntax.ScopeTraversalExpr:
		return traversalBlockKey(e.Traversal, block)
	case *hclsyntax.RelativeTraversalExpr:
		if index, ok := e.Source.(*hclsyntax.IndexExpr); ok && attributesOnly(e.Traversal) {
			if collection, ok := index.Collection.(*hclsyntax.ScopeTraversalExpr); ok {
				if key, plain := traversalBlockKey(collection.Traversal, block); plain && key == "" {
					return "", true
				}
			}
		}
	case *hclsyntax.IndexExpr:
		if collection, ok := e.Collection.(*hclsyntax.ScopeTraversalExpr); ok {
			if key, plain := traversalBlockKey(collection.Traversal, block); plain && key == "" {
				return "", true
			}
		}
	}
	return "", false
}

// traversalBlockKey reports whether trav starts with the block address block
// and continues with at most a static index then attributes, and returns that
// index formatted as an instance key.
func traversalBlockKey(trav hcl.Traversal, block string) (key string, plain bool) {
	parts := strings.Split(block, ".")
	if len(trav) < len(parts) {
		return "", false
	}
	for i, part := range parts {
		if traversalPartName(trav[i]) != part {
			return "", false
		}
	}
	rest := trav[len(parts):]
	if len(rest) > 0 {
		if index, ok := rest[0].(hcl.TraverseIndex); ok {
			suffix, known := tfaddress.FormatIndexKey(index.Key)
			if !known {
				return "", false
			}
			key, rest = suffix, rest[1:]
		}
	}
	if !attributesOnly(rest) {
		return "", false
	}
	return key, true
}

func attributesOnly(trav hcl.Traversal) bool {
	for _, step := range trav {
		if _, ok := step.(hcl.TraverseAttr); !ok {
			return false
		}
	}
	return true
}

// declaresAll reports whether the root module declares every resource, data
// source and module call of the plan's configuration.root_module.
func (e *hclRootEdges) declaresAll(rootModule map[string]interface{}) bool {
	resources, _ := rootModule["resources"].([]interface{})
	for _, r := range resources {
		resource, _ := r.(map[string]interface{})
		address, _ := resource["address"].(string)
		if !e.declared[tfaddress.Config(address)] {
			return false
		}
	}
	calls, _ := rootModule["module_calls"].(map[string]interface{})
	for name := range calls {
		if !e.declared[tfaddress.Addr(tfaddress.Block{Kind: tfaddress.KindModule, Name: name})] {
			return false
		}
	}
	return true
}

func (r *planHCLRoots) register(
	ctx context.Context, repoPath string, b tfaddress.Block, file string, line, column int, body *hclsyntax.Body,
) {
	r.mu.Lock()
	if r.registry == nil {
		r.registry = registry.New()
	}
	reg := r.registry
	r.mu.Unlock()
	reg.Register(ctx, tfaddress.Addr(b), registry.Location{
		FilePath: filepath.ToSlash(absPath(file, repoPath)), Line: line, Column: column,
		Literals: registry.BlockLiterals(body),
	})
}

// registerModuleResource registers the block declaring res, an instance of a
// called module, with the arguments it is written with.
func (r *planHCLRoots) registerModuleResource(ctx context.Context, repoPath string, res *tfeval.ResolvedResource) {
	kind, body := tfaddress.KindResource, res.Body
	if res.Data {
		kind = tfaddress.KindData
	}
	if res.DeclarationBody != nil {
		body = res.DeclarationBody
	}
	block := tfaddress.Block{Kind: kind, Type: res.Type, Name: tfeval.ResourceBaseName(res.Name)}
	r.register(ctx, repoPath, block, res.DefinedIn, res.DefLine, res.DefColumn, body)
}

// rootDir returns the directory of the root module rootModule describes, for
// the plan at planPath, resolved against the roots registered without an
// address registry by a mapper with opts, "" when none or several match.
func (r *planHCLRoots) rootDir(
	ctx context.Context, planPath string, rootModule map[string]interface{}, opts func() planmap.Options,
) string {
	r.mu.Lock()
	if r.registry == nil {
		r.mu.Unlock()
		return ""
	}
	if r.mapper == nil {
		r.mapper = planmap.New(r.registry, opts())
	}
	mapper := r.mapper
	r.mu.Unlock()
	return mapper.ScopeForPlan(ctx, planPath, func() *planmap.ConfigModule { return planmap.ConfigModuleOf(rootModule) }).RootDir()
}

func cloneTypedEdges(m tfeval.TypedEdgeMap) tfeval.TypedEdgeMap {
	if len(m) == 0 {
		return nil
	}
	out := make(tfeval.TypedEdgeMap, len(m))
	for typ, byAttr := range m {
		inner := make(map[string][]string, len(byAttr))
		for attr, ids := range byAttr {
			inner[attr] = slices.Clone(ids)
		}
		out[typ] = inner
	}
	return out
}

// planHCLRootEdges returns the edges of the HCL root the plan in f was made
// from, evaluated with the plan's variables (vars, the plan's
// variables[*].value). It is nil, so the plan stays plan-only, when the plan
// has no configuration (rootModule, its configuration.root_module), its root
// does not resolve, cannot be built on (see newHCLRootEdges), or does not
// declare every resource and module call of rootModule. The root is the
// directory the scan's plan finding mapper resolves the plan to (see
// planmap.Mapper.ScopeForPlan) or, without one, the one the roots of this
// orchestrator's HCL evaluation resolve it to.
func (o *Orchestrator) planHCLRootEdges(
	ctx context.Context,
	req *engine.PlatformEvalRequest,
	f *model.FileMetadata,
	rawRootModule json.RawMessage,
	vars map[string]*tfjson.PlanVariable,
) *hclRootEdges {
	var rootModule map[string]interface{}
	if len(rawRootModule) == 0 || json.Unmarshal(rawRootModule, &rootModule) != nil || rootModule == nil {
		return nil
	}
	base, err := terraformEvaluationBase(req.RepoPath, req.FS)
	if err != nil {
		return nil
	}
	inputs, digest, ok := planVariableInputs(vars)
	if !ok {
		return nil
	}
	var dir string
	if mapper := o.planMapper(req.FS); mapper != nil {
		dir = mapper.PlanRootDir(ctx, f)
		// The mapper read the plan's line-info document; the engine loads it
		// again for the findings that need it.
		f.DiscardLineInfoDocument()
	} else {
		dir = o.hclRoots.rootDir(ctx, filepath.ToSlash(absPath(f.FilePath, base)), rootModule,
			func() planmap.Options { return o.planmapOptions(req.FS) })
	}
	log := logger.FromContext(ctx)
	if dir == "" {
		log.Debug().Str("tfplanFile", f.FilePath).Msg("TFPlan: no HCL root for the plan's edges")
		return nil
	}
	dir = filepath.ToSlash(absPath(filepath.FromSlash(dir), base))
	edges := o.hclRoots.load(planHCLRootKey(dir, digest), func() *hclRootEdges {
		return o.evaluateHCLRootEdges(ctx, req.FS, req.RepoPath, filepath.FromSlash(dir), inputs)
	})
	if edges != nil && !edges.declaresAll(rootModule) {
		log.Debug().Str("tfplanFile", f.FilePath).Str("rootDir", dir).
			Msg("TFPlan: the HCL root does not declare every resource and module call of the plan")
		return nil
	}
	log.Debug().Str("tfplanFile", f.FilePath).Str("rootDir", dir).Bool("builtOn", edges != nil).
		Msg("TFPlan: HCL root of the plan's edges")
	return edges
}

// planVariableInputs converts the plan's variable values to the root inputs
// the HCL evaluation takes, with a digest of them; ok is false when a value
// cannot be converted.
func planVariableInputs(vars map[string]*tfjson.PlanVariable) (inputs map[string]cty.Value, digest string, ok bool) {
	inputs = make(map[string]cty.Value, len(vars))
	values := make(map[string]any, len(vars))
	for name, v := range vars {
		if v == nil {
			continue
		}
		val, converted := goValueToCty(v.Value)
		if !converted {
			return nil, "", false
		}
		inputs[name] = val
		values[name] = v.Value
	}
	raw, err := json.Marshal(values)
	if err != nil {
		return nil, "", false
	}
	sum := sha256.Sum256(raw)
	return inputs, hex.EncodeToString(sum[:]), true
}

// evaluateHCLRootEdges evaluates the Terraform root in dir as the HCL scoped
// units evaluate it, with the orchestrator's settings and the modules the scan
// already has, its variables set to planInputs over its tfvars, and returns its
// edges (see newHCLRootEdges).
func (o *Orchestrator) evaluateHCLRootEdges(
	ctx context.Context, fsys vfs.FS, repoPath, dir string, planInputs map[string]cty.Value,
) *hclRootEdges {
	start := time.Now()
	evaluator := newModuleEvaluator(fsys, o.mergeAllow, o.rootVars, nil, nil, false, o.buildRemoteResolver(repoPath))
	defer evaluator.ReleaseEvalCache()
	log := logger.FromContext(ctx)
	inputs := evaluator.LoadRootVarsWithContext(ctx, dir)
	maps.Copy(inputs, planInputs)
	resources, _, _, err := evaluator.EvaluateModule(ctx, dir, inputs)
	if err != nil {
		if !isContextError(err) {
			log.Debug().Err(err).Str("rootDir", dir).Msg("TFPlan: failed to evaluate the plan's HCL root")
		}
		return nil
	}
	rootBlocks := evaluator.ResourceDeclarations(ctx, dir)
	decls := evaluator.ScopedDeclarations(ctx, resources)
	graph := resolveTerraformScopedGraph(ctx, resources, decls)
	edges := newHCLRootEdges(rootBlocks, resources, decls, graph, evaluator.ParseComplete())
	log.Debug().Str("rootDir", dir).Dur("duration", time.Since(start)).Int("resources", len(resources)).
		Bool("parseComplete", evaluator.ParseComplete()).Bool("scopeComplete", evaluator.ScopeComplete()).
		Bool("duplicateIDs", graph.hasDupIDs).
		Bool("uniqueDeclarations", uniqueRootDeclarations(rootBlocks)).Bool("builtOn", edges != nil).
		Msg("TFPlan: evaluated the plan's HCL root")
	return edges
}

// planHCLEdgeStats counts, for one plan unit, the edges merging its HCL root's
// edges upgraded, by kind, and the attributes it left as the plan has them.
type planHCLEdgeStats struct {
	confirmed int // possible edges the HCL evaluation confirms
	resolved  int // open references the HCL evaluation resolves
	narrowed  int // candidate instances dropped for the one the HCL evaluation names
	// skippedOpen counts the attributes the HCL evaluation leaves open,
	// skippedAbsent those it links to a target the plan does not have, and
	// skippedDisagree those whose HCL edges contradict the plan's.
	skippedOpen, skippedAbsent, skippedDisagree int
}

// mergeHCLEdges upgrades the plan edges of unit with the edges root's HCL
// evaluation traced for the same resources, attribute by attribute: a possible
// edge it confirms becomes confirmed, an open reference it resolves takes its
// targets, and candidate instances of a collection are narrowed to the
// instances it names. A plan only keeps the references of an expression, not
// the expression, so it cannot tell these apart itself. An attribute is left
// as the plan has it when the HCL evaluation leaves it open, links it to a
// resource the plan does not have, or contradicts the plan (a confirmed plan
// edge it does not confirm, a target the plan neither references nor leaves
// open). Values stay the plan's: only edges are merged.
func (pidx *planIndex) mergeHCLEdges(ctx context.Context, unit *engine.ScopedUnit, root *hclRootEdges) planHCLEdgeStats {
	var stats planHCLEdgeStats
	resolvedKeys := make(map[string]bool)
	instances := unexpandedPlanInstances(unit, root.unexpanded)
	for _, id := range slices.Sorted(maps.Keys(unit.ByID)) {
		hclEdges, ok := root.resources[id]
		if base := planInstanceBase(id); !ok && root.unexpanded[base] {
			// The HCL evaluation could not expand the block: its edges hold
			// for each of the plan's instances.
			hclEdges, ok = root.resources[base]
		}
		if !ok {
			continue
		}
		res := unit.ByID[id]
		attrs := make(map[string]bool)
		for _, m := range []tfeval.TypedEdgeMap{hclEdges.refs, hclEdges.inferred} {
			for _, byAttr := range m {
				for attr := range byAttr {
					attrs[attr] = true
				}
			}
		}
		for _, attr := range slices.Sorted(maps.Keys(attrs)) {
			if pidx.mergeHCLAttrEdges(ctx, unit, res, &hclEdges, attr, root, instances, &stats) {
				resolvedKeys[res.Type+"."+attr] = true
			}
		}
		if len(res.InferredRefs) == 0 {
			res.InferredRefs = nil
		}
	}
	for key := range resolvedKeys {
		if len(pidx.openedBy[key]) == 0 {
			delete(unit.Incomplete.Refs, key)
		}
	}
	if len(unit.Incomplete.Refs) == 0 {
		unit.Incomplete.Refs = nil
	}
	return stats
}

// mergeHCLAttrEdges merges the HCL edges of attr into res (see mergeHCLEdges)
// and reports whether res no longer leaves attr open.
func (pidx *planIndex) mergeHCLAttrEdges(
	ctx context.Context,
	unit *engine.ScopedUnit,
	res *engine.ScopedResource,
	hclEdges *hclResourceEdges,
	attr string,
	root *hclRootEdges,
	instances map[string][]string,
	stats *planHCLEdgeStats,
) bool {
	m := hclAttrMerge{
		attr:          attr,
		hclConfirmed:  typedEdgeTargets(hclEdges.refs, attr),
		hclPossible:   typedEdgeTargets(hclEdges.inferred, attr),
		planConfirmed: typedEdgeTargets(res.Refs, attr),
		planPossible:  typedEdgeTargets(res.InferredRefs, attr),
		opened:        pidx.openedBy[res.Type+"."+attr][res.ID],
		contradicted:  pidx.contradicted[res.ID+"\x00"+attr],
	}
	m.expandTargets(instances, hclEdges.plainRefs[attr])
	m.markIdentityContradictions(unit, res)
	counter, why := &stats.skippedOpen, "the HCL evaluation leaves the reference open"
	if !root.openRefs[hclEdges.resType+"."+attr] {
		counter, why = m.conflict(unit, stats)
	}
	if why != "" {
		*counter++
		log := logger.FromContext(ctx)
		log.Debug().Str("resource", res.ID).Str("attribute", attr).Msgf("TFPlan: HCL edges not merged: %s", why)
		return false
	}
	if len(m.hclConfirmed)+len(m.hclPossible) == 0 {
		return false
	}
	m.apply(unit, res, stats)
	if !m.opened {
		return false
	}
	stats.resolved++
	delete(pidx.openedBy[res.Type+"."+attr], res.ID)
	return true
}

// hclAttrMerge holds the targets the HCL evaluation and the plan record for
// one attribute of a resource, and whether the plan leaves it open.
type hclAttrMerge struct {
	attr                        string
	hclConfirmed, hclPossible   []string
	planConfirmed, planPossible []string
	opened                      bool
	// contradicted holds the targets the plan's known value of the
	// attribute is not the identity of.
	contradicted map[string]bool
	// expanded holds the plan instances an unexpanded HCL target stands for,
	// which are never narrowed away.
	expanded map[string]bool
}

// expandTargets replaces each HCL target the HCL evaluation could not expand
// (a key of instances) by the plan's instances of its block. A reference
// written plainly to the block (plain, see hclResourceEdges.plainRefs) links
// the instance it names by a static key, or the block's only instance in the
// plan: the HCL proves which block the attribute references and the plan
// which instances exist, so that instance is confirmed. Otherwise every
// instance stays possible.
func (m *hclAttrMerge) expandTargets(instances map[string][]string, plain map[string]string) {
	expand := func(targets []string, confirmed bool) (keep, confirm, possible []string) {
		for _, t := range targets {
			cands := instances[t]
			if len(cands) == 0 {
				keep = append(keep, t)
				continue
			}
			if m.expanded == nil {
				m.expanded = make(map[string]bool)
			}
			for _, c := range cands {
				m.expanded[c] = true
			}
			key, isPlain := plain[t]
			switch {
			case isPlain && key != "":
				if slices.Contains(cands, t+key) {
					confirm = append(confirm, t+key)
				} else {
					keep = append(keep, t)
				}
			case isPlain && len(cands) == 1:
				confirm = append(confirm, cands[0])
			case confirmed && len(cands) == 1:
				confirm = append(confirm, cands[0])
			default:
				possible = append(possible, cands...)
			}
		}
		return keep, confirm, possible
	}
	keepC, confirmC, possibleC := expand(m.hclConfirmed, true)
	keepP, confirmP, possibleP := expand(m.hclPossible, false)
	m.hclConfirmed = slices.Concat(keepC, confirmC, confirmP)
	m.hclPossible = slices.Concat(keepP, possibleC, possibleP)
}

// unexpandedPlanInstances returns the plan instances of each unexpanded HCL
// block (see hclRootEdges.unexpanded), by the block's HCL ID.
func unexpandedPlanInstances(unit *engine.ScopedUnit, unexpanded map[string]bool) map[string][]string {
	if len(unexpanded) == 0 {
		return nil
	}
	out := make(map[string][]string)
	for _, id := range slices.Sorted(maps.Keys(unit.ByID)) {
		if base := planInstanceBase(id); unexpanded[base] {
			out[base] = append(out[base], id)
		}
	}
	return out
}

// planInstanceBase returns the ID of the block an instance ID ends with the
// key of ("module.vpc.aws_subnet.s" for "module.vpc.aws_subnet.s[0]"), "" for
// an ID without an instance key.
func planInstanceBase(id string) string {
	trav, diags := hclsyntax.ParseTraversalAbs([]byte(id), "", hcl.InitialPos)
	if diags.HasErrors() || len(trav) == 0 {
		return ""
	}
	index, ok := trav[len(trav)-1].(hcl.TraverseIndex)
	if !ok {
		return ""
	}
	// The key's bracket is where the parsed traversal opens the index: a key may hold a bracket.
	i := index.SrcRange.Start.Byte
	if i <= 0 || i > len(id) || tfaddress.Config(id[:i]) != tfaddress.Config(id) {
		return ""
	}
	return id[:i]
}

// markIdentityContradictions marks the HCL targets whose identity the plan's known value of
// the attribute is not. The plan's resolver records the targets it finds contradicted; a
// target it cannot find (a local the plan leaves open, say) is checked here the same way.
func (m *hclAttrMerge) markIdentityContradictions(unit *engine.ScopedUnit, res *engine.ScopedResource) {
	copied := false
	for _, t := range slices.Concat(m.hclConfirmed, m.hclPossible) {
		target := unit.ByID[t]
		if target == nil || m.contradicted[t] || planTargetMatchKind(res, m.attr, target) != planMatchContradicted {
			continue
		}
		if !copied {
			// The map is the plan's own record: copy it before adding to it.
			m.contradicted, copied = maps.Clone(m.contradicted), true
			if m.contradicted == nil {
				m.contradicted = make(map[string]bool)
			}
		}
		m.contradicted[t] = true
	}
}

// conflict returns why the HCL targets cannot be merged, and the counter
// recording it; why is "" when they can.
func (m *hclAttrMerge) conflict(unit *engine.ScopedUnit, stats *planHCLEdgeStats) (counter *int, why string) {
	for _, t := range slices.Concat(m.hclConfirmed, m.hclPossible) {
		if unit.ByID[t] == nil {
			return &stats.skippedAbsent, "the HCL evaluation links " + t + ", which the plan does not have"
		}
		if m.contradicted[t] {
			return &stats.skippedDisagree, "the HCL evaluation links " + t + ", which the plan's value is not"
		}
		if !m.opened && !slices.Contains(m.planConfirmed, t) && !slices.Contains(m.planPossible, t) {
			return &stats.skippedDisagree, "the HCL evaluation links " + t + ", which the plan does not reference"
		}
	}
	for _, t := range m.planConfirmed {
		if !slices.Contains(m.hclConfirmed, t) {
			return &stats.skippedDisagree, "the plan confirms " + t + ", which the HCL evaluation does not"
		}
	}
	return nil, ""
}

// apply confirms the targets the HCL evaluation confirms, adds the possible
// ones it finds where the plan leaves the reference open, and drops the plan's
// candidate instances of a collection it narrows to other instances.
func (m *hclAttrMerge) apply(unit *engine.ScopedUnit, res *engine.ScopedResource, stats *planHCLEdgeStats) {
	hclTargets := make(map[string]bool, len(m.hclConfirmed)+len(m.hclPossible))
	for _, t := range slices.Concat(m.hclConfirmed, m.hclPossible) {
		hclTargets[t] = true
	}
	for _, t := range m.hclConfirmed {
		if slices.Contains(m.planConfirmed, t) {
			continue
		}
		if slices.Contains(m.planPossible, t) {
			stats.confirmed++
			removeTypedEdge(res.InferredRefs, m.attr, t)
		}
		tfeval.AddTypedEdge(&res.Refs, unit.ByID[t].Type, m.attr, t)
	}
	for _, t := range m.hclPossible {
		if !slices.Contains(m.hclConfirmed, t) && !slices.Contains(m.planPossible, t) {
			tfeval.AddTypedEdge(&res.InferredRefs, unit.ByID[t].Type, m.attr, t)
		}
	}
	for _, t := range m.planPossible {
		if !hclTargets[t] && !m.expanded[t] && instanceOfAny(t, hclTargets) {
			stats.narrowed++
			removeTypedEdge(res.InferredRefs, m.attr, t)
		}
	}
}

// typedEdgeTargets returns the targets m records for attr, whatever their type.
func typedEdgeTargets(m tfeval.TypedEdgeMap, attr string) []string {
	var out []string
	for _, byAttr := range m {
		out = append(out, byAttr[attr]...)
	}
	return out
}

// removeTypedEdge removes target from the edges m records for attr.
func removeTypedEdge(m tfeval.TypedEdgeMap, attr, target string) {
	for typ, byAttr := range m {
		ids := slices.DeleteFunc(byAttr[attr], func(id string) bool { return id == target })
		switch {
		case len(ids) > 0:
			byAttr[attr] = ids
		default:
			delete(byAttr, attr)
			if len(byAttr) == 0 {
				delete(m, typ)
			}
		}
	}
}

// instanceOfAny reports whether id is an instance of the configuration block
// of one of targets.
func instanceOfAny(id string, targets map[string]bool) bool {
	block := tfaddress.Config(id)
	for t := range targets {
		if tfaddress.Config(t) == block {
			return true
		}
	}
	return false
}
