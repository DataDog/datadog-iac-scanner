/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package tfeval

import (
	"context"
	"maps"
	"strings"
	"sync"

	"github.com/DataDog/datadog-iac-scanner/pkg/ctyutil"
	tfaddress "github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/address"
	"github.com/DataDog/datadog-iac-scanner/pkg/tfpath"
	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
)

const blockTypeProvider = "provider"

// ProviderConfig holds an evaluated Terraform provider block.
type ProviderConfig struct {
	Name          string
	Alias         string
	DefinedIn     string
	DefLine       int
	ConsumedFiles []string
	Attributes    map[string]cty.Value
	DynamicCounts DynamicCounts
	documentScope *documentScope
	Body          *hclsyntax.Body
	Scope         *ModuleScope

	defaultTagsOnce sync.Once
	defaultTags     map[string]any
	defaultTagsUnk  any

	regionOnce sync.Once
	region     string
	regionUnk  bool
}

// Region returns the provider's evaluated `region` string (if known and
// non-empty) and whether `region` was declared with an unknown value.
func (p *ProviderConfig) Region() (region string, unknown bool) {
	if p == nil {
		return "", false
	}
	p.regionOnce.Do(func() {
		v, ok := p.Attributes["region"]
		if !ok {
			if p.Body != nil && p.Body.Attributes["region"] != nil {
				p.regionUnk = true
			}
			return
		}
		v, _ = v.UnmarkDeep()
		if !v.IsKnown() {
			p.regionUnk = true
			return
		}
		if !v.IsNull() && v.Type() == cty.String {
			p.region = v.AsString()
		}
	})
	return p.region, p.regionUnk
}

// DefaultTags returns the provider's evaluated default_tags / default_labels
// map and any corresponding unknown mask, computed once per ProviderConfig.
func (p *ProviderConfig) DefaultTags() (tags map[string]any, unk any) {
	if p == nil {
		return nil, nil
	}
	p.defaultTagsOnce.Do(func() {
		p.defaultTags, p.defaultTagsUnk = computeProviderDefaultTags(p)
	})
	return p.defaultTags, p.defaultTagsUnk
}

// Key returns the Terraform provider configuration address ("aws" or "aws.west").
func (p *ProviderConfig) Key() string {
	if p == nil {
		return ""
	}
	if p.Alias == "" {
		return p.Name
	}
	return p.Name + "." + p.Alias
}

// ProviderToDocument renders an evaluated provider block into the document
// shape rules read under `doc.provider.<name>`.
func ProviderToDocument(ctx context.Context, p *ProviderConfig) map[string]interface{} {
	if p == nil {
		return nil
	}
	r := &ResolvedResource{
		Type:          p.Name,
		Name:          p.Alias,
		Attributes:    p.Attributes,
		DynamicCounts: p.DynamicCounts,
		documentScope: p.documentScope,
		Body:          p.Body,
		Scope:         p.Scope,
		DefinedIn:     p.DefinedIn,
		DefLine:       p.DefLine,
	}
	return AttributesToDocumentWithContext(ctx, r)
}

func collectProviderBlocks(bodies []*hclsyntax.Body) (blocks []*hclsyntax.Block, consumed map[*hclsyntax.Block][]string) {
	var base []*hclsyntax.Block
	byKey := make(map[string]int)
	for _, body := range bodies {
		for _, block := range body.Blocks {
			if block.Type != blockTypeProvider || len(block.Labels) != 1 || block.Labels[0] == "" {
				continue
			}
			key := providerBlockKey(block)
			if tfpath.IsOverrideFile(block.TypeRange.Filename) {
				if idx, ok := byKey[key]; ok {
					prev := base[idx]
					merged := mergeProviderBlockOverride(prev, block)
					base[idx] = merged
					if consumed == nil {
						consumed = make(map[*hclsyntax.Block][]string)
					}
					prevFiles := consumed[prev]
					delete(consumed, prev)
					consumed[merged] = append(prevFiles, block.TypeRange.Filename)
					continue
				}
			}
			byKey[key] = len(base)
			base = append(base, block)
		}
	}
	return base, consumed
}

func (e *Evaluator) recordModuleProviderMap(calledFrom, label string, mb *hclsyntax.Block) {
	mapping := extractModuleProviderMap(mb)
	if len(mapping) == 0 {
		return
	}
	if e.moduleProviders == nil {
		e.moduleProviders = make(map[string]map[string]string)
	}
	e.moduleProviders[moduleCallProviderKey(calledFrom, label)] = mapping
}

func providerBlockKey(block *hclsyntax.Block) string {
	name := block.Labels[0]
	if block.Body == nil {
		return name
	}
	aliasAttr := block.Body.Attributes["alias"]
	if aliasAttr == nil {
		return name
	}
	if v, diags := aliasAttr.Expr.Value(nil); !diags.HasErrors() && v.IsKnown() && !v.IsNull() && v.Type() == cty.String {
		if s := v.AsString(); s != "" {
			return name + "." + s
		}
	}
	return name
}

func mergeProviderBlockOverride(base, override *hclsyntax.Block) *hclsyntax.Block {
	mergedBody := *base.Body
	mergedBody.Attributes = maps.Clone(base.Body.Attributes)
	if mergedBody.Attributes == nil {
		mergedBody.Attributes = make(hclsyntax.Attributes)
	}
	for k, v := range override.Body.Attributes {
		mergedBody.Attributes[k] = v
	}
	mergedBody.Blocks = mergeOverrideBlocks(base.Body, override.Body, mergedBody.Attributes, false)
	mergedBlock := *base
	mergedBlock.Body = &mergedBody
	return &mergedBlock
}

// evalRawFileProviderBlocks evaluates every written provider block in bodies
// without cross-file override merging so legacy document projection preserves
// both evaluated expressions and per-file attribution/suppression provenance.
func (e *Evaluator) evalRawFileProviderBlocks(
	ctx context.Context,
	bodies []*hclsyntax.Body,
	evalCtx *hcl.EvalContext,
	scope *ModuleScope,
) []*ProviderConfig {
	var raw []*hclsyntax.Block
	for _, body := range bodies {
		for _, block := range body.Blocks {
			if block.Type == tfaddress.KindProvider && len(block.Labels) >= 1 {
				raw = append(raw, block)
			}
		}
	}
	if len(raw) == 0 {
		return nil
	}
	return e.evalProviderBlocks(ctx, raw, nil, evalCtx, scope)
}

func (e *Evaluator) evalProviderBlocks(
	ctx context.Context,
	blocks []*hclsyntax.Block,
	consumed map[*hclsyntax.Block][]string,
	evalCtx *hcl.EvalContext,
	scope *ModuleScope,
) []*ProviderConfig {
	if len(blocks) == 0 {
		return nil
	}
	out := make([]*ProviderConfig, 0, len(blocks))
	for _, block := range blocks {
		views := e.fileViews(ctx, evalCtx, block.Body, scope.fileInputs)
		state := &bodyState{dynamic: &dynamicRecorder{}}
		state.setFileInputs(views)
		attrs := e.evalBodyWith(ctx, block.Body, evalCtx, nil, state)
		alias := ""
		if v, ok := attrs["alias"]; ok {
			alias, _ = ctyutil.ConcreteString(v)
		}
		out = append(out, &ProviderConfig{
			Name:          block.Labels[0],
			Alias:         alias,
			DefinedIn:     block.TypeRange.Filename,
			DefLine:       block.TypeRange.Start.Line,
			ConsumedFiles: consumed[block],
			Attributes:    attrs,
			DynamicCounts: state.dynamic.counts,
			documentScope: state.document,
			Body:          block.Body,
			Scope:         scope,
		})
	}
	return out
}

// bindResourceProviders attaches the effective *ProviderConfig to every
// resolved resource, checking module-local provider blocks first before
// following explicit resource `provider = ...` meta-arguments and
// `providers = { ... }` mappings passed down module calls from ancestors/root.
func bindResourceProviders(
	resources []ResolvedResource,
	rootProviders []*ProviderConfig,
	childProviders map[string][]*ProviderConfig,
	moduleProviders map[string]map[string]string,
) {
	if len(rootProviders) == 0 && len(childProviders) == 0 {
		return
	}
	rootByKey := indexProvidersByKey(rootProviders)
	childByAddr := make(map[string]map[string]*ProviderConfig, len(childProviders))
	for addr, provs := range childProviders {
		if indexed := indexProvidersByKey(provs); len(indexed) > 0 {
			childByAddr[addr] = indexed
		}
	}
	for i := range resources {
		r := &resources[i]
		r.Provider = resolveResourceProvider(r, rootByKey, childByAddr, moduleProviders)
	}
}

func indexProvidersByKey(provs []*ProviderConfig) map[string]*ProviderConfig {
	if len(provs) == 0 {
		return nil
	}
	byKey := make(map[string]*ProviderConfig, len(provs))
	for _, p := range provs {
		if p != nil && p.Name != "" {
			byKey[p.Key()] = p
		}
	}
	return byKey
}

func resolveResourceProvider(
	r *ResolvedResource,
	rootByKey map[string]*ProviderConfig,
	childByAddr map[string]map[string]*ProviderConfig,
	moduleProviders map[string]map[string]string,
) *ProviderConfig {
	key := resourceExplicitProvider(r.Body)
	if key == "" {
		key, _, _ = strings.Cut(r.Type, "_")
	}
	if key == "" {
		return nil
	}
	curAddr := r.ModuleAddress
	// Walk from the declaring module up through its callers to the root: a
	// module-local provider block takes precedence over inherited providers,
	// matching Terraform's provider resolution rules. Aliased providers
	// (e.g. `aws.west`) are never implicitly inherited; they only resolve from
	// a parent module when explicitly mapped via `providers = { ... }`.
	for i := len(r.CallChain) - 1; i >= 0; i-- {
		hop := &r.CallChain[i]
		mapping := moduleProviders[moduleCallProviderKey(hop.CalledFrom, hop.ModuleName)]
		mapped, hasExplicitMapping := mapping[key]
		if local := childByAddr[curAddr]; local != nil {
			if p, ok := local[key]; ok {
				if !hasExplicitMapping || !isLegacyProviderProxy(p) {
					return p
				}
			}
		}
		if hasExplicitMapping {
			key = mapped
		} else if strings.Contains(key, ".") {
			return nil
		}
		curAddr = callChainAddress(r.CallChain[:i])
	}
	return rootByKey[key]
}

func isLegacyProviderProxy(p *ProviderConfig) bool {
	if p == nil {
		return false
	}
	if len(p.Attributes) == 0 {
		return true
	}
	if len(p.Attributes) == 1 {
		_, hasAlias := p.Attributes["alias"]
		return hasAlias
	}
	return false
}

func callChainAddress(hops []CallSite) string {
	addr := ""
	for i := range hops {
		hop := &hops[i]
		inst := moduleInstance{key: hop.InstanceKey}
		if hop.InstanceKey != cty.NilVal && !hop.InstanceKey.IsKnown() {
			inst.unknownKey = true
		}
		addr = inst.address(addr, hop.ModuleName)
	}
	return addr
}

func rebaseModuleAddr(baseAddr, newAddr, target string) string {
	if baseAddr == newAddr {
		return target
	}
	if baseAddr == "" {
		if target == "" {
			return newAddr
		}
		return newAddr + "." + target
	}
	if target == baseAddr {
		return newAddr
	}
	if rest, ok := strings.CutPrefix(target, baseAddr+"."); ok {
		if newAddr == "" {
			return rest
		}
		return newAddr + "." + rest
	}
	return target
}

func moduleCallProviderKey(calledFrom, moduleName string) string {
	return calledFrom + "\x00" + moduleName
}

func resourceExplicitProvider(body *hclsyntax.Body) string {
	if body == nil {
		return ""
	}
	attr := body.Attributes["provider"]
	if attr == nil {
		return ""
	}
	return providerAddrFromExpr(attr.Expr)
}

func extractModuleProviderMap(mb *hclsyntax.Block) map[string]string {
	if mb == nil || mb.Body == nil {
		return nil
	}
	attr := mb.Body.Attributes["providers"]
	if attr == nil {
		return nil
	}
	obj, ok := attr.Expr.(*hclsyntax.ObjectConsExpr)
	if !ok || len(obj.Items) == 0 {
		return nil
	}
	out := make(map[string]string, len(obj.Items))
	for _, item := range obj.Items {
		k := providerAddrFromExpr(item.KeyExpr)
		v := providerAddrFromExpr(item.ValueExpr)
		if k != "" && v != "" {
			out[k] = v
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func providerAddrFromExpr(expr hclsyntax.Expression) string {
	switch e := expr.(type) {
	case *hclsyntax.ObjectConsKeyExpr:
		return providerAddrFromExpr(e.Wrapped)
	case *hclsyntax.ParenthesesExpr:
		return providerAddrFromExpr(e.Expression)
	case *hclsyntax.ScopeTraversalExpr:
		return traversalProviderAddr(e.Traversal)
	case *hclsyntax.TemplateExpr:
		if len(e.Parts) == 1 {
			if lit, ok := e.Parts[0].(*hclsyntax.LiteralValueExpr); ok {
				if s, ok := ctyutil.ConcreteString(lit.Val); ok {
					return strings.TrimSpace(s)
				}
			}
		}
	case *hclsyntax.LiteralValueExpr:
		if s, ok := ctyutil.ConcreteString(e.Val); ok {
			return strings.TrimSpace(s)
		}
	}
	return ""
}

func traversalProviderAddr(t hcl.Traversal) string {
	if len(t) == 0 {
		return ""
	}
	root, ok := t[0].(hcl.TraverseRoot)
	if !ok {
		return ""
	}
	if len(t) == 1 {
		return root.Name
	}
	if len(t) == 2 {
		if attr, ok := t[1].(hcl.TraverseAttr); ok {
			return root.Name + "." + attr.Name
		}
	}
	return ""
}
