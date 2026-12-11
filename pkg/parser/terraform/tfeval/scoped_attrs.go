/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package tfeval

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"math/big"
	"strings"

	"github.com/DataDog/datadog-iac-scanner/pkg/parser/jsonfilter"
	tfaddress "github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/address"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/dynamicblock"
	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
	ctyjson "github.com/zclconf/go-cty/cty/json"
)

const (
	scopedAttrName                 = "name"
	scopedAttrBucket               = "bucket"
	scopedRootSelf                 = "self"
	scopedBlockContent             = "content"
	scopedDynamicKey               = "_dynamic"
	scopedAttrTags                 = "tags"
	scopedAttrLabels               = "labels"
	scopedAttrType                 = "type"
	scopedAttrARN                  = "arn"
	scopedUnknownBlockKey          = "_block"
	awsCloudWatchLogMetricFilterTy = "aws_cloudwatch_log_metric_filter"
)

// ScopedResourceData is the canonical, rule-facing projection of a single
// evaluated Terraform resource or data source for the scoped input.resources
// contract.
type ScopedResourceData struct {
	Attrs            map[string]any
	Computed         map[string]any
	Unknowns         map[string]any
	ComputedUnknowns map[string]any
	OpenBlocks       map[string]bool
	Conditional      bool
}

// CanonicalAddress returns the root-relative Terraform canonical address for r
// using Terraform-compatible HCL escaping for both module and resource instance
// keys (e.g. `aws_s3_bucket.logs`, `module.s3["a\"b"].aws_s3_bucket.this[0]`,
// or `data.aws_iam_policy_document.doc`).
func CanonicalAddress(r *ResolvedResource) string {
	modAddr := canonicalModuleAddress(r)
	kind := tfaddress.KindResource
	if r.Data {
		kind = tfaddress.KindData
	}
	base := ResourceBaseName(r.Name)
	suffix := ""
	if r.InstanceKey != cty.NilVal && r.InstanceKey.IsKnown() {
		suffix = tfaddress.InstanceSuffix(r.InstanceKey)
	} else if idx := strings.IndexByte(r.Name, '['); idx >= 0 {
		// Synthetic test fixtures or unresolved instances may only populate Name.
		suffix = r.Name[idx:]
	}
	return tfaddress.Instance(modAddr, tfaddress.Block{Kind: kind, Type: r.Type, Name: base}, suffix)
}

func canonicalModuleAddress(r *ResolvedResource) string {
	if len(r.CallChain) == 0 {
		return r.ModuleAddress
	}
	addr := ""
	for i := range r.CallChain {
		hop := &r.CallChain[i]
		suffix := ""
		if hop.InstanceKey != cty.NilVal && hop.InstanceKey.IsKnown() {
			suffix = tfaddress.InstanceSuffix(hop.InstanceKey)
		}
		addr = tfaddress.Instance(addr, tfaddress.Block{Kind: tfaddress.KindModule, Name: hop.ModuleName}, suffix)
	}
	return addr
}

// AssignScopedIDs assigns stable, unique root-relative Terraform canonical
// addresses parallel to resources, with no repository path prefix or filename
// suffix. When an invalid root declares duplicate resource addresses, later
// duplicates receive deterministic `#2`, `#3`, ... diagnostic suffixes and
// hasDuplicates is returned true.
func AssignScopedIDs(resources []ResolvedResource) (ids []string, hasDuplicates bool) {
	ids = make([]string, len(resources))
	seen := make(map[string]int, len(resources))
	for i := range resources {
		base := CanonicalAddress(&resources[i])
		seen[base]++
		if seen[base] > 1 {
			ids[i] = fmt.Sprintf("%s#%d", base, seen[base])
			hasDuplicates = true
		} else {
			ids[i] = base
		}
	}
	return ids, hasDuplicates
}

// HasUnknownCardinality reports whether r is a placeholder produced from an
// unresolved count or for_each expression on the resource itself or on any
// ancestor module call in its CallChain.
func HasUnknownCardinality(r *ResolvedResource) bool {
	if r == nil {
		return false
	}
	if r.InstanceKey != cty.NilVal && !r.InstanceKey.IsKnown() {
		return true
	}
	for i := range r.CallChain {
		if ik := r.CallChain[i].InstanceKey; ik != cty.NilVal && !ik.IsKnown() {
			return true
		}
	}
	return false
}

// blockSchema describes nested HCL block types recursively so nested singleton
// blocks normalize uniformly to arrays. Dynamic blocks are recorded in
// OpenBlocks when they are not expanded; the blocks they generate are attrs.
type blockSchema struct {
	children map[string]*blockSchema
}

func buildBlockSchema(body *hclsyntax.Body, counts DynamicCounts, prefix string, openBlocks map[string]bool) *blockSchema {
	if body == nil || len(body.Blocks) == 0 {
		return nil
	}
	schema := &blockSchema{children: make(map[string]*blockSchema)}
	for _, b := range body.Blocks {
		if b.Type == blockTypeDynamic {
			gen := dynamicblock.GeneratedType(b)
			if gen == "" {
				continue
			}
			count, tracked := counts[b]
			// A known-zero dynamic block produces zero instances and must not
			// mark its nested children as open.
			if tracked && count == 0 {
				continue
			}
			if !tracked || count == keptAsWritten {
				openBlocks[joinBlockPath(prefix, gen)] = true
			}
			if contentBody := dynamicContentBody(b); contentBody != nil {
				child := buildBlockSchema(contentBody, counts, joinBlockPath(prefix, gen), openBlocks)
				schema.children[gen] = mergeBlockSchema(schema.children[gen], child)
			} else if _, exists := schema.children[gen]; !exists {
				schema.children[gen] = nil
			}
			continue
		}
		child := buildBlockSchema(b.Body, counts, joinBlockPath(prefix, b.Type), openBlocks)
		schema.children[b.Type] = mergeBlockSchema(schema.children[b.Type], child)
	}
	return schema
}

func dynamicContentBody(b *hclsyntax.Block) *hclsyntax.Body {
	if b == nil || b.Body == nil {
		return nil
	}
	for _, nested := range b.Body.Blocks {
		if nested.Type == scopedBlockContent {
			return nested.Body
		}
	}
	return nil
}

func mergeBlockSchema(a, b *blockSchema) *blockSchema {
	if a == nil {
		return b
	}
	if b == nil {
		return a
	}
	for k, v := range b.children {
		a.children[k] = mergeBlockSchema(a.children[k], v)
	}
	return a
}

func joinBlockPath(prefix, name string) string {
	if prefix == "" {
		return name
	}
	return prefix + "." + name
}

// ScopedAttributes converts r into the canonical scoped contract shape:
//   - Attrs contains only known values; explicit nulls on proven resource
//     arguments and HCL block fields are omitted (matching Terraform's "null
//     equals omitted" argument semantics), while nulls inside map attributes
//     (e.g. `tags = { a = null }`) and unknown list slots are preserved.
//   - Unknowns holds strictly attribute unknowns; ComputedUnknowns holds
//     strictly computed unknowns (`*_doc`, `effective_tags`, provider defaults).
//   - Conditional reports whether the resource's existence depends on an
//     unresolved count/for_each (never mixed into Unknowns).
func ScopedAttributes(ctx context.Context, r *ResolvedResource) ScopedResourceData {
	openBlocks := make(map[string]bool)
	schema := buildBlockSchema(r.scopeBody(), r.scopeCounts(), "", openBlocks)
	collectDynamicAttrOpenBlocks(r.scopeAttributes(), "", openBlocks)

	attrs := make(map[string]any, len(r.scopeAttributes()))
	unknowns := make(map[string]any)
	computed := make(map[string]any)
	computedUnknowns := make(map[string]any)
	explicitNulls := make(map[string]bool)
	evalCtx := scopedEvalContext(r)

	resType := ScopedResourceType(r)
	for k, v := range convertToSchema(resType, liftFields(r.scopeAttributes(), schema)) {
		if k == blockTypeDynamic {
			// A raw dynamic key is never an attribute: its blocks are lifted
			// (liftUnknownDynamic) or it is recorded as open.
			continue
		}
		if isMetaArgument(resType, k) {
			continue
		}
		var childSchema *blockSchema
		isBlock := false
		if schema != nil {
			childSchema, isBlock = schema.children[k]
		}
		// Top-level resource arguments: strip known explicit null so omitted and
		// explicit null match Terraform's argument semantics, and track it so
		// markMissingDeclaredAttrsUnknown does not mistake it for unknown.
		unmarked, _ := v.UnmarkDeep()
		if !isBlock && unmarked.IsKnown() && unmarked.IsNull() {
			explicitNulls[k] = true
			continue
		}
		val, unk, hasVal := ctyToScoped(v, isBlock, childSchema, k, openBlocks)
		if hasVal {
			attrs[k] = val
		}
		if unk != nil {
			unknowns[k] = unk
		}
		attachPolicyComputed(k, val, hasVal, r.scopeBody(), evalCtx, computed, computedUnknowns)
	}

	markMissingDeclaredAttrsUnknown(r.scopeBody(), attrs, unknowns, explicitNulls)
	unknowns = ApplyProviderFacts(resType, attrs, unknowns)
	attachStringTemplatesComputed(r.scopeBody(), evalCtx, attrs, computed)
	attachEffectiveTags(r, attrs, unknowns, computed, computedUnknowns)
	attachProviderRegion(r, computed, computedUnknowns)
	attachProvisionersComputed(r, evalCtx, computed, computedUnknowns)
	AttachCloudWatchFilterComputed(ScopedResourceType(r), attrs, unknowns, computed, computedUnknowns)

	return ScopedResourceData{
		Attrs:            attrs,
		Computed:         nilIfEmptyMap(computed),
		Unknowns:         nilIfEmptyMap(unknowns),
		ComputedUnknowns: nilIfEmptyMap(computedUnknowns),
		OpenBlocks:       nilIfEmptyBoolMap(openBlocks),
		Conditional:      HasUnknownCardinality(r),
	}
}

func attachProviderRegion(r *ResolvedResource, computed, computedUnknowns map[string]any) {
	if r == nil || r.Provider == nil {
		return
	}
	region, unk := r.Provider.Region()
	if unk {
		computedUnknowns["provider_region"] = true
		return
	}
	if region != "" {
		computed["provider_region"] = region
	}
}

// attachStringTemplatesComputed records evaluated static literal prefix/suffix
// segments of partially-known HCL string templates (for example
// `"${aws_api_gateway_rest_api.x.execution_arn}/*/*"` -> `{"suffix": "/*/*"}`
// or `"API-Gateway-Execution-Logs_${api.id}/prod"` ->
// `{"prefix": "API-Gateway-Execution-Logs_", "suffix": "/prod"}`) without
// exposing raw HCL syntax or variable/reference names.
func attachStringTemplatesComputed(
	body *hclsyntax.Body,
	evalCtx *hcl.EvalContext,
	attrs, computed map[string]any,
) {
	if body == nil || len(body.Attributes) == 0 {
		return
	}
	var templates map[string]any
	for attrName, attr := range body.Attributes {
		if attr == nil || attr.Expr == nil || isMetaAttr(attrName) {
			continue
		}
		if _, known := attrs[attrName]; known {
			continue
		}
		tmpl, ok := attr.Expr.(*hclsyntax.TemplateExpr)
		if !ok || tmpl.IsStringLiteral() || len(tmpl.Parts) == 0 {
			continue
		}
		entry := evalTemplatePrefixSuffix(tmpl, evalCtx)
		if len(entry) == 0 {
			continue
		}
		if templates == nil {
			templates = make(map[string]any)
		}
		templates[attrName] = entry
	}
	if len(templates) > 0 {
		computed["string_templates"] = templates
	}
}

func evalTemplatePrefixSuffix(tmpl *hclsyntax.TemplateExpr, evalCtx *hcl.EvalContext) map[string]any {
	parts := make([]any, 0, len(tmpl.Parts))
	hasUnknown := false
	hasLiteral := false
	var curLit strings.Builder
	flushLit := func() {
		if curLit.Len() > 0 {
			parts = append(parts, curLit.String())
			hasLiteral = true
			curLit.Reset()
		}
	}
	for _, part := range tmpl.Parts {
		s, ok := evalTemplatePartString(part, evalCtx)
		if !ok {
			flushLit()
			parts = append(parts, nil)
			hasUnknown = true
			continue
		}
		curLit.WriteString(s)
	}
	flushLit()
	if !hasUnknown || !hasLiteral {
		return nil
	}
	out := map[string]any{"parts": parts}
	if first, ok := parts[0].(string); ok && first != "" {
		out["prefix"] = first
	}
	if last, ok := parts[len(parts)-1].(string); ok && last != "" {
		out["suffix"] = last
	}
	return out
}

func attachProvisionersComputed(r *ResolvedResource, evalCtx *hcl.EvalContext, computed, computedUnknowns map[string]any) {
	if r == nil || r.scopeBody() == nil || len(r.scopeBody().Blocks) == 0 {
		return
	}
	var provs []any
	var provUnks []any
	hasUnk := false
	for _, b := range r.scopeBody().Blocks {
		if b.Type != "provisioner" || len(b.Labels) == 0 || b.Body == nil {
			continue
		}
		entry := map[string]any{scopedAttrType: b.Labels[0]}
		entryUnk := make(map[string]any)
		for attrName, attr := range b.Body.Attributes {
			val, unk, hasVal := evalExprPartialScoped(attr.Expr, evalCtx)
			if hasVal && val != nil {
				entry[attrName] = val
			}
			if unk != nil {
				entryUnk[attrName] = unk
			}
		}
		provs = append(provs, entry)
		if len(entryUnk) > 0 {
			hasUnk = true
			provUnks = append(provUnks, entryUnk)
		} else {
			provUnks = append(provUnks, nil)
		}
	}
	if len(provs) > 0 {
		computed["provisioners"] = provs
		if hasUnk {
			computedUnknowns["provisioners"] = provUnks
		}
	}
}

// AttachCloudWatchFilterComputed parses `aws_cloudwatch_log_metric_filter.pattern`
// into `computed.filter_expr` (or marks `computed_unknowns.filter_expr = true`
// when `pattern` is unknown) identically for HCL and Plan JSON producers.
func AttachCloudWatchFilterComputed(resType string, attrs, unknowns, computed, computedUnknowns map[string]any) {
	if resType != awsCloudWatchLogMetricFilterTy {
		return
	}
	if pat, ok := attrs["pattern"].(string); ok && pat != "" {
		if expr, parsed := jsonfilter.ParseExpr(pat); parsed {
			computed["filter_expr"] = expr
		}
		return
	}
	if unknowns != nil && (unknowns["pattern"] != nil || unknowns[scopedUnknownBlockKey] == true) {
		computedUnknowns["filter_expr"] = true
	}
}

// collectOpenDynamic records the blocks of a raw dynamic value nested in a
// block, when open blocks are collected at all.
func collectOpenDynamic(prefix string, dyn cty.Value, openBlocks map[string]bool) {
	if openBlocks != nil {
		collectDynamicAttrOpenBlocks(map[string]cty.Value{blockTypeDynamic: dyn}, prefix, openBlocks)
	}
}

func collectDynamicAttrOpenBlocks(attrs map[string]cty.Value, prefix string, openBlocks map[string]bool) {
	dynVal, ok := attrs[blockTypeDynamic]
	if !ok {
		return
	}
	dynVal, _ = dynVal.UnmarkDeep()
	if !dynVal.IsKnown() || dynVal.IsNull() {
		return
	}
	if dynVal.Type().IsObjectType() || dynVal.Type().IsMapType() {
		for k := range dynVal.AsValueMap() {
			openBlocks[joinBlockPath(prefix, k)] = true
		}
	}
}

func markMissingDeclaredAttrsUnknown(body *hclsyntax.Body, attrs, unknowns map[string]any, explicitNulls map[string]bool) {
	if body == nil {
		return
	}
	for name := range body.Attributes {
		if _, exists := attrs[name]; exists {
			continue
		}
		if _, marked := unknowns[name]; marked {
			continue
		}
		if explicitNulls[name] || isMetaAttr(name) {
			continue
		}
		unknowns[name] = true
	}
}

// isMetaArgument reports whether name is a Terraform meta-argument of a
// resource block rather than one of its attributes. A Plan never carries
// meta-arguments, so they stay out of the projection, unless the provider
// schema declares an attribute or block of that name.
func isMetaArgument(resType, name string) bool {
	switch name {
	case metaArgCount, metaArgForEach, metaArgDependsOn, tfaddress.KindProvider,
		blockTypeLifecycle, blockTypeProvisioner, blockTypeConnection:
	default:
		return false
	}
	if blk := providerSchema(resType); blk != nil {
		if _, ok := blk.Attrs[name]; ok {
			return false
		}
		if _, ok := blk.Blocks[name]; ok {
			return false
		}
	}
	return true
}

func isMetaAttr(name string) bool {
	return name == metaArgCount || name == metaArgForEach || name == metaArgDependsOn || name == tfaddress.KindProvider
}

func nilIfEmptyMap(m map[string]any) map[string]any {
	if len(m) == 0 {
		return nil
	}
	return m
}

func nilIfEmptyBoolMap(m map[string]bool) map[string]bool {
	if len(m) == 0 {
		return nil
	}
	return m
}

// ctyToScoped converts a cty.Value into (knownValue, unknownsTree, hasKnownValue).
// When isBlock is true, the value represents a proven HCL block (or slice of
// blocks), so explicit null block fields are stripped while map-attribute nulls
// (isBlock == false) are preserved.
func ctyToScoped(
	v cty.Value,
	isBlock bool,
	schema *blockSchema,
	prefix string,
	openBlocks map[string]bool,
) (val, unk any, hasVal bool) {
	if v == cty.NilVal {
		return nil, true, false
	}
	v, _ = v.UnmarkDeep()
	if !v.IsKnown() {
		return nil, true, false
	}
	if v.IsNull() {
		return nil, nil, true
	}

	ty := v.Type()
	switch {
	case ty == cty.String, ty == cty.Bool, ty == cty.Number:
		if val, ok := ScalarToGo(v); ok {
			return val, nil, true
		}
		return nil, true, false
	case ty.IsListType() || ty.IsTupleType() || ty.IsSetType():
		return ctySeqToScoped(v, isBlock, schema, prefix, openBlocks)
	case ty.IsMapType() || ty.IsObjectType():
		return ctyMapToScoped(v, isBlock, schema, prefix, openBlocks)
	default:
		return ctyFallbackToScoped(v)
	}
}

func ctySeqToScoped(
	v cty.Value,
	elemIsBlock bool,
	schema *blockSchema,
	prefix string,
	openBlocks map[string]bool,
) (val, unk any, hasVal bool) {
	out := make([]any, 0, v.LengthInt())
	var unkSlice []any
	hasUnk := false
	for it := v.ElementIterator(); it.Next(); {
		_, ev := it.Element()
		eVal, eUnk, eHas := ctyToScoped(ev, false, schema, prefix, openBlocks)
		if elemIsBlock {
			evObj, _ := ev.UnmarkDeep()
			if evObj.IsKnown() && !evObj.IsNull() && (evObj.Type().IsObjectType() || evObj.Type().IsMapType()) {
				eVal, eUnk = ctyBlockBodyToScoped(evObj, schema, prefix, openBlocks)
				eHas = true
			}
		}
		if eHas {
			out = append(out, eVal)
		} else {
			// Preserve positional correspondence with unknowns[i] and source indices.
			out = append(out, nil)
		}
		if eUnk != nil {
			hasUnk = true
			unkSlice = append(unkSlice, eUnk)
		} else {
			unkSlice = append(unkSlice, nil)
		}
	}
	if !hasUnk {
		return out, nil, true
	}
	return out, unkSlice, true
}

func ctyBlockBodyToScoped(
	v cty.Value,
	schema *blockSchema,
	prefix string,
	openBlocks map[string]bool,
) (val, unk any) {
	out := make(map[string]any, v.LengthInt())
	unkMap := make(map[string]any)
	for it := v.ElementIterator(); it.Next(); {
		kv, ev := it.Element()
		kv, _ = kv.UnmarkDeep()
		if !kv.IsKnown() || kv.IsNull() {
			unkMap[scopedDynamicKey] = true
			continue
		}
		key := kv.AsString()
		if key == blockTypeDynamic {
			collectOpenDynamic(prefix, ev, openBlocks)
			continue
		}
		var childSchema *blockSchema
		childIsBlock := false
		if schema != nil {
			childSchema, childIsBlock = schema.children[key]
		}
		evUnmarked, _ := ev.UnmarkDeep()
		if !childIsBlock && evUnmarked.IsKnown() && evUnmarked.IsNull() {
			// Strip explicit null on proven HCL block fields.
			continue
		}
		cVal, cUnk, cHas := ctyToScoped(ev, childIsBlock, childSchema, joinBlockPath(prefix, key), openBlocks)
		if cHas {
			out[key] = cVal
		}
		if cUnk != nil {
			unkMap[key] = cUnk
		}
	}
	if len(unkMap) == 0 {
		return out, nil
	}
	return out, unkMap
}

func ctyMapToScoped(
	v cty.Value,
	forceArray bool,
	schema *blockSchema,
	prefix string,
	openBlocks map[string]bool,
) (val, unk any, hasVal bool) {
	if forceArray {
		bodyVal, bodyUnk := ctyBlockBodyToScoped(v, schema, prefix, openBlocks)
		if bodyUnk != nil {
			return []any{bodyVal}, []any{bodyUnk}, true
		}
		return []any{bodyVal}, nil, true
	}
	out := make(map[string]any, v.LengthInt())
	unkMap := make(map[string]any)
	for it := v.ElementIterator(); it.Next(); {
		kv, ev := it.Element()
		kv, _ = kv.UnmarkDeep()
		if !kv.IsKnown() || kv.IsNull() {
			unkMap[scopedDynamicKey] = true
			continue
		}
		key := kv.AsString()
		if key == blockTypeDynamic && schema != nil {
			collectOpenDynamic(prefix, ev, openBlocks)
			continue
		}
		var childSchema *blockSchema
		childIsBlock := false
		if schema != nil {
			childSchema, childIsBlock = schema.children[key]
		}
		// Inside ordinary map/object values (e.g. tags = { a = null }), preserve
		// explicit null entries rather than stripping them.
		cVal, cUnk, cHas := ctyToScoped(ev, childIsBlock, childSchema, joinBlockPath(prefix, key), openBlocks)
		if cHas {
			out[key] = cVal
		}
		if cUnk != nil {
			unkMap[key] = cUnk
		}
	}
	if len(unkMap) == 0 {
		return out, nil, true
	}
	return out, unkMap, true
}

func ctyFallbackToScoped(v cty.Value) (val, unk any, hasVal bool) {
	raw, err := ctyjson.Marshal(v, v.Type())
	if err != nil {
		return nil, true, false
	}
	var decoded any
	if err := unmarshalJSON(raw, &decoded); err != nil {
		return nil, true, false
	}
	return decoded, nil, true
}

const maxScopedExactNumBinExp = 512

// ScalarToGo is the value a known string, bool or number takes in scoped input:
// a string, a bool, an int64 when the number is exact, else its decimal
// json.Number. ok is false for another type and for a number whose exponent
// is too large to render exactly, which is unknown to the rules.
func ScalarToGo(v cty.Value) (val any, ok bool) {
	switch v.Type() {
	case cty.String:
		return v.AsString(), true
	case cty.Bool:
		return v.True(), true
	case cty.Number:
		bf := v.AsBigFloat()
		if bf.IsInt() {
			if i64, acc := bf.Int64(); acc == big.Exact {
				return i64, true
			}
		}
		if bf.Sign() != 0 {
			// Avoid big.Float.Text building an exponent-sized decimal
			// intermediate (or rounding) on extreme values like 1e-1000000.
			if exp := bf.MantExp(nil); exp < -maxScopedExactNumBinExp || exp > maxScopedExactNumBinExp {
				return nil, false
			}
		}
		return json.Number(bf.Text('g', -1)), true
	}
	return nil, false
}

func scopedEvalContext(r *ResolvedResource) *hcl.EvalContext {
	if r == nil || r.Scope == nil || r.Scope.evalCtx == nil {
		return nil
	}
	base := r.Scope.evalCtx
	if r.documentScope != nil && r.documentScope.file != nil && len(r.documentScope.file.bindings) > 0 {
		child := base.NewChild()
		child.Variables = r.documentScope.file.bindings
		base = child
	} else if r.Scope.fileInputs != nil && r.DefinedIn != "" {
		if fileVars, ok := r.Scope.fileInputs.files[r.DefinedIn]; ok {
			child := base.NewChild()
			child.Variables = map[string]cty.Value{rootVar: fileVars}
			base = child
		}
	}
	iter := documentIteration(r)
	if len(iter) == 0 {
		return base
	}
	child := base.NewChild()
	child.Variables = iter
	return child
}

// computeProviderDefaultTags computes the immutable default_tags (AWS) or
// default_labels (GCP) map and unknown mask once per ProviderConfig.
func computeProviderDefaultTags(p *ProviderConfig) (tags map[string]any, unk any) {
	if p == nil {
		return nil, nil
	}
	if hasOpenDynamicProviderBlock(p, "default_tags") {
		return nil, true
	}
	if dtVal, ok := p.Attributes["default_tags"]; ok {
		return extractProviderDefaultTags(dtVal)
	}
	if dlVal, ok := p.Attributes["default_labels"]; ok {
		val, dlUnk, hasVal := ctyToScoped(dlVal, false, nil, "", nil)
		if hasVal {
			if m, ok := val.(map[string]any); ok {
				return m, dlUnk
			}
		}
		return nil, dlUnk
	}
	return nil, nil
}

func hasOpenDynamicProviderBlock(p *ProviderConfig, genType string) bool {
	if p == nil {
		return false
	}
	if dynVal, ok := p.Attributes[blockTypeDynamic]; ok {
		dynVal, _ = dynVal.UnmarkDeep()
		if dynVal.IsKnown() && !dynVal.IsNull() && (dynVal.Type().IsObjectType() || dynVal.Type().IsMapType()) {
			if _, has := dynVal.AsValueMap()[genType]; has {
				return true
			}
		}
	}
	if p.Body != nil {
		for _, b := range p.Body.Blocks {
			if b.Type == blockTypeDynamic && dynamicblock.GeneratedType(b) == genType {
				count, tracked := p.DynamicCounts[b]
				if !tracked || count == keptAsWritten {
					return true
				}
			}
		}
	}
	return false
}

func extractProviderDefaultTags(dtVal cty.Value) (tags map[string]any, unk any) {
	val, dtUnk, hasVal := ctyToScoped(dtVal, true, nil, "", nil)
	if !hasVal {
		if dtUnk != nil {
			return nil, true
		}
		return nil, nil
	}
	blocks, ok := val.([]any)
	if !ok {
		return nil, dtUnk
	}
	merged := make(map[string]any)
	mergedUnk := make(map[string]any)
	unkAll := false
	for i, elem := range blocks {
		if m, ok := elem.(map[string]any); ok {
			if tm, ok := m["tags"].(map[string]any); ok {
				maps.Copy(merged, tm)
			}
		}
		if elemUnk := providerBlockTagsUnknown(dtUnk, i); elemUnk != nil {
			switch u := elemUnk.(type) {
			case bool:
				if u {
					unkAll = true
				}
			case map[string]any:
				maps.Copy(mergedUnk, u)
			}
		}
	}
	if unkAll {
		return merged, true
	}
	if len(mergedUnk) > 0 {
		return merged, mergedUnk
	}
	return merged, nil
}

func providerBlockTagsUnknown(dtUnk any, idx int) any {
	if dtUnk == nil {
		return nil
	}
	if b, ok := dtUnk.(bool); ok && b {
		return true
	}
	arr, ok := dtUnk.([]any)
	if !ok || idx >= len(arr) || arr[idx] == nil {
		return nil
	}
	if b, ok := arr[idx].(bool); ok && b {
		return true
	}
	m, ok := arr[idx].(map[string]any)
	if !ok {
		return nil
	}
	return m["tags"]
}

// attachEffectiveTags computes `computed.effective_tags` (and its uncertainty
// in `computedUnknowns["effective_tags"]`) by merging cached provider defaults
// with resource `tags`/`labels`. Unknown resource keys mask known provider
// defaults and are never published in both known and unknown output.
func attachEffectiveTags(r *ResolvedResource, attrs, unknowns, computed, computedUnknowns map[string]any) {
	if r == nil || r.Data {
		return
	}
	var provTags map[string]any
	var provUnk any
	if r.Provider != nil {
		provTags, provUnk = r.Provider.DefaultTags()
	}

	tagAttr := resolveResourceTagAttr(r, attrs, unknowns)
	resTags, hasResTags := attrs[tagAttr].(map[string]any)
	resUnk := unknowns[tagAttr]
	if !hasResTags && resUnk == nil && len(provTags) == 0 && provUnk == nil {
		return
	}

	merged := mergeEffectiveTagMaps(provTags, resTags)
	unkAll, unkKeys := mergeEffectiveTagUnknowns(merged, resTags, provUnk, resUnk)

	if len(merged) > 0 || (!unkAll && len(unkKeys) == 0) {
		computed["effective_tags"] = merged
	}
	if unkAll {
		computedUnknowns["effective_tags"] = true
	} else if len(unkKeys) > 0 {
		computedUnknowns["effective_tags"] = unkKeys
	}
}

func resolveResourceTagAttr(r *ResolvedResource, attrs, unknowns map[string]any) string {
	isGoogle := strings.HasPrefix(r.Type, "google_") || (r.Provider != nil && r.Provider.Name == "google")
	if isGoogle {
		return scopedAttrLabels
	}
	if _, hasTags := attrs[scopedAttrTags]; hasTags || unknowns[scopedAttrTags] != nil {
		return scopedAttrTags
	}
	if _, hasLabels := attrs[scopedAttrLabels]; hasLabels || unknowns[scopedAttrLabels] != nil {
		return scopedAttrLabels
	}
	return scopedAttrTags
}

func mergeEffectiveTagMaps(provTags, resTags map[string]any) map[string]any {
	merged := make(map[string]any, len(provTags)+len(resTags))
	maps.Copy(merged, provTags)
	for k, v := range resTags {
		if v == nil {
			delete(merged, k)
			continue
		}
		merged[k] = v
	}
	return merged
}

func mergeEffectiveTagUnknowns(
	merged, resTags map[string]any,
	provUnk, resUnk any,
) (unkAll bool, unkKeys map[string]any) {
	unkKeys = make(map[string]any)
	if applyProviderTagUnknowns(merged, resTags, provUnk, unkKeys) {
		unkAll = true
	}
	if applyResourceTagUnknowns(merged, resUnk, unkKeys) {
		unkAll = true
	}
	return unkAll, unkKeys
}

func applyProviderTagUnknowns(merged, resTags map[string]any, provUnk any, unkKeys map[string]any) bool {
	switch u := provUnk.(type) {
	case bool:
		return u
	case map[string]any:
		unkAll, _ := u[scopedDynamicKey].(bool)
		for k, ku := range u {
			if k == scopedDynamicKey {
				continue
			}
			if _, overridden := resTags[k]; !overridden {
				delete(merged, k)
				unkKeys[k] = ku
			}
		}
		return unkAll
	}
	return false
}

func applyResourceTagUnknowns(merged map[string]any, resUnk any, unkKeys map[string]any) bool {
	switch u := resUnk.(type) {
	case bool:
		if u {
			clear(merged)
		}
		return u
	case map[string]any:
		unkAll, _ := u[scopedDynamicKey].(bool)
		if unkAll {
			clear(merged)
		}
		for k, ku := range u {
			if k == scopedDynamicKey {
				continue
			}
			delete(merged, k)
			unkKeys[k] = ku
		}
		return unkAll
	}
	return false
}
