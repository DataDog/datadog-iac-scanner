/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package tfeval

import (
	"context"
	"slices"
	"strings"

	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/dynamicblock"
	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
)

const (
	maxLiteralCandidates = 4
	maxRefTraceDepth     = 16
)

// ScopedIncomplete records exact per-unit uncertainty for absence checks so
// unrelated resource types do not suppress each other.
type ScopedIncomplete struct {
	Parse bool
	Types map[string]bool
	Refs  map[string]bool
}

// Empty reports whether no completeness flags are set.
func (s ScopedIncomplete) Empty() bool {
	return !s.Parse && len(s.Types) == 0 && len(s.Refs) == 0
}

// MarkType marks resType as having uncertain cardinality in this unit.
func (s *ScopedIncomplete) MarkType(resType string) {
	if resType == "" {
		return
	}
	if s.Types == nil {
		s.Types = make(map[string]bool)
	}
	s.Types[resType] = true
}

// MarkRef marks `"<fromType>.<attrPath>"` as having an unresolved reference.
func (s *ScopedIncomplete) MarkRef(fromType, attrPath string) {
	if fromType == "" || attrPath == "" {
		return
	}
	if s.Refs == nil {
		s.Refs = make(map[string]bool)
	}
	s.Refs[fromType+"."+attrPath] = true
}

// TypedEdgeMap maps targetType -> attrPath -> sorted canonical target IDs
// (for forward edges) or fromType -> attrPath -> sorted source IDs (for reverse
// edges).
type TypedEdgeMap = map[string]map[string][]string

// ScopedEdgeGraph holds all confirmed and inferred forward and reverse edges
// for a single evaluated Terraform root.
type ScopedEdgeGraph struct {
	RefsByIndex               []TypedEdgeMap
	InferredRefsByIndex       []TypedEdgeMap
	ReferencedByIndex         []TypedEdgeMap
	InferredReferencedByIndex []TypedEdgeMap
	Incomplete                ScopedIncomplete
}

// AddTypedEdge inserts id into m[outer][inner] keeping the slice deduplicated
// and sorted.
func AddTypedEdge(m *TypedEdgeMap, outer, inner, id string) {
	if outer == "" || inner == "" || id == "" {
		return
	}
	if *m == nil {
		*m = make(TypedEdgeMap)
	}
	innerMap := (*m)[outer]
	if innerMap == nil {
		innerMap = make(map[string][]string)
		(*m)[outer] = innerMap
	}
	if !slices.Contains(innerMap[inner], id) {
		innerMap[inner] = append(innerMap[inner], id)
		slices.Sort(innerMap[inner])
	}
}

// InvertTypedEdges builds reverse-adjacency maps (`fromType -> attrPath ->
// [sourceID]`) from forward maps (`targetType -> attrPath -> [targetID]`).
// When conditional[srcIdx] is true, edges from that conditional resource are
// placed into conditionalOut (if non-nil) rather than confirmed reverse edges
// so rules do not need to dynamically look up `input.resources[fromType][id]`
// just to check whether a referrer's existence is uncertain.
func InvertTypedEdges(
	ids []string,
	types []string,
	conditional []bool,
	forward []TypedEdgeMap,
	conditionalOut []TypedEdgeMap,
) []TypedEdgeMap {
	idxByID := make(map[string]int, len(ids))
	for i, id := range ids {
		idxByID[id] = i
	}
	reverse := make([]TypedEdgeMap, len(ids))
	for srcIdx, fwd := range forward {
		if len(fwd) == 0 {
			continue
		}
		srcID := ids[srcIdx]
		srcType := types[srcIdx]
		isCond := srcIdx < len(conditional) && conditional[srcIdx] && conditionalOut != nil
		for _, byAttr := range fwd {
			for attrPath, targetIDs := range byAttr {
				for _, targetID := range targetIDs {
					if targetIdx, ok := idxByID[targetID]; ok {
						if isCond {
							AddTypedEdge(&conditionalOut[targetIdx], srcType, attrPath, srcID)
						} else {
							AddTypedEdge(&reverse[targetIdx], srcType, attrPath, srcID)
						}
					}
				}
			}
		}
	}
	return reverse
}

// HasTypedEdgeForAttr reports whether m (`targetType -> attrPath -> [id]`)
// already contains any target IDs recorded for attrPath across any target type.
func HasTypedEdgeForAttr(m TypedEdgeMap, attrPath string) bool {
	for _, byAttr := range m {
		if len(byAttr[attrPath]) > 0 {
			return true
		}
	}
	return false
}

// LiteralCandidate is one cross-type literal-name reference match.
type LiteralCandidate struct {
	ID   string
	Type string
}

// LiteralCandidateIndex indexes resources by their known literal `bucket` and
// `name` strings for cross-type inferred reference matching, tracking truncated
// candidate lists so exhausted lookups fail safe via open_refs.
type LiteralCandidateIndex struct {
	byLiteral map[string][]LiteralCandidate
	truncated map[string]bool
}

// NewLiteralCandidateIndex creates an empty LiteralCandidateIndex.
func NewLiteralCandidateIndex() *LiteralCandidateIndex {
	return &LiteralCandidateIndex{
		byLiteral: make(map[string][]LiteralCandidate),
		truncated: make(map[string]bool),
	}
}

// Add registers a candidate resource ID/type for literal name s.
func (l *LiteralCandidateIndex) Add(s, id, resType string) {
	if s == "" || id == "" {
		return
	}
	for _, existing := range l.byLiteral[s] {
		if existing.ID == id {
			return
		}
	}
	if len(l.byLiteral[s]) < maxLiteralCandidates {
		l.byLiteral[s] = append(l.byLiteral[s], LiteralCandidate{ID: id, Type: resType})
	} else {
		l.truncated[s] = true
	}
}

// Lookup returns cross-type candidates matching literal s (excluding selfID and
// selfType), along with whether the candidate bucket was truncated.
func (l *LiteralCandidateIndex) Lookup(s, selfType, selfID string) (targets []LiteralCandidate, truncated bool) {
	if s == "" {
		return nil, false
	}
	for _, c := range l.byLiteral[s] {
		if c.ID == selfID || c.Type == selfType {
			continue
		}
		targets = append(targets, c)
	}
	return targets, l.truncated[s]
}

// ScopedResourceType returns the canonical scoped type key for r (`<type>` for
// managed resources, `data.<type>` for data sources).
func ScopedResourceType(r *ResolvedResource) string {
	if r.Data {
		return KindData + "." + r.Type
	}
	return r.Type
}

// ResolveScopedRefs resolves resource-to-resource references for every resource
// in a single evaluated Terraform root.
func ResolveScopedRefs(
	ctx context.Context,
	resources []ResolvedResource,
) ScopedEdgeGraph {
	ids, hasDups := AssignScopedIDs(resources)
	return ResolveScopedRefsWithIDs(ctx, ids, hasDups, resources)
}

// ResolveScopedRefsWithIDs resolves confirmed and inferred references using
// pre-computed canonical IDs from AssignScopedIDs.
func ResolveScopedRefsWithIDs(
	ctx context.Context,
	resIDs []string,
	hasDuplicateIDs bool,
	resources []ResolvedResource,
) ScopedEdgeGraph {
	idx := newRootRefIndex(resources, resIDs)
	graph := ScopedEdgeGraph{
		RefsByIndex:         make([]TypedEdgeMap, len(resources)),
		InferredRefsByIndex: make([]TypedEdgeMap, len(resources)),
		Incomplete:          ScopedIncomplete{Parse: hasDuplicateIDs},
	}
	types := make([]string, len(resources))
	conditional := make([]bool, len(resources))

	for i := range resources {
		if ctx.Err() != nil {
			break
		}
		r := &resources[i]
		resType := ScopedResourceType(r)
		types[i] = resType
		if HasUnknownCardinality(r) {
			conditional[i] = true
			graph.Incomplete.MarkType(resType)
		}
		evalCtx := scopedEvalContext(r)
		resolveSingleResourceRefs(idx, r, resIDs[i], resType, evalCtx, &graph.RefsByIndex[i], &graph.InferredRefsByIndex[i], &graph.Incomplete)
	}

	graph.InferredReferencedByIndex = InvertTypedEdges(resIDs, types, nil, graph.InferredRefsByIndex, nil)
	graph.ReferencedByIndex = InvertTypedEdges(resIDs, types, conditional, graph.RefsByIndex, graph.InferredReferencedByIndex)
	attachRootOutputReverseEdges(idx, resIDs, &graph)
	return graph
}

// attachRootOutputReverseEdges traces root-module `output` value expressions
// and records `"output" -> "value" -> ["output.<name>"]` reverse edges on every
// exported target resource so unused-resource rules (e.g. security groups)
// recognize resources exported to external stacks without needing a separate
// top-level outputs payload.
func attachRootOutputReverseEdges(idx *rootRefIndex, resIDs []string, graph *ScopedEdgeGraph) {
	rootScope := idx.scopeByModule[""]
	if rootScope == nil || len(rootScope.Outputs) == 0 {
		return
	}
	idxByID := make(map[string]int, len(resIDs))
	for i, id := range resIDs {
		idxByID[id] = i
	}
	rootCtx := scopeEvalContext(rootScope)
	for outName, expr := range rootScope.Outputs {
		targets, open := idx.traceExpr("", expr, nil, rootCtx, make(map[string]bool), 0)
		for _, targetID := range targets {
			if targetIdx, ok := idxByID[targetID]; ok {
				AddTypedEdge(&graph.ReferencedByIndex[targetIdx], KindOutput, "value", KindOutput+"."+outName)
			}
		}
		if open {
			graph.Incomplete.MarkRef(KindOutput, "value")
		}
	}
}

func resolveSingleResourceRefs(
	idx *rootRefIndex,
	r *ResolvedResource,
	selfID string,
	resType string,
	evalCtx *hcl.EvalContext,
	confirmed *TypedEdgeMap,
	inferred *TypedEdgeMap,
	incomplete *ScopedIncomplete,
) {
	if r.Body != nil {
		if feAttr := r.Body.Attributes[metaArgForEach]; feAttr != nil {
			idx.curForEachExpr = feAttr.Expr
			idx.curInstanceKey = r.InstanceKey
			idx.curForEachModAddr = r.ModuleAddress
			defer func() {
				idx.curForEachExpr = nil
				idx.curInstanceKey = cty.NilVal
				idx.curForEachModAddr = ""
			}()
		}
		isJSON := strings.HasSuffix(strings.ToLower(r.DefinedIn), ".json")
		traceBodyRefs(idx, r.ModuleAddress, r.Body, r.DynamicCounts, "", evalCtx, resType, isJSON, confirmed, inferred, incomplete)
	}
	resolveLiteralFallbackRefs(idx, r, selfID, resType, *confirmed, inferred, incomplete)
}

func traceBodyRefs(
	idx *rootRefIndex,
	modAddr string,
	body *hclsyntax.Body,
	counts DynamicCounts,
	prefix string,
	evalCtx *hcl.EvalContext,
	resType string,
	isJSON bool,
	confirmed *TypedEdgeMap,
	inferred *TypedEdgeMap,
	incomplete *ScopedIncomplete,
) {
	if body == nil {
		return
	}
	for attrName, attr := range body.Attributes {
		if prefix == "" && isMetaAttr(attrName) {
			continue
		}
		attrPath := joinBlockPath(prefix, attrName)
		if isJSON && traceJSONNestedBlockAttrRef(idx, modAddr, attrName, attrPath, attr.Expr, evalCtx, resType, confirmed, inferred, incomplete) {
			continue
		}
		traceAttrRef(idx, modAddr, attrPath, attr.Expr, evalCtx, resType, confirmed, inferred, incomplete)
	}
	for _, b := range body.Blocks {
		if b.Type == blockTypeDynamic {
			gen := dynamicblock.GeneratedType(b)
			if gen == "" {
				continue
			}
			count, tracked := counts[b]
			if tracked && count == 0 {
				continue
			}
			// Dynamic block content may depend on per-iteration bindings that
			// cannot be correlated without re-running dynamic expansion; mark
			// any attribute inside the dynamic block that references variables
			// as open so absence rules never false-positive.
			if content := dynamicContentBody(b); content != nil {
				markDynamicContentRefsOpen(content, joinBlockPath(prefix, gen), resType, incomplete)
			}
			continue
		}
		traceBodyRefs(idx, modAddr, b.Body, counts, joinBlockPath(prefix, b.Type), evalCtx, resType, isJSON, confirmed, inferred, incomplete)
	}
}

// isJSONOrdinaryMapAttr reports attribute names that represent free-form maps
// rather than nested Terraform blocks in .tf.json files (where Terraform JSON
// syntax is otherwise schema-ambiguous between map attributes and nested
// blocks). References inside ordinary maps stay anchored at the map attribute
// path just like native HCL.
func isJSONOrdinaryMapAttr(resType, name string) bool {
	baseType := strings.TrimPrefix(resType, KindData+".")
	switch name {
	case "tags", "tags_all", "default_tags", "labels", "effective_labels",
		"annotations", "variables", "triggers", "triggers_replace",
		"match_labels", "node_selector", "selector", KindData, "string_data",
		"binary_data", "dimensions", "headers":
		return true
	case "environment":
		return baseType != "aws_lambda_function"
	case "metadata":
		return !strings.HasPrefix(baseType, "kubernetes_") && !strings.HasPrefix(baseType, "helm_")
	case "parameters":
		return strings.Contains(baseType, "cloudformation") || strings.Contains(baseType, "template_deployment")
	case "input":
		return baseType == "terraform_data"
	default:
		return false
	}
}

// traceJSONNestedBlockAttrRef descends into object or list-of-object attributes
// produced by jsonBodyToHCL for .tf.json files so nested block references (e.g.
// logging.target_bucket) and open-ref markers match native HCL paths. Returns
// false for ordinary maps/collection attributes or expressions with non-static
// keys so the caller traces the expression under attrPath.
func traceJSONNestedBlockAttrRef(
	idx *rootRefIndex,
	modAddr, attrName, attrPath string,
	expr hclsyntax.Expression,
	evalCtx *hcl.EvalContext,
	resType string,
	confirmed, inferred *TypedEdgeMap,
	incomplete *ScopedIncomplete,
) bool {
	if isJSONOrdinaryMapAttr(resType, attrName) {
		return false
	}
	switch e := expr.(type) {
	case *hclsyntax.ObjectConsExpr:
		return traceJSONObjectBlockRef(idx, modAddr, attrPath, e, evalCtx, resType, confirmed, inferred, incomplete)
	case *hclsyntax.TupleConsExpr:
		if len(e.Exprs) == 0 {
			return false
		}
		for _, elem := range e.Exprs {
			obj, ok := elem.(*hclsyntax.ObjectConsExpr)
			if !ok || !allStaticObjectKeys(obj, evalCtx) {
				return false
			}
		}
		for _, elem := range e.Exprs {
			obj := elem.(*hclsyntax.ObjectConsExpr)
			traceJSONObjectBlockRef(idx, modAddr, attrPath, obj, evalCtx, resType, confirmed, inferred, incomplete)
		}
		return true
	default:
		return false
	}
}

func allStaticObjectKeys(obj *hclsyntax.ObjectConsExpr, evalCtx *hcl.EvalContext) bool {
	if len(obj.Items) == 0 {
		return false
	}
	for _, item := range obj.Items {
		if k, ok := objectConsKeyString(item.KeyExpr, evalCtx); !ok || k == "" {
			return false
		}
	}
	return true
}

func traceJSONObjectBlockRef(
	idx *rootRefIndex,
	modAddr, attrPath string,
	obj *hclsyntax.ObjectConsExpr,
	evalCtx *hcl.EvalContext,
	resType string,
	confirmed, inferred *TypedEdgeMap,
	incomplete *ScopedIncomplete,
) bool {
	if !allStaticObjectKeys(obj, evalCtx) {
		return false
	}
	for _, item := range obj.Items {
		k, _ := objectConsKeyString(item.KeyExpr, evalCtx)
		nestedPath := joinBlockPath(attrPath, k)
		if traceJSONNestedBlockAttrRef(idx, modAddr, k, nestedPath, item.ValueExpr, evalCtx, resType, confirmed, inferred, incomplete) {
			continue
		}
		traceAttrRef(idx, modAddr, nestedPath, item.ValueExpr, evalCtx, resType, confirmed, inferred, incomplete)
	}
	return true
}

func traceAttrRef(
	idx *rootRefIndex,
	modAddr, attrPath string,
	expr hclsyntax.Expression,
	evalCtx *hcl.EvalContext,
	resType string,
	confirmed, inferred *TypedEdgeMap,
	incomplete *ScopedIncomplete,
) {
	targets, inferredTargets, open := idx.traceExprWithInferred(modAddr, expr, nil, evalCtx, make(map[string]bool), 0)
	for _, targetID := range targets {
		if targetType, ok := idx.typeByID[targetID]; ok {
			AddTypedEdge(confirmed, targetType, attrPath, targetID)
		}
	}
	for _, targetID := range inferredTargets {
		if targetType, ok := idx.typeByID[targetID]; ok {
			AddTypedEdge(inferred, targetType, attrPath, targetID)
		}
	}
	if open {
		incomplete.MarkRef(resType, attrPath)
	}
}

func markDynamicContentRefsOpen(body *hclsyntax.Body, prefix, resType string, incomplete *ScopedIncomplete) {
	if body == nil {
		return
	}
	for attrName, attr := range body.Attributes {
		if exprHasReferenceVars(attr.Expr) {
			incomplete.MarkRef(resType, joinBlockPath(prefix, attrName))
		}
	}
	for _, b := range body.Blocks {
		if b.Type == blockTypeDynamic {
			if gen := dynamicblock.GeneratedType(b); gen != "" {
				markDynamicContentRefsOpen(dynamicContentBody(b), joinBlockPath(prefix, gen), resType, incomplete)
			}
			continue
		}
		markDynamicContentRefsOpen(b.Body, joinBlockPath(prefix, b.Type), resType, incomplete)
	}
}

func resolveLiteralFallbackRefs(
	idx *rootRefIndex,
	r *ResolvedResource,
	selfID string,
	resType string,
	confirmed TypedEdgeMap,
	inferred *TypedEdgeMap,
	incomplete *ScopedIncomplete,
) {
	for attrName, val := range r.Attributes {
		unmarked, _ := val.UnmarkDeep()
		isScalar := unmarked.IsKnown() && !unmarked.IsNull() && unmarked.Type() == cty.String
		if isScalar && HasTypedEdgeForAttr(confirmed, attrName) {
			continue
		}
		for _, s := range extractKnownStrings(val) {
			applyLiteralFallbackString(idx, s, attrName, selfID, resType, confirmed, inferred, incomplete)
		}
	}
}

func extractKnownStrings(val cty.Value) []string {
	unmarked, _ := val.UnmarkDeep()
	if !unmarked.IsKnown() || unmarked.IsNull() {
		return nil
	}
	ty := unmarked.Type()
	if ty == cty.String {
		if s := unmarked.AsString(); s != "" {
			return []string{s}
		}
		return nil
	}
	if !ty.IsListType() && !ty.IsTupleType() && !ty.IsSetType() {
		return nil
	}
	var out []string
	for it := unmarked.ElementIterator(); it.Next(); {
		_, ev := it.Element()
		ev, _ = ev.UnmarkDeep()
		if ev.IsKnown() && !ev.IsNull() && ev.Type() == cty.String {
			if s := ev.AsString(); s != "" {
				out = append(out, s)
			}
		}
	}
	return out
}

func applyLiteralFallbackString(
	idx *rootRefIndex,
	s, attrName, selfID, resType string,
	confirmed TypedEdgeMap,
	inferred *TypedEdgeMap,
	incomplete *ScopedIncomplete,
) {
	cands, truncated := idx.literals.Lookup(s, resType, selfID)
	switch len(cands) {
	case 1:
		if truncated {
			incomplete.MarkRef(resType, attrName)
		} else if !slices.Contains(confirmed[cands[0].Type][attrName], cands[0].ID) {
			AddTypedEdge(inferred, cands[0].Type, attrName, cands[0].ID)
		}
	case 0:
		if truncated {
			incomplete.MarkRef(resType, attrName)
		}
	default:
		incomplete.MarkRef(resType, attrName)
	}
}

type indexedResource struct {
	res *ResolvedResource
	id  string
}

type childCallRecord struct {
	childAddr string
	callSite  CallSite
}

type rootRefIndex struct {
	byModuleBlock         map[string]map[string][]indexedResource
	typeByID              map[string]string
	duplicateIDs          map[string]bool
	scopeByModule         map[string]*ModuleScope
	callSiteByChild       map[string]CallSite
	parentByModule        map[string]string
	childrenByParentLabel map[string]map[string][]childCallRecord
	literals              *LiteralCandidateIndex
	walkedScopes          map[string]bool
	curForEachExpr        hclsyntax.Expression
	curInstanceKey        cty.Value
	curForEachModAddr     string
}

func newRootRefIndex(resources []ResolvedResource, resIDs []string) *rootRefIndex {
	idx := &rootRefIndex{
		byModuleBlock:         make(map[string]map[string][]indexedResource),
		typeByID:              make(map[string]string, len(resources)),
		duplicateIDs:          make(map[string]bool),
		scopeByModule:         make(map[string]*ModuleScope),
		callSiteByChild:       make(map[string]CallSite),
		parentByModule:        make(map[string]string),
		childrenByParentLabel: make(map[string]map[string][]childCallRecord),
		literals:              NewLiteralCandidateIndex(),
		walkedScopes:          make(map[string]bool),
	}
	baseCounts := make(map[string]int, len(resources))
	for i := range resources {
		baseCounts[CanonicalAddress(&resources[i])]++
	}
	for i := range resources {
		if baseCounts[CanonicalAddress(&resources[i])] > 1 {
			idx.duplicateIDs[resIDs[i]] = true
		}
		idx.registerResource(&resources[i], resIDs[i])
	}
	return idx
}

func (idx *rootRefIndex) registerResource(r *ResolvedResource, resID string) {
	kind := KindResource
	resType := ScopedResourceType(r)
	if r.Data {
		kind = KindData
	}
	idx.typeByID[resID] = resType

	base := ResourceBaseName(r.Name)
	blockKey := kind + "." + r.Type + "." + base
	if idx.byModuleBlock[r.ModuleAddress] == nil {
		idx.byModuleBlock[r.ModuleAddress] = make(map[string][]indexedResource)
	}
	idx.byModuleBlock[r.ModuleAddress][blockKey] = append(
		idx.byModuleBlock[r.ModuleAddress][blockKey],
		indexedResource{res: r, id: resID},
	)

	idx.registerProvenance(r.ModuleAddress, r.Scope, r.CallChain)

	if !r.Data {
		for _, nameAttr := range [...]string{scopedAttrBucket, scopedAttrName} {
			val, ok := r.Attributes[nameAttr]
			if !ok {
				continue
			}
			val, _ = val.UnmarkDeep()
			if !val.IsKnown() || val.IsNull() || val.Type() != cty.String {
				continue
			}
			idx.literals.Add(val.AsString(), resID, resType)
		}
	}
}

// registerProvenance walks both the resource's CallChain and evaluated child
// ModuleScopes once per module address so output-only child modules (with zero
// resources) are indexed identically to resource-bearing modules.
func (idx *rootRefIndex) registerProvenance(modAddr string, scope *ModuleScope, chain []CallSite) {
	parentAddr := ""
	for i := range chain {
		hop := &chain[i]
		if hop.Caller != nil {
			idx.indexScope(parentAddr, hop.Caller)
		}
		childAddr := idx.recordCallHop(parentAddr, hop)
		parentAddr = childAddr
	}
	if scope != nil {
		idx.indexScope(modAddr, scope)
	}
}

func (idx *rootRefIndex) indexScope(modAddr string, scope *ModuleScope) {
	if scope == nil {
		return
	}
	if idx.scopeByModule[modAddr] == nil {
		idx.scopeByModule[modAddr] = scope
	}
	if idx.walkedScopes[modAddr] {
		return
	}
	idx.walkedScopes[modAddr] = true
	for i := range scope.childCalls {
		cc := &scope.childCalls[i]
		childAddr := idx.recordCallHop(modAddr, &cc.callSite)
		if cc.scope != nil {
			idx.indexScope(childAddr, cc.scope)
		}
	}
}

func (idx *rootRefIndex) recordCallHop(parentAddr string, hop *CallSite) string {
	inst := moduleInstance{key: hop.InstanceKey}
	if hop.InstanceKey != cty.NilVal && !hop.InstanceKey.IsKnown() {
		inst.unknownKey = true
	}
	childAddr := inst.address(parentAddr, hop.ModuleName)
	if _, seen := idx.callSiteByChild[childAddr]; !seen {
		idx.callSiteByChild[childAddr] = *hop
		idx.parentByModule[childAddr] = parentAddr
		if idx.childrenByParentLabel[parentAddr] == nil {
			idx.childrenByParentLabel[parentAddr] = make(map[string][]childCallRecord)
		}
		idx.childrenByParentLabel[parentAddr][hop.ModuleName] = append(
			idx.childrenByParentLabel[parentAddr][hop.ModuleName],
			childCallRecord{childAddr: childAddr, callSite: *hop},
		)
	}
	return childAddr
}

// traceExprWithInferred resolves confirmed targets plus block-scoped inferred
// targets (e.g. indexing into a known block whose count/for_each is partially
// unknown so only that block's placeholder is marked inferred without setting
// root-wide incomplete.refs for unrelated resources).
func (idx *rootRefIndex) traceExprWithInferred(
	modAddr string,
	expr hclsyntax.Expression,
	tail hcl.Traversal,
	evalCtx *hcl.EvalContext,
	visited map[string]bool,
	depth int,
) (targets, inferred []string, open bool) {
	if tuple, ok := expr.(*hclsyntax.TupleConsExpr); ok && len(tail) == 0 {
		for _, elem := range tuple.Exprs {
			t, inf, o := idx.traceExprWithInferred(modAddr, elem, nil, evalCtx, visited, depth+1)
			targets = appendUniqueStrings(targets, t)
			inferred = appendUniqueStrings(inferred, inf)
			if o {
				open = true
			}
		}
		return targets, inferred, open
	}
	if scopeTrav, ok := expr.(*hclsyntax.ScopeTraversalExpr); ok {
		full := appendTraversal(scopeTrav.Traversal, tail)
		if inf, handled := idx.traceBlockWithUnknownKey(modAddr, full); handled {
			return nil, inf, false
		}
	}
	targets, open = idx.traceExpr(modAddr, expr, tail, evalCtx, visited, depth)
	return targets, nil, open
}

func appendUniqueStrings(dst, src []string) []string {
	for _, s := range src {
		if !slices.Contains(dst, s) {
			dst = append(dst, s)
		}
	}
	return dst
}

// traceBlockWithUnknownKey handles `resource_type.label[key].id` when `label`
// exists in modAddr as an unknown-cardinality placeholder: the expression can
// only ever target that block, so emitting it as an inferred edge avoids
// poisoning root-wide incomplete.refs for unrelated resources of the same type.
func (idx *rootRefIndex) traceBlockWithUnknownKey(modAddr string, trav hcl.Traversal) (inferred []string, handled bool) {
	kind := KindResource
	steps := trav
	if len(steps) >= 3 && steps.RootName() == KindData {
		kind = KindData
		steps = steps[1:]
	}
	if len(steps) < 3 {
		return nil, false
	}
	if _, isIdx := steps[2].(hcl.TraverseIndex); !isIdx {
		return nil, false
	}
	typeName := traversalStepName(steps[0])
	baseName := traversalStepName(steps[1])
	if typeName == "" || baseName == "" {
		return nil, false
	}
	cands := idx.byModuleBlock[modAddr][kind+"."+typeName+"."+baseName]
	if !hasAnyUnknownInstanceKey(cands) {
		return nil, false
	}
	if len(steps) > 3 {
		if attrName := traversalStepName(steps[3]); attrName != "" && !IsResourceIdentityAttrForType(typeName, attrName) {
			return nil, false
		}
	}
	for _, c := range cands {
		inferred = append(inferred, c.id)
	}
	return inferred, true
}

func hasAnyUnknownInstanceKey(cands []indexedResource) bool {
	for _, c := range cands {
		if c.res.InstanceKey != cty.NilVal && !c.res.InstanceKey.IsKnown() {
			return true
		}
	}
	return false
}

func (idx *rootRefIndex) traceExpr(
	modAddr string,
	expr hclsyntax.Expression,
	tail hcl.Traversal,
	evalCtx *hcl.EvalContext,
	visited map[string]bool,
	depth int,
) (targets []string, open bool) {
	if expr == nil || depth > maxRefTraceDepth {
		return nil, depth > maxRefTraceDepth
	}
	switch e := expr.(type) {
	case *hclsyntax.LiteralValueExpr:
		return nil, false
	case *hclsyntax.ParenthesesExpr:
		return idx.traceExpr(modAddr, e.Expression, tail, evalCtx, visited, depth+1)
	case *hclsyntax.ConditionalExpr:
		return idx.traceConditional(modAddr, e, tail, evalCtx, visited, depth)
	case *hclsyntax.ScopeTraversalExpr:
		return idx.traceTraversal(modAddr, appendTraversal(e.Traversal, tail), evalCtx, visited, depth)
	case *hclsyntax.RelativeTraversalExpr:
		return idx.traceExpr(modAddr, e.Source, appendTraversal(e.Traversal, tail), evalCtx, visited, depth+1)
	case *hclsyntax.SplatExpr:
		return idx.traceSplatExpr(modAddr, e, tail, evalCtx, visited, depth)
	case *hclsyntax.IndexExpr:
		return idx.traceIndexExpr(modAddr, e, tail, evalCtx, visited, depth)
	case *hclsyntax.ObjectConsExpr:
		return idx.traceObjectCons(modAddr, e, tail, evalCtx, visited, depth)
	case *hclsyntax.TupleConsExpr:
		return idx.traceTupleCons(modAddr, e, tail, evalCtx, visited, depth)
	case *hclsyntax.TemplateExpr, *hclsyntax.TemplateWrapExpr:
		return idx.traceTemplateExpr(modAddr, e, tail, evalCtx, visited, depth)
	default:
		if exprHasReferenceVars(expr) {
			return nil, true
		}
		return nil, false
	}
}

func (idx *rootRefIndex) traceSplatExpr(
	modAddr string,
	e *hclsyntax.SplatExpr,
	tail hcl.Traversal,
	evalCtx *hcl.EvalContext,
	visited map[string]bool,
	depth int,
) ([]string, bool) {
	if len(tail) > 0 {
		// An outer selector after a splat (e.g. `(aws_security_group.g[*].id)[0]`)
		// narrows the splat result; mark open rather than confirming every instance.
		return nil, true
	}
	var splatTail hcl.Traversal
	switch each := e.Each.(type) {
	case *hclsyntax.RelativeTraversalExpr:
		splatTail = append(hcl.Traversal{hcl.TraverseSplat{}}, each.Traversal...)
	case *hclsyntax.AnonSymbolExpr:
		splatTail = hcl.Traversal{hcl.TraverseSplat{}}
	default:
		// Complex each expressions (e.g. `g[*].tags[var.key]`) cannot be
		// proven statically; mark open rather than confirming every instance.
		return nil, true
	}
	return idx.traceExpr(modAddr, e.Source, splatTail, evalCtx, visited, depth+1)
}

func (idx *rootRefIndex) traceTemplateExpr(
	modAddr string,
	expr hclsyntax.Expression,
	tail hcl.Traversal,
	evalCtx *hcl.EvalContext,
	visited map[string]bool,
	depth int,
) ([]string, bool) {
	if wrap, ok := expr.(*hclsyntax.TemplateWrapExpr); ok {
		return idx.traceExpr(modAddr, wrap.Wrapped, tail, evalCtx, visited, depth+1)
	}
	if tmpl, ok := expr.(*hclsyntax.TemplateExpr); ok && len(tmpl.Parts) == 1 {
		return idx.traceExpr(modAddr, tmpl.Parts[0], tail, evalCtx, visited, depth+1)
	}
	if exprHasReferenceVars(expr) {
		return nil, true
	}
	return nil, false
}

func appendTraversal(head, tail hcl.Traversal) hcl.Traversal {
	if len(tail) == 0 {
		return head
	}
	out := make(hcl.Traversal, 0, len(head)+len(tail))
	out = append(out, head...)
	out = append(out, tail...)
	return out
}

func exprHasReferenceVars(expr hclsyntax.Expression) bool {
	if expr == nil {
		return false
	}
	for _, trav := range expr.Variables() {
		switch trav.RootName() {
		case rootPath, rootTerraform, metaArgCount, scopedRootSelf:
			continue
		default:
			return true
		}
	}
	return false
}

func (idx *rootRefIndex) traceConditional(
	modAddr string,
	e *hclsyntax.ConditionalExpr,
	tail hcl.Traversal,
	evalCtx *hcl.EvalContext,
	visited map[string]bool,
	depth int,
) ([]string, bool) {
	if evalCtx != nil {
		if condVal, diags := e.Condition.Value(evalCtx); !diags.HasErrors() && condVal != cty.NilVal {
			condVal, _ = condVal.UnmarkDeep()
			if condVal.IsKnown() && !condVal.IsNull() && condVal.Type() == cty.Bool {
				if condVal.True() {
					return idx.traceExpr(modAddr, e.TrueResult, tail, evalCtx, visited, depth+1)
				}
				return idx.traceExpr(modAddr, e.FalseResult, tail, evalCtx, visited, depth+1)
			}
		}
	}
	return nil, exprHasReferenceVars(e.TrueResult) || exprHasReferenceVars(e.FalseResult)
}

func (idx *rootRefIndex) traceIndexExpr(
	modAddr string,
	e *hclsyntax.IndexExpr,
	tail hcl.Traversal,
	evalCtx *hcl.EvalContext,
	visited map[string]bool,
	depth int,
) ([]string, bool) {
	if evalCtx != nil {
		if keyVal, diags := e.Key.Value(evalCtx); !diags.HasErrors() && keyVal != cty.NilVal {
			keyVal, _ = keyVal.UnmarkDeep()
			if keyVal.IsKnown() && !keyVal.IsNull() {
				step := hcl.TraverseIndex{Key: keyVal}
				combined := make(hcl.Traversal, 0, 1+len(tail))
				combined = append(combined, step)
				combined = append(combined, tail...)
				return idx.traceExpr(modAddr, e.Collection, combined, evalCtx, visited, depth+1)
			}
		}
	}
	return nil, true
}

func (idx *rootRefIndex) traceObjectCons(
	modAddr string,
	e *hclsyntax.ObjectConsExpr,
	tail hcl.Traversal,
	evalCtx *hcl.EvalContext,
	visited map[string]bool,
	depth int,
) ([]string, bool) {
	if len(tail) > 0 {
		if selected, ok := selectSingleStep(e, tail[0], evalCtx); ok {
			return idx.traceExpr(modAddr, selected, tail[1:], evalCtx, visited, depth+1)
		}
		return nil, true
	}
	// No selector tail (e.g. `output "net" { value = { sg = aws_security_group.g.id } }`):
	// trace surviving (last-write-wins) static-key entries plus any dynamic-key entries.
	lastIdx := make(map[string]int, len(e.Items))
	itemKeys := make([]string, len(e.Items))
	itemStatic := make([]bool, len(e.Items))
	for i, item := range e.Items {
		if kStr, ok := objectConsKeyString(item.KeyExpr, evalCtx); ok {
			itemKeys[i] = kStr
			itemStatic[i] = true
			lastIdx[kStr] = i
		}
	}
	var all []string
	anyOpen := false
	for i, item := range e.Items {
		if itemStatic[i] && lastIdx[itemKeys[i]] != i {
			continue
		}
		t, o := idx.traceExpr(modAddr, item.ValueExpr, nil, evalCtx, visited, depth+1)
		for _, id := range t {
			if !slices.Contains(all, id) {
				all = append(all, id)
			}
		}
		if o {
			anyOpen = true
		}
	}
	return all, anyOpen
}

func (idx *rootRefIndex) traceTupleCons(
	modAddr string,
	e *hclsyntax.TupleConsExpr,
	tail hcl.Traversal,
	evalCtx *hcl.EvalContext,
	visited map[string]bool,
	depth int,
) ([]string, bool) {
	if len(tail) > 0 {
		if selected, ok := selectSingleStep(e, tail[0], evalCtx); ok {
			return idx.traceExpr(modAddr, selected, tail[1:], evalCtx, visited, depth+1)
		}
		return nil, true
	}
	var all []string
	anyOpen := false
	for _, elem := range e.Exprs {
		t, o := idx.traceExpr(modAddr, elem, nil, evalCtx, visited, depth+1)
		for _, id := range t {
			if !slices.Contains(all, id) {
				all = append(all, id)
			}
		}
		if o {
			anyOpen = true
		}
	}
	return all, anyOpen
}

func (idx *rootRefIndex) traceTraversal(
	modAddr string,
	trav hcl.Traversal,
	evalCtx *hcl.EvalContext,
	visited map[string]bool,
	depth int,
) ([]string, bool) {
	if len(trav) < 2 {
		return nil, false
	}
	switch trav.RootName() {
	case KindLocal:
		return idx.traceLocalRef(modAddr, trav, evalCtx, visited, depth)
	case rootVar:
		return idx.traceVarRef(modAddr, trav, visited, depth)
	case KindModule:
		return idx.traceModuleOutputRef(modAddr, trav, visited, depth)
	case KindData:
		return idx.traceBlockRef(modAddr, KindData, trav[1:], visited, depth)
	case rootEach:
		return idx.traceEachRef(modAddr, trav, evalCtx, visited, depth)
	case rootPath, rootTerraform, metaArgCount, scopedRootSelf:
		return nil, false
	default:
		return idx.traceBlockRef(modAddr, KindResource, trav, visited, depth)
	}
}

const scopedAttrValue = "value"

func (idx *rootRefIndex) rebindForEach(r *ResolvedResource) func() {
	prevExpr := idx.curForEachExpr
	prevKey := idx.curInstanceKey
	prevMod := idx.curForEachModAddr
	if r != nil && r.Body != nil {
		if feAttr := r.Body.Attributes[metaArgForEach]; feAttr != nil {
			idx.curForEachExpr = feAttr.Expr
			idx.curInstanceKey = r.InstanceKey
			idx.curForEachModAddr = r.ModuleAddress
		} else {
			idx.curForEachExpr = nil
			idx.curInstanceKey = cty.NilVal
			idx.curForEachModAddr = ""
		}
	} else {
		idx.curForEachExpr = nil
		idx.curInstanceKey = cty.NilVal
		idx.curForEachModAddr = ""
	}
	return func() {
		idx.curForEachExpr = prevExpr
		idx.curInstanceKey = prevKey
		idx.curForEachModAddr = prevMod
	}
}

func (idx *rootRefIndex) traceEachRef(
	modAddr string,
	trav hcl.Traversal,
	evalCtx *hcl.EvalContext,
	visited map[string]bool,
	depth int,
) ([]string, bool) {
	if idx.curForEachExpr == nil || modAddr != idx.curForEachModAddr || len(trav) < 2 {
		return nil, true
	}
	attr, ok := trav[1].(hcl.TraverseAttr)
	if !ok || attr.Name != scopedAttrValue {
		return nil, true
	}
	if idx.curInstanceKey == cty.NilVal || idx.curInstanceKey.IsNull() || !idx.curInstanceKey.IsKnown() {
		return nil, true
	}
	key := modAddr + "::each.value"
	if visited[key] {
		return nil, true
	}
	visited[key] = true
	defer delete(visited, key)
	tail := append(hcl.Traversal{hcl.TraverseIndex{Key: idx.curInstanceKey}}, trav[2:]...)
	targets, open := idx.traceExpr(modAddr, idx.curForEachExpr, tail, evalCtx, visited, depth+1)
	if len(targets) > 0 && !open {
		return targets, false
	}
	return nil, true
}

func (idx *rootRefIndex) traceLocalRef(
	modAddr string,
	trav hcl.Traversal,
	evalCtx *hcl.EvalContext,
	visited map[string]bool,
	depth int,
) ([]string, bool) {
	restore := idx.rebindForEach(nil)
	defer restore()
	attr, ok := trav[1].(hcl.TraverseAttr)
	if !ok {
		return nil, true
	}
	key := modAddr + "::local." + attr.Name
	if visited[key] {
		return nil, true
	}
	scope := idx.scopeByModule[modAddr]
	if scope == nil || scope.Locals == nil {
		return nil, true
	}
	localExpr, exists := scope.Locals[attr.Name]
	if !exists {
		return nil, true
	}
	visited[key] = true
	defer delete(visited, key)
	localCtx := scopeEvalContext(scope)
	if localCtx == nil {
		localCtx = evalCtx
	}
	return idx.traceExpr(modAddr, localExpr, trav[2:], localCtx, visited, depth+1)
}

func selectSingleStep(expr hclsyntax.Expression, step hcl.Traverser, evalCtx *hcl.EvalContext) (hclsyntax.Expression, bool) {
	if p, ok := expr.(*hclsyntax.ParenthesesExpr); ok {
		return selectSingleStep(p.Expression, step, evalCtx)
	}
	switch e := expr.(type) {
	case *hclsyntax.ObjectConsExpr:
		wantKey, ok := traversalStringKey(step)
		if !ok {
			return nil, false
		}
		return selectObjectItem(e, wantKey, evalCtx)
	case *hclsyntax.TupleConsExpr:
		wantIdx, ok := traversalIntKey(step)
		if !ok || wantIdx < 0 || wantIdx >= len(e.Exprs) {
			return nil, false
		}
		return e.Exprs[wantIdx], true
	}
	return nil, false
}

func selectObjectItem(e *hclsyntax.ObjectConsExpr, wantKey string, evalCtx *hcl.EvalContext) (hclsyntax.Expression, bool) {
	var matched hclsyntax.Expression
	for _, item := range e.Items {
		kStr, ok := objectConsKeyString(item.KeyExpr, evalCtx)
		if !ok {
			// An unresolved key may shadow an earlier entry; bail out conservatively.
			return nil, false
		}
		if kStr == wantKey {
			// HCL evaluates duplicate object keys last-write-wins.
			matched = item.ValueExpr
		}
	}
	return matched, matched != nil
}

func objectConsKeyString(keyExpr hclsyntax.Expression, evalCtx *hcl.EvalContext) (string, bool) {
	if kw := hcl.ExprAsKeyword(keyExpr); kw != "" {
		return kw, true
	}
	if okw, ok := keyExpr.(*hclsyntax.ObjectConsKeyExpr); ok {
		keyExpr = okw.Wrapped
	}
	if evalCtx != nil {
		if v, diags := keyExpr.Value(evalCtx); !diags.HasErrors() && v != cty.NilVal {
			v, _ = v.UnmarkDeep()
			if v.IsKnown() && !v.IsNull() && v.Type() == cty.String {
				return v.AsString(), true
			}
		}
	}
	if lit, ok := keyExpr.(*hclsyntax.LiteralValueExpr); ok && lit.Val.IsKnown() && lit.Val.Type() == cty.String {
		return lit.Val.AsString(), true
	}
	return "", false
}

func traversalStringKey(step hcl.Traverser) (string, bool) {
	switch s := step.(type) {
	case hcl.TraverseAttr:
		return s.Name, true
	case hcl.TraverseIndex:
		k, _ := s.Key.UnmarkDeep()
		if k.IsKnown() && !k.IsNull() && k.Type() == cty.String {
			return k.AsString(), true
		}
	}
	return "", false
}

func traversalIntKey(step hcl.Traverser) (int, bool) {
	idxStep, ok := step.(hcl.TraverseIndex)
	if !ok {
		return 0, false
	}
	k, _ := idxStep.Key.UnmarkDeep()
	if !k.IsKnown() || k.IsNull() || k.Type() != cty.Number {
		return 0, false
	}
	bf := k.AsBigFloat()
	if !bf.IsInt() {
		return 0, false
	}
	i64, _ := bf.Int64()
	return int(i64), true
}

func (idx *rootRefIndex) varHasKnownValue(modAddr, name string, tail hcl.Traversal) bool {
	scope := idx.scopeByModule[modAddr]
	if scope == nil || scope.Var == cty.NilVal {
		return false
	}
	vars, _ := scope.Var.UnmarkDeep()
	if !vars.IsKnown() || vars.IsNull() || !vars.Type().IsObjectType() || !vars.Type().HasAttribute(name) {
		return false
	}
	v := stepCtyTraversal(vars.GetAttr(name), tail)
	v, _ = v.UnmarkDeep()
	return v.IsKnown()
}

func (idx *rootRefIndex) traceVarRef(
	modAddr string,
	trav hcl.Traversal,
	visited map[string]bool,
	depth int,
) ([]string, bool) {
	restore := idx.rebindForEach(nil)
	defer restore()
	attr, ok := trav[1].(hcl.TraverseAttr)
	if !ok {
		return nil, true
	}
	if modAddr == "" {
		return nil, !idx.varHasKnownValue(modAddr, attr.Name, trav[2:])
	}
	key := modAddr + "::var." + attr.Name
	if visited[key] {
		return nil, true
	}
	callSite, hasCall := idx.callSiteByChild[modAddr]
	if !hasCall || callSite.Body == nil {
		return nil, !idx.varHasKnownValue(modAddr, attr.Name, trav[2:])
	}
	argAttr := callSite.Body.Attributes[attr.Name]
	if argAttr == nil {
		return nil, !idx.varHasKnownValue(modAddr, attr.Name, trav[2:])
	}
	visited[key] = true
	defer delete(visited, key)
	parentAddr := idx.parentByModule[modAddr]
	parentCtx := scopeEvalContext(idx.scopeByModule[parentAddr])
	if parentCtx != nil && len(callSite.Iteration) > 0 {
		child := parentCtx.NewChild()
		child.Variables = callSite.Iteration
		parentCtx = child
	}
	return idx.traceExpr(parentAddr, argAttr.Expr, trav[2:], parentCtx, visited, depth+1)
}

func (idx *rootRefIndex) traceModuleOutputRef(
	modAddr string,
	trav hcl.Traversal,
	visited map[string]bool,
	depth int,
) ([]string, bool) {
	if len(trav) < 3 {
		return nil, true
	}
	modAttr, ok := trav[1].(hcl.TraverseAttr)
	if !ok {
		return nil, true
	}
	records := idx.childrenByParentLabel[modAddr][modAttr.Name]
	if len(records) == 0 {
		return nil, true
	}

	var matchedAddr string
	outStepIdx := 2
	if idxStep, isIndexed := trav[2].(hcl.TraverseIndex); isIndexed {
		outStepIdx = 3
		matchedAddr = matchChildByKey(records, idxStep.Key)
	} else if len(records) == 1 && records[0].callSite.InstanceKey == cty.NilVal {
		matchedAddr = records[0].childAddr
	}
	if matchedAddr == "" || len(trav) <= outStepIdx {
		return nil, true
	}
	outAttr, ok := trav[outStepIdx].(hcl.TraverseAttr)
	if !ok {
		return nil, true
	}
	key := matchedAddr + "::output." + outAttr.Name
	if visited[key] {
		return nil, true
	}
	outExpr := idx.findModuleOutputExpr(matchedAddr, outAttr.Name)
	if outExpr == nil {
		return nil, true
	}
	visited[key] = true
	defer delete(visited, key)
	childCtx := scopeEvalContext(idx.scopeByModule[matchedAddr])
	return idx.traceExpr(matchedAddr, outExpr, trav[outStepIdx+1:], childCtx, visited, depth+1)
}

func matchChildByKey(records []childCallRecord, keyVal cty.Value) string {
	keyVal, _ = keyVal.UnmarkDeep()
	if !keyVal.IsKnown() || keyVal.IsNull() {
		return ""
	}
	for i := range records {
		rec := &records[i]
		if rec.callSite.InstanceKey == cty.NilVal || !rec.callSite.InstanceKey.IsKnown() {
			continue
		}
		if rec.callSite.InstanceKey.RawEquals(keyVal) {
			return rec.childAddr
		}
	}
	return ""
}

func (idx *rootRefIndex) findModuleOutputExpr(modAddr, outputName string) hclsyntax.Expression {
	scope := idx.scopeByModule[modAddr]
	if scope == nil {
		return nil
	}
	// Prefer effective (override-resolved) outputs collected by parseDir.
	if expr, ok := scope.Outputs[outputName]; ok {
		return expr
	}
	// Fallback for synthetic test scopes: walk Bodies keeping the last match.
	var found hclsyntax.Expression
	for _, body := range scope.Bodies {
		for _, block := range body.Blocks {
			if block.Type == KindOutput && len(block.Labels) == 1 && block.Labels[0] == outputName {
				if valAttr, ok := block.Body.Attributes["value"]; ok {
					found = valAttr.Expr
				}
			}
		}
	}
	return found
}

func (idx *rootRefIndex) traceBlockRef(
	modAddr, kind string,
	steps hcl.Traversal,
	visited map[string]bool,
	depth int,
) ([]string, bool) {
	if len(steps) < 2 {
		return nil, false
	}
	typeName := traversalStepName(steps[0])
	baseName := traversalStepName(steps[1])
	if typeName == "" || baseName == "" {
		return nil, false
	}
	candidates := idx.byModuleBlock[modAddr][kind+"."+typeName+"."+baseName]
	if len(candidates) == 0 {
		// Direct block reference `type.label` whose target is absent from this
		// module (e.g. count = 0 or undeclared) can never resolve to any other
		// resource block in the unit, so do not poison root-wide incomplete.refs.
		return nil, false
	}
	ids, attrStepIdx, open := idx.selectBlockRefCandidates(candidates, steps)
	if open || len(ids) == 0 {
		return ids, open
	}
	// Never resolve a duplicate declaration as an exact target.
	for _, id := range ids {
		if idx.duplicateIDs[id] {
			return nil, true
		}
	}
	if attrStepIdx >= len(steps) {
		return ids, false
	}
	if attrName := traversalStepName(steps[attrStepIdx]); attrName != "" && !IsResourceIdentityAttrForType(typeName, attrName) {
		if tracedTargets, tracedOpen, ok := idx.traceTargetAttrExpr(candidates, ids, attrName, steps[attrStepIdx+1:], visited, depth); ok {
			return tracedTargets, tracedOpen
		}
		if isKnownNonIdentityTargetAttr(candidates, ids, steps[attrStepIdx:]) {
			return nil, false
		}
		return nil, true
	}
	return ids, false
}

func (idx *rootRefIndex) traceTargetAttrExpr(
	candidates []indexedResource,
	matchedIDs []string,
	attrName string,
	tail hcl.Traversal,
	visited map[string]bool,
	depth int,
) (targets []string, open, ok bool) {
	if depth > maxRefTraceDepth {
		return nil, true, true
	}
	idSet := make(map[string]bool, len(matchedIDs))
	for _, id := range matchedIDs {
		idSet[id] = true
	}
	var allTargets []string
	anyOpen := false
	matched := 0
	for _, c := range candidates {
		if !idSet[c.id] || c.res == nil {
			continue
		}
		matched++
		if c.res.Body == nil {
			return nil, false, false
		}
		attr, exists := c.res.Body.Attributes[attrName]
		if !exists || attr == nil {
			return nil, false, false
		}
		key := c.id + "::attr." + attrName
		if visited[key] {
			return nil, true, true
		}
		visited[key] = true
		restore := idx.rebindForEach(c.res)
		subTargets, subOpen := idx.traceExpr(c.res.ModuleAddress, attr.Expr, tail, scopedEvalContext(c.res), visited, depth+1)
		restore()
		delete(visited, key)
		for _, t := range subTargets {
			if !slices.Contains(allTargets, t) {
				allTargets = append(allTargets, t)
			}
		}
		if subOpen {
			anyOpen = true
		}
	}
	if matched == 0 {
		return nil, false, false
	}
	return allTargets, anyOpen, true
}

func (idx *rootRefIndex) selectBlockRefCandidates(
	candidates []indexedResource,
	steps hcl.Traversal,
) (ids []string, attrStepIdx int, open bool) {
	if len(steps) >= 3 {
		switch step := steps[2].(type) {
		case hcl.TraverseIndex:
			matched, isOpen := idx.matchIndexedResource(candidates, step.Key)
			return matched, 3, isOpen
		case hcl.TraverseSplat:
			matched, isOpen := idx.collectExactCandidates(candidates)
			return matched, 3, isOpen
		}
	}
	if len(candidates) == 1 && candidates[0].res.InstanceKey == cty.NilVal {
		return []string{candidates[0].id}, 2, false
	}
	return nil, 2, true
}

const (
	awsIAMPolicyDocType = "aws_iam_policy_document"
	awsKMSAliasType     = "aws_kms_alias"
)

var resourceIdentityAttrByType = map[string][]string{
	scopedAttrBucket:              {"aws_s3_bucket", "google_storage_bucket"},
	"key_id":                      {"aws_kms_key", awsKMSAliasType},
	"cluster_identifier":          {"aws_rds_cluster", "aws_redshift_cluster", "aws_docdb_cluster", "aws_neptune_cluster"},
	"topic_arn":                   {"aws_sns_topic"},
	"queue_url":                   {"aws_sqs_queue"},
	"stream_arn":                  {"aws_kinesis_stream"},
	"policy_data":                 {"google_iam_policy"},
	"json":                        {awsIAMPolicyDocType},
	"minified_json":               {awsIAMPolicyDocType},
	"role_definition_resource_id": {"azurerm_role_definition"},
	"zone_id":                     {"aws_route53_zone"},
	"target_key_arn":              {awsKMSAliasType},
	"target_key_id":               {awsKMSAliasType},
}

// IsResourceIdentityAttrForType reports whether attr is a self-identity
// attribute of resourceType (as opposed to a foreign-key attribute like
// `aws_subnet.vpc_id` / `aws_s3_bucket_logging.bucket` or a user map like
// `tags`).
func IsResourceIdentityAttrForType(resourceType, attr string) bool {
	if IsResourceIdentityAttr(attr) {
		return true
	}
	baseType := strings.TrimPrefix(resourceType, KindData+".")
	return slices.Contains(resourceIdentityAttrByType[attr], baseType)
}

// IsResourceIdentityAttr reports whether name is a universal Terraform
// resource self-identity attribute (never a foreign key to a different
// resource).
func IsResourceIdentityAttr(name string) bool {
	switch name {
	case "id", "arn", scopedAttrName, "bucket_domain_name", "bucket_regional_domain_name",
		"self_link", "unique_id", "uri", "url", "dns_name", "endpoint", "fqdn",
		"hostname", "domain_name":
		return true
	default:
		return false
	}
}

func isKnownNonIdentityTargetAttr(candidates []indexedResource, matchedIDs []string, tail hcl.Traversal) bool {
	if len(tail) == 0 {
		return false
	}
	attrName := traversalStepName(tail[0])
	if attrName == "" {
		return false
	}
	idSet := make(map[string]bool, len(matchedIDs))
	for _, id := range matchedIDs {
		idSet[id] = true
	}
	for _, c := range candidates {
		if !idSet[c.id] || c.res == nil {
			continue
		}
		v, ok := c.res.Attributes[attrName]
		if !ok {
			return false
		}
		if len(tail) > 1 {
			v = stepCtyTraversal(v, tail[1:])
		}
		v, _ = v.UnmarkDeep()
		if !v.IsKnown() || v.IsNull() {
			return false
		}
	}
	return true
}

func stepCtyTraversal(v cty.Value, steps hcl.Traversal) cty.Value {
	cur := v
	for _, step := range steps {
		cur, _ = cur.UnmarkDeep()
		if !cur.IsKnown() || cur.IsNull() {
			return cty.DynamicVal
		}
		switch s := step.(type) {
		case hcl.TraverseAttr:
			if cur.Type().IsObjectType() && cur.Type().HasAttribute(s.Name) {
				cur = cur.GetAttr(s.Name)
			} else if cur.Type().IsMapType() && cur.HasIndex(cty.StringVal(s.Name)).True() {
				cur = cur.Index(cty.StringVal(s.Name))
			} else {
				return cty.DynamicVal
			}
		case hcl.TraverseIndex:
			cur = stepCtyIndex(cur, s.Key)
		default:
			return cty.DynamicVal
		}
	}
	return cur
}

func stepCtyIndex(cur, key cty.Value) cty.Value {
	if cur.Type().IsObjectType() {
		if key.Type() == cty.String && cur.Type().HasAttribute(key.AsString()) {
			return cur.GetAttr(key.AsString())
		}
		return cty.DynamicVal
	}
	if (cur.Type().IsMapType() || cur.Type().IsListType() || cur.Type().IsTupleType()) && cur.HasIndex(key).True() {
		return cur.Index(key)
	}
	return cty.DynamicVal
}

func (idx *rootRefIndex) matchIndexedResource(candidates []indexedResource, keyVal cty.Value) ([]string, bool) {
	keyVal, _ = keyVal.UnmarkDeep()
	if !keyVal.IsKnown() || keyVal.IsNull() {
		return nil, true
	}
	var out []string
	for _, c := range candidates {
		if c.res.InstanceKey == cty.NilVal || !c.res.InstanceKey.IsKnown() {
			return nil, true
		}
		if c.res.InstanceKey.RawEquals(keyVal) {
			out = append(out, c.id)
		}
	}
	if len(out) == 0 {
		return nil, true
	}
	return out, false
}

func (idx *rootRefIndex) collectExactCandidates(candidates []indexedResource) ([]string, bool) {
	out := make([]string, 0, len(candidates))
	for _, c := range candidates {
		if c.res.InstanceKey != cty.NilVal && !c.res.InstanceKey.IsKnown() {
			return nil, true
		}
		out = append(out, c.id)
	}
	return out, false
}

func scopeEvalContext(scope *ModuleScope) *hcl.EvalContext {
	if scope == nil {
		return nil
	}
	return scope.evalCtx
}

func traversalStepName(step hcl.Traverser) string {
	switch s := step.(type) {
	case hcl.TraverseRoot:
		return s.Name
	case hcl.TraverseAttr:
		return s.Name
	default:
		return ""
	}
}
