/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package tfengine

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"math/big"
	"slices"
	"strings"

	"github.com/DataDog/datadog-iac-scanner/pkg/detector"
	"github.com/DataDog/datadog-iac-scanner/pkg/engine"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/tfeval"
	"github.com/DataDog/datadog-iac-scanner/pkg/platforms"
	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	tfjson "github.com/hashicorp/terraform-json"
	"github.com/zclconf/go-cty/cty"
)

const (
	planAttrBucket      = "bucket"
	planAttrName        = "name"
	planAttrTags        = "tags"
	planAttrLabels      = "labels"
	planAttrTagsAll     = "tags_all"
	planAttrEffLabels   = "effective_labels"
	planUnknownBlockKey = "_block"
	planRefCount        = "count"
	planRefPath         = "path"
	planRefTerraform    = "terraform"
	planRefSelf         = "self"
	maxPlanRefDepth     = 16
)

type planIndex struct {
	deletedAddrs       map[string]bool
	afterUnknownByAddr map[string]any
	seenAddrs          map[string]bool
	idCounts           map[string]int
	byModuleBlock      map[string]map[string][]string
	byExactAddr        map[string]string
	childModAddrs      map[string]map[string][]string // parentModAddr -> callName -> concrete child module addresses
	parentByModAddr    map[string]string              // childModAddr -> parentModAddr
	callExprsByChild   map[string]map[string][]string // childModAddr -> argName -> parent expression references
	outputsByModAddr   map[string]map[string][]string // modAddr -> outputName -> module output references
	providerHasDefTags map[string]bool                // providerConfigKey -> declares default_tags / default_labels
	literals           *tfeval.LiteralCandidateIndex
	hasDuplicates      bool
}

// streamPlanScopedUnits decodes, emits, and drops one Terraform Plan JSON
// ScopedUnit at a time so large plans never overlap in memory with legacy
// documents or with each other.
func streamPlanScopedUnits(
	ctx context.Context,
	files model.FileMetadatas,
	repoPath string,
	stats *engine.ScopedUncertaintyStats,
	emit func(*engine.ScopedUnit) error,
) error {
	for _, f := range files {
		if err := ctx.Err(); err != nil {
			return err
		}
		if f == nil || f.Kind != model.KindTerraformPlan || f.OriginalData == "" {
			continue
		}
		if stats != nil {
			stats.AttemptedUnits++
		}
		unit, ok := buildSinglePlanScopedUnit(f, repoPath)
		if !ok {
			if stats != nil {
				stats.FailedUnits++
			}
			continue
		}
		if unit == nil {
			recordScopedUnitStats(stats, engine.ScopedIncomplete{})
			continue
		}
		recordScopedUnitStats(stats, unit.Incomplete)
		if err := emit(unit); err != nil {
			return err
		}
	}
	return nil
}

func buildSinglePlanScopedUnit(f *model.FileMetadata, repoPath string) (*engine.ScopedUnit, bool) {
	plan, priorState, explicitIncomplete, ok := decodePlanExactNumbers([]byte(f.OriginalData))
	if !ok {
		return nil, false
	}
	if plan.PlannedValues == nil && priorState == nil && len(plan.ResourceChanges) == 0 {
		return nil, true
	}

	unit := &engine.ScopedUnit{
		ID:        scopedRootID(f.FilePath, repoPath),
		Platform:  platforms.Terraform,
		Resources: make(map[string][]*engine.ScopedResource),
		ByID:      make(map[string]*engine.ScopedResource),
	}
	unit.Incomplete.Parse = explicitIncomplete || len(plan.DeferredChanges) > 0

	pidx := newPlanIndex(plan)
	if plan.PlannedValues != nil && plan.PlannedValues.RootModule != nil {
		pidx.collectStateModule(f, unit, plan.PlannedValues.RootModule, "")
	}
	// Collect pending ActionRead deferred data sources BEFORE prior_state so a
	// pending read uses its current after/after_unknown rather than stale state.
	pidx.collectDeferredDataSources(f, unit, plan)
	if priorState != nil && priorState.Values != nil && priorState.Values.RootModule != nil {
		pidx.collectPriorStateDataModule(f, unit, priorState.Values.RootModule, "")
	}
	if pidx.hasDuplicates {
		unit.Incomplete.Parse = true
	}
	var rootOutputs map[string]*tfjson.ConfigOutput
	if plan.Config != nil && plan.Config.RootModule != nil {
		pidx.indexProviderTagConfigs(plan.Config.ProviderConfigs)
		pidx.indexConfigModuleIO(plan.Config.RootModule, "")
		pidx.attachConfigModule(unit, plan.Config.RootModule, "")
		rootOutputs = plan.Config.RootModule.Outputs
	} else {
		// Without configuration expressions, Plan references and unconfigured
		// unknowns cannot be resolved; mark parse incomplete so absence checks
		// do not fire on missing provenance.
		unit.Incomplete.Parse = true
	}
	pidx.attachEffectiveTagsAndLiteralRefs(unit)
	pidx.buildReverseEdges(unit, rootOutputs)

	if len(unit.ByID) == 0 {
		return nil, true
	}
	return unit, true
}

// decodePlanExactNumbers decodes a Terraform plan JSON once with UseJSONNumber
// enabled on both the outer Plan and any nested prior_state State so exact
// numbers (including values outside float64) never fail or round.
func decodePlanExactNumbers(raw []byte) (plan *tfjson.Plan, priorState *tfjson.State, explicitIncomplete, ok bool) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		return nil, nil, false, false
	}
	if rawComplete, has := top["complete"]; has {
		var complete *bool
		if json.Unmarshal(rawComplete, &complete) == nil && complete != nil && !*complete {
			explicitIncomplete = true
		}
	}
	if rawPrior, hasPrior := top["prior_state"]; hasPrior && len(rawPrior) > 0 && string(rawPrior) != "null" {
		var st tfjson.State
		st.UseJSONNumber(true)
		if err := json.Unmarshal(rawPrior, &st); err != nil {
			return nil, nil, false, false
		}
		priorState = &st
		delete(top, "prior_state")
		var err error
		raw, err = json.Marshal(top)
		if err != nil {
			return nil, nil, false, false
		}
	}
	var p tfjson.Plan
	p.UseJSONNumber(true)
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, nil, false, false
	}
	return &p, priorState, explicitIncomplete, true
}

func newPlanIndex(plan *tfjson.Plan) *planIndex {
	pidx := &planIndex{
		deletedAddrs:       make(map[string]bool),
		afterUnknownByAddr: make(map[string]any),
		seenAddrs:          make(map[string]bool),
		idCounts:           make(map[string]int),
		byModuleBlock:      make(map[string]map[string][]string),
		byExactAddr:        make(map[string]string),
		childModAddrs:      make(map[string]map[string][]string),
		parentByModAddr:    make(map[string]string),
		callExprsByChild:   make(map[string]map[string][]string),
		outputsByModAddr:   make(map[string]map[string][]string),
		providerHasDefTags: make(map[string]bool),
		literals:           tfeval.NewLiteralCandidateIndex(),
	}
	for _, rc := range plan.ResourceChanges {
		if rc == nil || rc.Change == nil || rc.DeposedKey != "" {
			continue
		}
		if len(rc.Change.Actions) == 1 && rc.Change.Actions[0] == tfjson.ActionDelete {
			pidx.deletedAddrs[rc.Address] = true
			continue
		}
		if rc.Change.AfterUnknown != nil {
			pidx.afterUnknownByAddr[rc.Address] = rc.Change.AfterUnknown
		}
	}
	return pidx
}

func (pidx *planIndex) assignID(addr string) string {
	pidx.idCounts[addr]++
	if pidx.idCounts[addr] > 1 {
		pidx.hasDuplicates = true
		return fmt.Sprintf("%s#%d", addr, pidx.idCounts[addr])
	}
	return addr
}

func (pidx *planIndex) registerChildModule(parentAddr, childAddr string) {
	if childAddr == "" {
		return
	}
	callName := planChildCallName(childAddr, parentAddr)
	if callName == "" {
		return
	}
	if pidx.childModAddrs[parentAddr] == nil {
		pidx.childModAddrs[parentAddr] = make(map[string][]string)
	}
	if !slices.Contains(pidx.childModAddrs[parentAddr][callName], childAddr) {
		pidx.childModAddrs[parentAddr][callName] = append(pidx.childModAddrs[parentAddr][callName], childAddr)
	}
	pidx.parentByModAddr[childAddr] = parentAddr
}

func (pidx *planIndex) registerModuleAncestry(modAddr string) {
	if modAddr == "" {
		return
	}
	trav, diags := hclsyntax.ParseTraversalAbs([]byte(modAddr), "", hcl.InitialPos)
	if diags.HasErrors() || len(trav) < 2 {
		return
	}
	parent := ""
	i := 0
	for i+1 < len(trav) {
		if traversalPartName(trav[i]) != moduleCallRoot {
			return
		}
		label := traversalPartName(trav[i+1])
		if label == "" {
			return
		}
		hop := "module." + label
		i += 2
		if i < len(trav) {
			if idxStep, ok := trav[i].(hcl.TraverseIndex); ok {
				hop += tfeval.InstanceSuffix(idxStep.Key)
				i++
			}
		}
		child := hop
		if parent != "" {
			child = parent + "." + hop
		}
		pidx.registerChildModule(parent, child)
		parent = child
	}
}

func (pidx *planIndex) collectStateModule(
	f *model.FileMetadata,
	unit *engine.ScopedUnit,
	mod *tfjson.StateModule,
	parentAddr string,
) {
	if mod == nil {
		return
	}
	modAddr := mod.Address
	if modAddr != "" {
		pidx.registerChildModule(parentAddr, modAddr)
	}
	for _, r := range mod.Resources {
		pidx.addPlanResource(
			f, unit, modAddr, r.Address, r.Mode, r.Type, r.Name, r.Index,
			r.AttributeValues, pidx.afterUnknownByAddr[r.Address], terraformResourceBlock,
		)
	}
	for _, child := range mod.ChildModules {
		pidx.collectStateModule(f, unit, child, modAddr)
	}
}

func (pidx *planIndex) collectPriorStateDataModule(
	f *model.FileMetadata,
	unit *engine.ScopedUnit,
	mod *tfjson.StateModule,
	modAddr string,
) {
	if mod == nil {
		return
	}
	for _, r := range mod.Resources {
		if r == nil || r.Mode != tfjson.DataResourceMode || pidx.deletedAddrs[r.Address] || pidx.seenAddrs[r.Address] {
			continue
		}
		pidx.addPlanResource(
			f, unit, modAddr, r.Address, r.Mode, r.Type, r.Name, r.Index,
			r.AttributeValues, pidx.afterUnknownByAddr[r.Address], dataRoot,
		)
	}
	for _, child := range mod.ChildModules {
		if child != nil {
			pidx.collectPriorStateDataModule(f, unit, child, child.Address)
		}
	}
}

func (pidx *planIndex) collectDeferredDataSources(f *model.FileMetadata, unit *engine.ScopedUnit, plan *tfjson.Plan) {
	for _, rc := range plan.ResourceChanges {
		if rc == nil || rc.Change == nil || rc.DeposedKey != "" {
			continue
		}
		if rc.Mode != tfjson.DataResourceMode || pidx.seenAddrs[rc.Address] {
			continue
		}
		if !slices.Contains(rc.Change.Actions, tfjson.ActionRead) {
			continue
		}
		pidx.registerModuleAncestry(rc.ModuleAddress)
		afterMap, _ := rc.Change.After.(map[string]any)
		pidx.addPlanResource(
			f, unit, rc.ModuleAddress, rc.Address, rc.Mode, rc.Type, rc.Name, rc.Index,
			afterMap, rc.Change.AfterUnknown, dataRoot,
		)
	}
}

// addPlanResource is the single unified constructor for planned_values,
// prior_state, and deferred resource_changes resources/data sources.
func (pidx *planIndex) addPlanResource(
	f *model.FileMetadata,
	unit *engine.ScopedUnit,
	modAddr, addr string,
	mode tfjson.ResourceMode,
	typ, name string,
	index any,
	values map[string]any,
	afterUnknown any,
	sourceSection string,
) {
	if addr == "" || pidx.deletedAddrs[addr] || pidx.seenAddrs[addr] {
		return
	}
	pidx.seenAddrs[addr] = true
	resID := pidx.assignID(addr)
	pidx.byExactAddr[addr] = resID

	blockKey := planConfigBlockKey(mode, typ, name)
	if pidx.byModuleBlock[modAddr] == nil {
		pidx.byModuleBlock[modAddr] = make(map[string][]string)
	}
	pidx.byModuleBlock[modAddr][blockKey] = append(pidx.byModuleBlock[modAddr][blockKey], resID)

	resType := planScopedResourceType(mode, typ)
	if mode == tfjson.ManagedResourceMode && values != nil {
		for _, idAttr := range [...]string{planAttrBucket, planAttrName, planAttrID, "url", "role_definition_resource_id"} {
			if s, ok := values[idAttr].(string); ok && s != "" {
				pidx.literals.Add(s, resID, resType)
			}
		}
	}

	var attrs, unknowns map[string]any
	if values != nil {
		attrs, unknowns = projectPlanRootAttrs(values, afterUnknown)
	} else {
		attrs = make(map[string]any)
		unknowns = map[string]any{planUnknownBlockKey: true}
	}
	computed, computedUnknowns := extractPlanComputed(resType, attrs, unknowns)

	blockKindName := terraformResourceBlock
	if mode == tfjson.DataResourceMode {
		blockKindName = dataRoot
	}
	resKey := formatPlanResourceKey(modAddr, name, index)
	block := model.TerraformBlock{Kind: blockKindName, Type: typ, Name: resKey}
	res := &engine.ScopedResource{
		ID:               resID,
		Attrs:            attrs,
		Computed:         computed,
		Unknowns:         unknowns,
		ComputedUnknowns: computedUnknowns,
		Type:             resType,
		Name:             resKey,
		FileID:           f.ID,
		TerraformBlock:   block,
		Locate:           newPlanScopedLocator(f, block, sourceSection),
	}
	unit.Resources[res.Type] = append(unit.Resources[res.Type], res)
	unit.ByID[resID] = res
}

func planChildCallName(childAddr, parentAddr string) string {
	rel := childAddr
	if parentAddr != "" {
		rel = strings.TrimPrefix(childAddr, parentAddr+".")
	}
	rel, ok := strings.CutPrefix(rel, "module.")
	if !ok {
		return ""
	}
	return stripPlanIndex(rel)
}

func planScopedResourceType(mode tfjson.ResourceMode, typ string) string {
	if mode == tfjson.DataResourceMode {
		return dataTypePrefix + typ
	}
	return typ
}

func planConfigBlockKey(mode tfjson.ResourceMode, typ, name string) string {
	if mode == tfjson.DataResourceMode {
		return dataRoot + "." + typ + "." + name
	}
	return typ + "." + name
}

func formatPlanResourceKey(modAddr, name string, index any) string {
	key := name
	if modAddr != "" {
		key = modAddr + "." + name
	}
	switch idx := index.(type) {
	case nil:
		return key
	case string:
		return key + tfeval.InstanceSuffix(cty.StringVal(idx))
	case json.Number:
		return fmt.Sprintf("%s[%s]", key, idx.String())
	case float64:
		return fmt.Sprintf("%s[%d]", key, int(idx))
	case int:
		return fmt.Sprintf("%s[%d]", key, idx)
	default:
		return fmt.Sprintf("%s[%v]", key, idx)
	}
}

// projectPlanRootAttrs projects top-level planned resource attributes together
// with after_unknown. Explicit nulls on top-level resource arguments are
// stripped (matching HCL's "null equals omitted" argument semantics), while
// nulls inside map values (e.g. tags = { a = null }) are preserved.
func projectPlanRootAttrs(values map[string]any, afterUnknown any) (attrs, unknowns map[string]any) {
	attrs = make(map[string]any, len(values))
	unknowns = make(map[string]any)
	unkMap, _ := afterUnknown.(map[string]any)
	if b, ok := afterUnknown.(bool); ok && b {
		return attrs, map[string]any{planUnknownBlockKey: true}
	}

	for k, v := range values {
		var u any
		if unkMap != nil {
			u = unkMap[k]
		}
		if u == nil && v == nil {
			// Strip explicit null on top-level Plan resource argument.
			continue
		}
		pv, pu, hasVal := projectPlanValue(v, u)
		if hasVal && pv != nil {
			attrs[k] = pv
		}
		if pu != nil {
			unknowns[k] = pu
		}
	}
	for k, ku := range unkMap {
		if _, seen := values[k]; seen {
			continue
		}
		if _, pu, _ := projectPlanValue(nil, ku); pu != nil {
			unknowns[k] = pu
		}
	}
	if len(unknowns) == 0 {
		unknowns = nil
	}
	return attrs, unknowns
}

func projectPlanValue(val, unknown any) (projVal, projUnk any, hasVal bool) {
	if b, ok := unknown.(bool); ok && b {
		return nil, true, false
	}
	if uMap, ok := unknown.(map[string]any); ok {
		return projectPlanMap(val, uMap)
	}
	if uSlice, ok := unknown.([]any); ok {
		return projectPlanSlice(val, uSlice)
	}
	return val, nil, true
}

func projectPlanMap(val any, u map[string]any) (projVal, projUnk any, hasVal bool) {
	vm, ok := val.(map[string]any)
	if !ok {
		if len(u) == 0 {
			return val, nil, true
		}
		return nil, true, false
	}
	out := make(map[string]any, len(vm))
	unkOut := make(map[string]any)
	for k, v := range vm {
		pv, pu, ph := projectPlanValue(v, u[k])
		if ph {
			// Preserve map-member nulls (e.g. tags = { a = null }).
			out[k] = pv
		}
		if pu != nil {
			unkOut[k] = pu
		}
	}
	for k, ku := range u {
		if _, seen := vm[k]; seen {
			continue
		}
		if _, pu, _ := projectPlanValue(nil, ku); pu != nil {
			unkOut[k] = pu
		}
	}
	if len(unkOut) == 0 {
		return out, nil, true
	}
	return out, unkOut, true
}

func projectPlanSlice(val any, u []any) (projVal, projUnk any, hasVal bool) {
	vs, ok := val.([]any)
	if !ok {
		if len(u) == 0 {
			return val, nil, true
		}
		return nil, true, false
	}
	n := max(len(vs), len(u))
	out := make([]any, 0, len(vs))
	unkOut := make([]any, n)
	hasUnk := false
	for i := range n {
		var elem, eu any
		if i < len(vs) {
			elem = vs[i]
		}
		if i < len(u) {
			eu = u[i]
		}
		pv, pu, ph := projectPlanValue(elem, eu)
		if i < len(vs) {
			if ph {
				out = append(out, pv)
			} else {
				// Preserve positional correspondence with unknowns[i] and source indices.
				out = append(out, nil)
			}
		}
		if pu != nil {
			hasUnk = true
			unkOut[i] = pu
		}
	}
	if !hasUnk {
		return out, nil, true
	}
	return out, unkOut, true
}

func extractPlanComputed(resType string, attrs, unknowns map[string]any) (computed, computedUnknowns map[string]any) {
	computed = extractPlanPolicyComputed(attrs)
	if resType != "aws_cloudwatch_log_metric_filter" {
		return computed, nil
	}
	if computed == nil {
		computed = make(map[string]any)
	}
	computedUnknowns = make(map[string]any)
	tfeval.AttachCloudWatchFilterComputed(resType, attrs, unknowns, computed, computedUnknowns)
	if len(computed) == 0 {
		computed = nil
	}
	if len(computedUnknowns) == 0 {
		computedUnknowns = nil
	}
	return computed, computedUnknowns
}

func extractPlanPolicyComputed(attrs map[string]any) map[string]any {
	var computed map[string]any
	for k, v := range attrs {
		s, ok := v.(string)
		if !ok {
			continue
		}
		if decoded, isPolicy := tfeval.DecodePolicyJSONString(s); isPolicy {
			if computed == nil {
				computed = make(map[string]any)
			}
			computed[k+"_doc"] = decoded
		}
	}
	return computed
}

func (pidx *planIndex) indexConfigModuleIO(cfgMod *tfjson.ConfigModule, modAddr string) {
	if cfgMod == nil {
		return
	}
	pidx.indexModuleOutputs(cfgMod.Outputs, modAddr)
	for callName, mc := range cfgMod.ModuleCalls {
		if mc != nil {
			pidx.indexModuleCall(callName, mc, modAddr)
		}
	}
}

func (pidx *planIndex) indexModuleOutputs(outputs map[string]*tfjson.ConfigOutput, modAddr string) {
	if len(outputs) == 0 {
		return
	}
	outMap := make(map[string][]string, len(outputs))
	for outName, out := range outputs {
		if out != nil && out.Expression != nil && len(out.Expression.References) > 0 {
			outMap[outName] = out.Expression.References
		}
	}
	if len(outMap) > 0 {
		pidx.outputsByModAddr[modAddr] = outMap
	}
}

func (pidx *planIndex) indexModuleCall(callName string, mc *tfjson.ModuleCall, modAddr string) {
	var argMap map[string][]string
	if len(mc.Expressions) > 0 {
		argMap = make(map[string][]string, len(mc.Expressions))
		for argName, expr := range mc.Expressions {
			if expr != nil && len(expr.References) > 0 {
				argMap[argName] = expr.References
			}
		}
	}
	for _, childAddr := range pidx.childModAddrs[modAddr][callName] {
		if len(argMap) > 0 {
			pidx.callExprsByChild[childAddr] = argMap
		}
		if mc.Module != nil {
			pidx.indexConfigModuleIO(mc.Module, childAddr)
		}
	}
}

func (pidx *planIndex) attachConfigModule(unit *engine.ScopedUnit, cfgMod *tfjson.ConfigModule, modAddr string) {
	if cfgMod == nil {
		return
	}
	for _, cr := range cfgMod.Resources {
		pidx.attachConfigResource(unit, cr, modAddr)
	}
	for callName, mc := range cfgMod.ModuleCalls {
		if mc == nil || mc.Module == nil {
			continue
		}
		for _, childAddr := range pidx.childModAddrs[modAddr][callName] {
			pidx.attachConfigModule(unit, mc.Module, childAddr)
		}
	}
}

func (pidx *planIndex) indexProviderTagConfigs(configs map[string]*tfjson.ProviderConfig) {
	for key, pc := range configs {
		if pc == nil || pc.Expressions == nil {
			continue
		}
		if pc.Expressions["default_tags"] != nil || pc.Expressions["default_labels"] != nil {
			pidx.providerHasDefTags[key] = true
		}
	}
}

func (pidx *planIndex) attachConfigResource(unit *engine.ScopedUnit, cr *tfjson.ConfigResource, modAddr string) {
	if cr == nil {
		return
	}
	blockKey := planConfigBlockKey(cr.Mode, cr.Type, cr.Name)
	instanceIDs := pidx.byModuleBlock[modAddr][blockKey]
	if len(instanceIDs) == 0 {
		return
	}
	provHasDefaults := pidx.providerHasDefTags[cr.ProviderConfigKey]
	for _, id := range instanceIDs {
		if res := unit.ByID[id]; res != nil {
			// Preserve after_unknown for data sources (especially pending
			// ActionRead outputs that are computed by the provider even though
			// they are not written in configuration.expressions).
			if cr.Mode == tfjson.DataResourceMode {
				projectPlanDataConfigConstants(res, cr.Expressions)
			} else if len(res.Unknowns) > 0 {
				res.Unknowns = pruneUnconfiguredUnknowns(res.Attrs, res.Unknowns, cr.Expressions, provHasDefaults)
			}
			stripPlannedNestedBlockNulls(res.Attrs, cr.Expressions)
		}
	}
	pidx.attachPlanExprMap(unit, cr.Expressions, "", modAddr, instanceIDs)
}

// projectPlanDataConfigConstants copies static literal input arguments from
// configuration.expressions onto deferred ActionRead data sources whose
// planned_values/prior_state entry was absent, preserving unknown outputs.
func projectPlanDataConfigConstants(res *engine.ScopedResource, exprs map[string]*tfjson.Expression) {
	if res == nil || len(exprs) == 0 {
		return
	}
	for k, expr := range exprs {
		if expr == nil || expr.ConstantValue == nil || len(expr.References) > 0 || len(expr.NestedBlocks) > 0 {
			continue
		}
		if res.Attrs == nil {
			res.Attrs = make(map[string]any)
		}
		if _, exists := res.Attrs[k]; !exists {
			res.Attrs[k] = expr.ConstantValue
			delete(res.Unknowns, k)
		}
	}
}

// stripPlannedNestedBlockNulls removes unset null schema fields inside
// configuration-backed nested blocks (expr.NestedBlocks) while preserving
// ordinary map-member and object-valued list attribute nulls (e.g.
// terraform_data.input = [{ keep = null }]).
func stripPlannedNestedBlockNulls(attrs map[string]any, exprs map[string]*tfjson.Expression) {
	if len(attrs) == 0 || len(exprs) == 0 {
		return
	}
	for k, expr := range exprs {
		if expr == nil || len(expr.NestedBlocks) == 0 {
			continue
		}
		slice, ok := attrs[k].([]any)
		if !ok {
			continue
		}
		for i, elem := range slice {
			blockMap, ok := elem.(map[string]any)
			if !ok {
				continue
			}
			for bk, bv := range blockMap {
				if bv == nil {
					delete(blockMap, bk)
				}
			}
			if i < len(expr.NestedBlocks) {
				stripPlannedNestedBlockNulls(blockMap, expr.NestedBlocks[i])
			}
		}
	}
}

func (pidx *planIndex) attachPlanExprMap(
	unit *engine.ScopedUnit,
	exprs map[string]*tfjson.Expression,
	prefix, modAddr string,
	instanceIDs []string,
) {
	for attrName, expr := range exprs {
		if expr == nil {
			continue
		}
		attrPath := attrName
		if prefix != "" {
			attrPath = prefix + "." + attrName
		}
		if len(expr.References) > 0 {
			if slices.ContainsFunc(expr.References, func(r string) bool { return strings.Contains(r, "[count.index]") }) {
				for _, id := range instanceIDs {
					instRefs := substitutePlanCountIndex(expr.References, id)
					targets, hasOpen := pidx.resolvePlanExprRefs(instRefs, modAddr, make(map[string]bool), 0)
					applyPlanExprRefs(unit, []string{id}, attrPath, targets, hasOpen)
				}
			} else {
				targets, hasOpen := pidx.resolvePlanExprRefs(expr.References, modAddr, make(map[string]bool), 0)
				applyPlanExprRefs(unit, instanceIDs, attrPath, targets, hasOpen)
			}
		}
		for _, nested := range expr.NestedBlocks {
			pidx.attachPlanExprMap(unit, nested, attrPath, modAddr, instanceIDs)
		}
	}
}

func substitutePlanCountIndex(refs []string, instanceID string) []string {
	lb := strings.LastIndexByte(instanceID, '[')
	if lb < 0 || !strings.HasSuffix(instanceID, "]") {
		return refs
	}
	suffix := instanceID[lb:]
	out := make([]string, len(refs))
	for i, r := range refs {
		out[i] = strings.ReplaceAll(r, "[count.index]", suffix)
	}
	return out
}

// applyPlanExprRefs records Plan JSON expression dependency targets. Because
// Terraform Plan JSON serializes only flat dependency lists (making `b.id` and
// `"${b.id}-archive"` indistinguishable when planned values are unknown),
// targets are promoted to confirmed `refs` ONLY when the consumer's known
// string matches a target self-identity attribute; otherwise they are recorded
// as `inferred_refs` (or `incomplete.refs` if ambiguous/contradicted).
func applyPlanExprRefs(
	unit *engine.ScopedUnit,
	instanceIDs []string,
	attrPath string,
	targets []string,
	hasOpen bool,
) {
	for _, id := range instanceIDs {
		res := unit.ByID[id]
		if res == nil {
			continue
		}
		if len(targets) > 0 {
			switch len(targets) {
			case 1:
				target := unit.ByID[targets[0]]
				if target == nil {
					break
				}
				switch planTargetMatchKind(res, attrPath, target) {
				case planMatchConfirmed:
					tfeval.AddTypedEdge(&res.Refs, target.Type, attrPath, target.ID)
				case planMatchPossible:
					tfeval.AddTypedEdge(&res.InferredRefs, target.Type, attrPath, target.ID)
				case planMatchContradicted:
					markUnitOpenRef(unit, res.Type, attrPath)
				}
			default:
				for _, tid := range targets {
					if target := unit.ByID[tid]; target != nil && planTargetMatchKind(res, attrPath, target) != planMatchContradicted {
						tfeval.AddTypedEdge(&res.InferredRefs, target.Type, attrPath, target.ID)
					}
				}
				markUnitOpenRef(unit, res.Type, attrPath)
			}
		}
		if hasOpen {
			markUnitOpenRef(unit, res.Type, attrPath)
		}
	}
}

type planMatchKind int

const (
	planMatchConfirmed planMatchKind = iota
	planMatchPossible
	planMatchContradicted
)

func planTargetMatchKind(res *engine.ScopedResource, attrPath string, target *engine.ScopedResource) planMatchKind {
	// Nested dotted paths have no single scalar attribute to compare directly.
	if strings.Contains(attrPath, ".") {
		return planMatchPossible
	}
	actual, ok := res.Attrs[attrPath].(string)
	if !ok || actual == "" {
		return planMatchPossible
	}
	for k, raw := range target.Attrs {
		if !tfeval.IsResourceIdentityAttrForType(target.Type, k) {
			continue
		}
		if tv, ok := raw.(string); ok && tv == actual {
			return planMatchConfirmed
		}
	}
	return planMatchContradicted
}

func markUnitOpenRef(unit *engine.ScopedUnit, resType, attrPath string) {
	if unit.Incomplete.Refs == nil {
		unit.Incomplete.Refs = make(map[string]bool)
	}
	unit.Incomplete.Refs[resType+"."+attrPath] = true
}

func (pidx *planIndex) resolvePlanExprRefs(
	refs []string,
	modAddr string,
	visited map[string]bool,
	depth int,
) (targets []string, hasOpen bool) {
	if depth > maxPlanRefDepth {
		return nil, true
	}
	filtered := pruneRedundantPlanPrefixes(refs)
	seen := make(map[string]bool)
	for _, ref := range filtered {
		subTargets, subOpen := pidx.resolveSinglePlanRef(ref, modAddr, visited, depth)
		if subOpen {
			hasOpen = true
		}
		for _, id := range subTargets {
			seen[id] = true
		}
	}
	if len(seen) == 0 {
		return nil, hasOpen
	}
	targets = make([]string, 0, len(seen))
	for id := range seen {
		targets = append(targets, id)
	}
	slices.Sort(targets)
	return targets, hasOpen
}

func pruneRedundantPlanPrefixes(refs []string) []string {
	if len(refs) <= 1 {
		return refs
	}
	out := make([]string, 0, len(refs))
	for i, r := range refs {
		prefix := r + "."
		redundant := false
		for j, other := range refs {
			if i != j && (strings.HasPrefix(other, prefix) || strings.HasPrefix(other, r+"[")) {
				redundant = true
				break
			}
		}
		if !redundant {
			out = append(out, r)
		}
	}
	return out
}

func (pidx *planIndex) resolveSinglePlanRef(
	ref, modAddr string,
	visited map[string]bool,
	depth int,
) ([]string, bool) {
	trav, diags := hclsyntax.ParseTraversalAbs([]byte(ref), "", hcl.InitialPos)
	if diags.HasErrors() || len(trav) < 2 {
		return nil, false
	}
	switch trav.RootName() {
	case moduleVariableRoot:
		return pidx.resolvePlanVarRef(trav, modAddr, visited, depth)
	case moduleCallRoot:
		return pidx.resolvePlanModuleOutputRef(trav, modAddr, visited, depth)
	case moduleLocalRoot, resourceEachRoot:
		return nil, true
	case planRefCount, planRefPath, planRefTerraform, planRefSelf:
		return nil, false
	default:
		return pidx.resolvePlanBlockTraversal(trav, modAddr)
	}
}

func (pidx *planIndex) resolvePlanVarRef(trav hcl.Traversal, modAddr string, visited map[string]bool, depth int) ([]string, bool) {
	if modAddr == "" {
		return nil, true
	}
	varName := traversalPartName(trav[1])
	if varName == "" {
		return nil, true
	}
	key := modAddr + "::var." + varName
	if visited[key] {
		return nil, true
	}
	argRefs := pidx.callExprsByChild[modAddr][varName]
	if len(argRefs) == 0 {
		return nil, true
	}
	visited[key] = true
	targets, open := pidx.resolvePlanExprRefs(argRefs, pidx.parentByModAddr[modAddr], visited, depth+1)
	if len(trav) > 2 || len(targets) > 1 {
		return nil, true
	}
	return targets, open
}

func (pidx *planIndex) resolvePlanModuleOutputRef(trav hcl.Traversal, modAddr string, visited map[string]bool, depth int) ([]string, bool) {
	if len(trav) < 3 {
		return nil, true
	}
	callName := traversalPartName(trav[1])
	if callName == "" {
		return nil, true
	}
	children := pidx.childModAddrs[modAddr][callName]
	if len(children) == 0 {
		return nil, true
	}
	var childAddr string
	outIdx := 2
	if idxStep, isIdx := trav[2].(hcl.TraverseIndex); isIdx {
		outIdx = 3
		want := "module." + callName + tfeval.InstanceSuffix(idxStep.Key)
		if modAddr != "" {
			want = modAddr + "." + want
		}
		if slices.Contains(children, want) {
			childAddr = want
		}
	} else if len(children) == 1 {
		childAddr = children[0]
	}
	if childAddr == "" || len(trav) <= outIdx {
		return nil, true
	}
	outName := traversalPartName(trav[outIdx])
	if outName == "" {
		return nil, true
	}
	key := childAddr + "::output." + outName
	if visited[key] {
		return nil, true
	}
	outRefs := pidx.outputsByModAddr[childAddr][outName]
	if len(outRefs) == 0 {
		return nil, true
	}
	visited[key] = true
	targets, open := pidx.resolvePlanExprRefs(outRefs, childAddr, visited, depth+1)
	if len(trav) > outIdx+1 || len(targets) > 1 {
		return nil, true
	}
	return targets, open
}

func (pidx *planIndex) resolvePlanBlockTraversal(trav hcl.Traversal, modAddr string) ([]string, bool) {
	offset := 0
	prefix := ""
	if trav.RootName() == dataRoot {
		if len(trav) < 3 {
			return nil, false
		}
		offset = 1
		prefix = dataRoot + "."
	}
	typ := traversalPartName(trav[offset])
	name := traversalPartName(trav[offset+1])
	if typ == "" || name == "" {
		return nil, false
	}
	blockKey := prefix + typ + "." + name
	attrStepIdx := offset + 2
	var targets []string
	if len(trav) > offset+2 {
		if idxStep, isIdx := trav[offset+2].(hcl.TraverseIndex); isIdx {
			attrStepIdx = offset + 3
			exact := blockKey + formatPlanTraversalIndex(idxStep.Key)
			if modAddr != "" {
				exact = modAddr + "." + exact
			}
			if id, ok := pidx.byExactAddr[exact]; ok {
				targets = []string{id}
			} else {
				return nil, true
			}
		}
	}
	if len(targets) == 0 {
		cands := pidx.byModuleBlock[modAddr][blockKey]
		switch len(cands) {
		case 1:
			targets = []string{cands[0]}
		case 0:
			return nil, false
		default:
			// Bare collection reference (e.g. `aws_s3_bucket.this` alongside
			// `count.index` / `each.key`): return all instances as candidates
			// while keeping open=true so absence checks stay conservative.
			return append([]string(nil), cands...), true
		}
	}
	if len(trav) > attrStepIdx {
		if attrName := traversalPartName(trav[attrStepIdx]); attrName != "" && !tfeval.IsResourceIdentityAttrForType(typ, attrName) {
			return nil, true
		}
	}
	return targets, false
}

func traversalPartName(step hcl.Traverser) string {
	switch s := step.(type) {
	case hcl.TraverseRoot:
		return s.Name
	case hcl.TraverseAttr:
		return s.Name
	default:
		return ""
	}
}

func formatPlanTraversalIndex(k cty.Value) string {
	if k == cty.NilVal || !k.IsKnown() || k.IsNull() {
		return ""
	}
	if k.Type() == cty.Number {
		bf := k.AsBigFloat()
		if bf.IsInt() {
			if i64, acc := bf.Int64(); acc == big.Exact {
				return fmt.Sprintf("[%d]", i64)
			}
		}
	}
	return tfeval.InstanceSuffix(k)
}

func (pidx *planIndex) attachEffectiveTagsAndLiteralRefs(unit *engine.ScopedUnit) {
	for _, res := range unit.ByID {
		attachPlanEffectiveTags(res)
		for attrName, val := range res.Attrs {
			if tfeval.HasTypedEdgeForAttr(res.Refs, attrName) || tfeval.HasTypedEdgeForAttr(res.InferredRefs, attrName) {
				continue
			}
			for _, s := range extractPlanStrings(val) {
				pidx.applyPlanLiteralMatch(unit, res, attrName, s)
			}
		}
	}
}

func extractPlanStrings(val any) []string {
	switch v := val.(type) {
	case string:
		if v != "" {
			return []string{v}
		}
	case []any:
		var out []string
		for _, elem := range v {
			if s, ok := elem.(string); ok && s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func (pidx *planIndex) applyPlanLiteralMatch(unit *engine.ScopedUnit, res *engine.ScopedResource, attrName, s string) {
	cands, truncated := pidx.literals.Lookup(s, res.Type, res.ID)
	switch len(cands) {
	case 1:
		if truncated {
			markUnitOpenRef(unit, res.Type, attrName)
		} else {
			tfeval.AddTypedEdge(&res.InferredRefs, cands[0].Type, attrName, cands[0].ID)
		}
	case 0:
		if truncated {
			markUnitOpenRef(unit, res.Type, attrName)
		}
	default:
		markUnitOpenRef(unit, res.Type, attrName)
	}
}

// attachPlanEffectiveTags projects Plan JSON's `tags_all` / `effective_labels`
// (or fallback `tags` / `labels` when the computed tag map is not unknown) into
// `computed.effective_tags` and `computed_unknowns.effective_tags`.
func attachPlanEffectiveTags(res *engine.ScopedResource) {
	if res == nil || strings.HasPrefix(res.Type, dataTypePrefix) {
		return
	}
	for _, pair := range [...][2]string{{planAttrTagsAll, planAttrTags}, {planAttrEffLabels, planAttrLabels}} {
		if projectPlanEffectiveTagPair(res, pair[0], pair[1]) {
			return
		}
	}
}

func projectPlanEffectiveTagPair(res *engine.ScopedResource, allKey, rawKey string) bool {
	allUnk := res.Unknowns[allKey]
	allVal, hasAll := res.Attrs[allKey].(map[string]any)
	rawVal, hasRaw := res.Attrs[rawKey].(map[string]any)
	rawUnk := res.Unknowns[rawKey]
	if !hasAll && allUnk == nil && !hasRaw && rawUnk == nil {
		return false
	}
	if b, ok := allUnk.(bool); ok && b {
		// Whole tags_all is unknown: propagate into computed_unknowns and
		// never silently fall back to attrs.tags as complete.
		setComputedUnknown(res, "effective_tags", true)
		return true
	}
	src, srcUnk := allVal, allUnk
	if !hasAll && allUnk == nil {
		src, srcUnk = rawVal, rawUnk
	}
	if src != nil {
		cleaned := make(map[string]any, len(src))
		maps.Copy(cleaned, src)
		for k, v := range cleaned {
			if v == nil {
				delete(cleaned, k)
			}
		}
		if res.Computed == nil {
			res.Computed = make(map[string]any)
		}
		res.Computed["effective_tags"] = cleaned
	}
	if srcUnk != nil {
		setComputedUnknown(res, "effective_tags", srcUnk)
	}
	return true
}

func setComputedUnknown(res *engine.ScopedResource, key string, val any) {
	if res.ComputedUnknowns == nil {
		res.ComputedUnknowns = make(map[string]any)
	}
	res.ComputedUnknowns[key] = val
}

func (pidx *planIndex) buildReverseEdges(unit *engine.ScopedUnit, rootOutputs map[string]*tfjson.ConfigOutput) {
	ids := make([]string, 0, len(unit.ByID))
	types := make([]string, 0, len(unit.ByID))
	confirmed := make([]tfeval.TypedEdgeMap, 0, len(unit.ByID))
	inferred := make([]tfeval.TypedEdgeMap, 0, len(unit.ByID))
	resources := make([]*engine.ScopedResource, 0, len(unit.ByID))
	for _, res := range unit.ByID {
		resources = append(resources, res)
		ids = append(ids, res.ID)
		types = append(types, res.Type)
		confirmed = append(confirmed, res.Refs)
		inferred = append(inferred, res.InferredRefs)
	}
	revInferred := tfeval.InvertTypedEdges(ids, types, nil, inferred, nil)
	revConfirmed := tfeval.InvertTypedEdges(ids, types, nil, confirmed, revInferred)
	for i, res := range resources {
		res.ReferencedBy = revConfirmed[i]
		res.InferredReferencedBy = revInferred[i]
	}
	pidx.attachRootOutputReverseEdges(unit, rootOutputs)
}

func (pidx *planIndex) attachRootOutputReverseEdges(unit *engine.ScopedUnit, outputs map[string]*tfjson.ConfigOutput) {
	for outName, out := range outputs {
		if out == nil || out.Expression == nil || len(out.Expression.References) == 0 {
			continue
		}
		targets, open := pidx.resolvePlanExprRefs(out.Expression.References, "", make(map[string]bool), 0)
		for _, targetID := range targets {
			if target := unit.ByID[targetID]; target != nil {
				// Plan output expressions carry flat dependency lists without
				// proving exact identity, so record them as possible edges.
				tfeval.AddTypedEdge(&target.InferredReferencedBy, tfeval.KindOutput, "value", tfeval.KindOutput+"."+outName)
			}
		}
		if open {
			markUnitOpenRef(unit, tfeval.KindOutput, "value")
		}
	}
}

const planAttrID = "id"

func pruneUnconfiguredUnknowns(
	attrs, unknowns map[string]any,
	exprs map[string]*tfjson.Expression,
	providerHasDefaultTags bool,
) map[string]any {
	if len(unknowns) == 0 {
		return nil
	}
	for k, u := range unknowns {
		if k == planUnknownBlockKey {
			continue
		}
		if k == planAttrTagsAll || k == planAttrEffLabels {
			pruneEmptyPlanTagsUnknown(unknowns, exprs, k, providerHasDefaultTags)
			continue
		}
		expr := exprs[k]
		if isNullOrUnsetPlanExpr(expr) {
			delete(unknowns, k)
			continue
		}
		if restoreLiteralConstantUnknown(attrs, unknowns, k, u, expr) {
			continue
		}
		if uSlice, ok := u.([]any); ok && len(expr.NestedBlocks) > 0 {
			pruneNestedPlanUnknowns(attrs, unknowns, k, uSlice, expr.NestedBlocks)
		}
	}
	if len(unknowns) == 0 {
		return nil
	}
	return unknowns
}

func pruneEmptyPlanTagsUnknown(unknowns map[string]any, exprs map[string]*tfjson.Expression, k string, providerHasDefaultTags bool) {
	rawKey := planAttrTags
	if k == planAttrEffLabels {
		rawKey = planAttrLabels
	}
	if !providerHasDefaultTags && isNullOrUnsetPlanExpr(exprs[rawKey]) {
		delete(unknowns, k)
	}
}

func restoreLiteralConstantUnknown(attrs, unknowns map[string]any, k string, u any, expr *tfjson.Expression) bool {
	b, isBool := u.(bool)
	if !isBool || !b || expr.ConstantValue == nil || len(expr.References) > 0 || len(expr.NestedBlocks) > 0 {
		return false
	}
	if attrs != nil {
		attrs[k] = expr.ConstantValue
	}
	delete(unknowns, k)
	return true
}

func pruneNestedPlanUnknowns(attrs, unknowns map[string]any, k string, uSlice []any, nested []map[string]*tfjson.Expression) {
	var attrSlice []any
	if attrs != nil {
		attrSlice, _ = attrs[k].([]any)
	}
	if pruned := pruneUnconfiguredUnknownSlice(attrSlice, uSlice, nested); pruned == nil {
		delete(unknowns, k)
	} else {
		unknowns[k] = pruned
	}
}

func isNullOrUnsetPlanExpr(expr *tfjson.Expression) bool {
	if expr == nil {
		return true
	}
	return expr.ConstantValue == nil && len(expr.References) == 0 && len(expr.NestedBlocks) == 0
}

func pruneUnconfiguredUnknownSlice(attrSlice, uSlice []any, nested []map[string]*tfjson.Expression) []any {
	hasAny := false
	for i, elem := range uSlice {
		if elem == nil {
			continue
		}
		if i >= len(nested) {
			uSlice[i] = nil
			continue
		}
		if elemMap, ok := elem.(map[string]any); ok {
			var attrMap map[string]any
			if i < len(attrSlice) {
				attrMap, _ = attrSlice[i].(map[string]any)
			}
			p := pruneUnconfiguredUnknowns(attrMap, elemMap, nested[i], false)
			if p == nil {
				uSlice[i] = nil
			} else {
				uSlice[i] = p
				hasAny = true
			}
		} else {
			hasAny = true
		}
	}
	if !hasAny {
		return nil
	}
	return uSlice
}

func stripPlanIndex(name string) string {
	if idx := strings.IndexByte(name, '['); idx >= 0 {
		return name[:idx]
	}
	return name
}

func planLocatorKinds(blockKind, sourceSection string) []string {
	if blockKind != dataRoot {
		return []string{terraformResourceBlock}
	}
	if sourceSection == dataRoot {
		return []string{dataRoot, terraformResourceBlock}
	}
	return []string{terraformResourceBlock, dataRoot}
}

func newPlanScopedLocator(file *model.FileMetadata, block model.TerraformBlock, sourceSection string) engine.ScopedLocator {
	kinds := planLocatorKinds(block.Kind, sourceSection)
	return func(
		ctx context.Context,
		path []any,
		d *detector.DetectLine,
	) (model.VulnerabilityLines, *model.FileMetadata, *model.TerraformOverrideFinding) {
		var lines model.VulnerabilityLines
		if d != nil {
			for _, kind := range kinds {
				lines = detectPlanScopedLine(ctx, file, d, block, kind, path)
				if lines.Line > 0 {
					break
				}
			}
		}
		if lines.Line <= 0 {
			lines.Line = 1
		}
		if lines.VulnerablilityLocation.Start.Line <= 0 {
			loc := model.ResourceLocation{
				Start: model.ResourceLine{Line: lines.Line, Col: 1},
				End:   model.ResourceLine{Line: lines.Line, Col: 1},
			}
			lines.VulnerablilityLocation = loc
			if lines.BlockLocation.Start.Line <= 0 {
				lines.BlockLocation = loc
			}
		}
		return lines, file, nil
	}
}

func detectPlanScopedLine(
	ctx context.Context,
	file *model.FileMetadata,
	d *detector.DetectLine,
	block model.TerraformBlock,
	kind string,
	path []any,
) model.VulnerabilityLines {
	searchKey := formatPlanSearchKey(kind, block.Type, block.Name, path)
	if searchKey == "" {
		return model.VulnerabilityLines{}
	}
	var sections []string
	if kind == dataRoot {
		sections = []string{dataRoot}
	}
	var lines model.VulnerabilityLines
	_ = file.UseLineInfoDocumentSections(ctx, sections, func(doc map[string]interface{}) error {
		if lineNr := resolvePlanLineInfoPath(doc, kind, block.Type, block.Name, path); lineNr > 1 {
			if resolved, ok := buildPlanLineMatch(file, lineNr); ok {
				lines = resolved
				return nil
			}
		}
		lines = d.DetectLine(ctx, file, searchKey)
		return nil
	})
	if lines.Line <= 0 {
		lines = d.DetectLine(ctx, file.WithoutLineInfoView(), searchKey)
	}
	return lines
}

func buildPlanLineMatch(file *model.FileMetadata, lineNr int) (model.VulnerabilityLines, bool) {
	fileLines := file.Lines()
	if lineNr <= 1 || lineNr > len(fileLines) {
		return model.VulnerabilityLines{}, false
	}
	return model.VulnerabilityLines{
		Line:         lineNr,
		VulnLines:    detector.GetAdjacentVulnLines(lineNr-1, 3, fileLines),
		ResolvedFile: file.FilePath,
		VulnerablilityLocation: model.ResourceLocation{
			Start: model.ResourceLine{Line: lineNr},
			End:   model.ResourceLine{Line: lineNr},
		},
	}, true
}

// resolvePlanLineInfoPath walks a Plan JSON LineInfoDocument through nested
// objects (e.g. tags.Owner, metadata.enable-oslogin) and nested arrays of
// objects (e.g. spec[0].container[0].security_context[0].privileged) where
// json_line.go stores line markers under `_dd_lines._dd_<key>._dd_arr[i]`.
// Handles both typed *model.LineObject maps (lazy loader) and plain JSON maps
// (eager parser). If a trailing segment is absent, returns the deepest matched
// parent line within the resource.
func resolvePlanLineInfoPath(doc map[string]interface{}, kind, resType, resName string, path []any) int {
	if doc == nil || len(path) == 0 {
		return -1
	}
	sec, _ := doc[kind].(map[string]interface{})
	byType, _ := sec[resType].(map[string]interface{})
	resNode, _ := byType[resName].(map[string]interface{})
	if resNode == nil {
		return -1
	}
	curNode := resNode
	var curArr []interface{}
	lineMap := resNode["_dd_lines"]
	if lineMap == nil {
		return -1
	}
	var lineObj interface{}
	bestLine := -1
	for _, rawSeg := range path {
		switch seg := rawSeg.(type) {
		case string:
			next, ok := planLineMapChild(lineMap, "_dd_"+seg)
			if !ok {
				return bestLine
			}
			lineObj = next
			curNode, curArr, lineMap = planLineChildStep(curNode, seg)
			if l := planLineObjLine(next); l > 0 {
				bestLine = l
			}
		case int, float64, json.Number:
			idx, ok := planPathIndex(seg)
			if !ok {
				return bestLine
			}
			elem, ok := planLineObjArrElem(lineObj, idx)
			if !ok {
				return bestLine
			}
			lineMap = elem
			lineObj = nil
			curNode, curArr = planLineArrStep(curArr, idx)
			if def, ok := planLineMapChild(lineMap, "_dd__default"); ok {
				if l := planLineObjLine(def); l > 0 {
					bestLine = l
				}
			}
		default:
			return bestLine
		}
	}
	return bestLine
}

func planLineChildStep(curNode map[string]interface{}, key string) (
	childNode map[string]interface{}, childArr []interface{}, childLines interface{},
) {
	if curNode == nil {
		return nil, nil, nil
	}
	switch child := curNode[key].(type) {
	case map[string]interface{}:
		return child, nil, child["_dd_lines"]
	case []interface{}:
		return nil, child, nil
	default:
		return nil, nil, nil
	}
}

func planLineArrStep(curArr []interface{}, idx int) (elemNode map[string]interface{}, nextArr []interface{}) {
	if idx < 0 || idx >= len(curArr) {
		return nil, nil
	}
	switch elem := curArr[idx].(type) {
	case map[string]interface{}:
		return elem, nil
	case []interface{}:
		return nil, elem
	default:
		return nil, nil
	}
}

func planLineMapChild(m interface{}, key string) (interface{}, bool) {
	switch t := m.(type) {
	case map[string]*model.LineObject:
		v, ok := t[key]
		return v, ok && v != nil
	case map[string]interface{}:
		v, ok := t[key]
		return v, ok && v != nil
	default:
		return nil, false
	}
}

func planLineObjLine(lo interface{}) int {
	switch t := lo.(type) {
	case *model.LineObject:
		if t != nil {
			return t.Line
		}
	case map[string]interface{}:
		switch n := t["_dd_line"].(type) {
		case int:
			return n
		case float64:
			return int(n)
		case json.Number:
			if i, err := n.Int64(); err == nil {
				return int(i)
			}
		}
	}
	return -1
}

func planLineObjArrElem(lo interface{}, idx int) (interface{}, bool) {
	if idx < 0 {
		return nil, false
	}
	switch t := lo.(type) {
	case *model.LineObject:
		if t != nil && idx < len(t.Arr) {
			return t.Arr[idx], true
		}
	case map[string]interface{}:
		if arr, ok := t["_dd_arr"].([]interface{}); ok && idx < len(arr) {
			return arr[idx], arr[idx] != nil
		}
	}
	return nil, false
}

func planPathIndex(v any) (int, bool) {
	switch n := v.(type) {
	case int:
		return n, true
	case float64:
		return int(n), true
	case json.Number:
		i, err := n.Int64()
		return int(i), err == nil
	default:
		return 0, false
	}
}

// formatPlanSearchKey builds a search key for the Plan JSON detector using
// square-bracket quoting for dotted map keys (e.g. `tags[foo.bar]`), which
// pkg/detector/search_key_path.go preserves as a single key segment.
func formatPlanSearchKey(kind, resType, resName string, path []any) string {
	if resType == "" || resName == "" {
		return ""
	}
	var b strings.Builder
	if len(path) == 0 || kind == dataRoot {
		b.WriteString(kind)
		b.WriteByte('.')
	}
	b.WriteString(resType)
	b.WriteByte('[')
	b.WriteString(resName)
	b.WriteByte(']')
	for _, seg := range path {
		switch s := seg.(type) {
		case string:
			if strings.ContainsAny(s, ".[]") {
				b.WriteByte('[')
				b.WriteString(s)
				b.WriteByte(']')
			} else {
				b.WriteByte('.')
				b.WriteString(s)
			}
		case json.Number:
			b.WriteByte('[')
			b.WriteString(s.String())
			b.WriteByte(']')
		case float64:
			fmt.Fprintf(&b, "[%d]", int(s))
		case int:
			fmt.Fprintf(&b, "[%d]", s)
		}
	}
	return b.String()
}
