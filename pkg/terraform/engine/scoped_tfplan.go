/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package tfengine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/big"
	"slices"
	"strings"
	"sync"

	"github.com/DataDog/datadog-iac-scanner/pkg/detector"
	"github.com/DataDog/datadog-iac-scanner/pkg/engine"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	tfaddress "github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/address"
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
	planAttrType        = "type"
	planAttrValue       = "value"
	planAttrTags        = "tags"
	planAttrLabels      = "labels"
	planAttrTagsAll     = "tags_all"
	planAttrEffLabels   = "effective_labels"
	planUnknownBlockKey = "_block"
	jsonLiteralNull     = "null"
	planRefCount        = "count"
	planRefPath         = "path"
	planRefTerraform    = "terraform"
	planRefSelf         = "self"
	maxPlanRefDepth     = 16
)

type planIndex struct {
	deletedAddrs       map[string]bool
	afterUnknownByAddr map[string]any
	// providerKeyByID is each resource's provider configuration key, from
	// the plan's configuration.
	providerKeyByID    map[string]string
	seenAddrs          map[string]bool
	idCounts           map[string]int
	byModuleBlock      map[string]map[string][]string
	byExactAddr        map[string]string
	childModAddrs      map[string]map[string][]string // parentModAddr -> callName -> concrete child module addresses
	parentByModAddr    map[string]string              // childModAddr -> parentModAddr
	callExprsByChild   map[string]map[string][]string // childModAddr -> argName -> parent expression references
	outputsByModAddr   map[string]map[string][]string // modAddr -> outputName -> module output references
	providerHasDefTags map[string]bool                // providerConfigKey -> declares default_tags / default_labels
	providerRegion     map[string]string              // providerConfigKey -> static region string
	providerRegionUnk  map[string]bool                // providerConfigKey -> non-static region expression
	explicitNullExprs  map[string]bool                // configScope|ownerKey|attrKey -> raw JSON had `"constant_value": null`
	exactConfigVals    map[string]any                 // configScope|ownerKey|attrKey -> exact json.Number-decoded constant/default
	literals           *tfeval.LiteralCandidateIndex
	openedBy           map[string]map[string]bool // incomplete.refs key -> IDs of the resources whose references opened it
	contradicted       map[string]map[string]bool // resource ID + "\x00" + attribute path -> targets its known value is not
	hasDuplicates      bool
	configLines        *planConfigKeyLines // lines of the plan file's configuration declarations
}

// streamPlanScopedUnits decodes, emits, and drops one Terraform Plan JSON
// ScopedUnit at a time so large plans never overlap in memory with legacy
// documents or with each other.
func streamPlanScopedUnits(
	ctx context.Context,
	files model.FileMetadatas,
	repoPath string,
	hclEdges planHCLEdgesFunc,
	emit func(*engine.ScopedUnit) error,
) error {
	for _, f := range files {
		if err := ctx.Err(); err != nil {
			return err
		}
		if f == nil || f.Kind != model.KindTerraformPlan || f.OriginalData == "" {
			continue
		}
		unit, ok := buildSinglePlanScopedUnit(ctx, f, repoPath, hclEdges)
		if !ok || unit == nil {
			continue
		}
		if err := emit(unit); err != nil {
			return err
		}
	}
	return nil
}

// planHCLEdgesFunc returns the edges of the HCL root the plan in f was made
// from, given its configuration.root_module and its variables; nil when there
// is none.
type planHCLEdgesFunc func(
	ctx context.Context, f *model.FileMetadata, rootModule json.RawMessage, vars map[string]*tfjson.PlanVariable,
) *hclRootEdges

// buildSinglePlanScopedUnit builds the unit of the plan in f. When hclEdges
// returns the edges of the HCL root the plan was made from, the plan's edges
// are upgraded with them (see mergeHCLEdges); a nil hclEdges builds the plan
// alone.
func buildSinglePlanScopedUnit(
	ctx context.Context,
	f *model.FileMetadata,
	repoPath string,
	hclEdges planHCLEdgesFunc,
) (*engine.ScopedUnit, bool) {
	plan, priorState, rawCfgMeta, explicitIncomplete, ok := decodePlanExactNumbers([]byte(f.OriginalData))
	if !ok {
		return nil, false
	}
	if isPlanEmpty(plan, priorState) {
		return nil, true
	}

	unit := &engine.ScopedUnit{
		ID:        scopedRootID(f.FilePath, repoPath),
		Platform:  platforms.Terraform,
		Resources: make(map[string][]*engine.ScopedResource),
		ByID:      make(map[string]*engine.ScopedResource),
	}
	unit.Incomplete.Parse = explicitIncomplete || len(plan.DeferredChanges) > 0

	pidx := newPlanIndex(plan, rawCfgMeta)
	pidx.configLines = newPlanConfigKeyLines(f)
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
		pidx.indexProviderConfigs(plan.Config.ProviderConfigs)
		pidx.indexConfigModuleIO(plan.Config.RootModule, "")
		pidx.attachConfigModule(f, unit, plan.Config.RootModule, "")
		rootOutputs = plan.Config.RootModule.Outputs
	} else {
		// Without configuration expressions, Plan references and unconfigured
		// unknowns cannot be resolved; mark parse incomplete so absence checks
		// do not fire on missing provenance.
		unit.Incomplete.Parse = true
	}
	pidx.attachEffectiveTagsAndLiteralRefs(unit)
	if hclEdges != nil {
		if root := hclEdges(ctx, f, rawCfgMeta.rootModule, plan.Variables); root != nil {
			pidx.mergeHCLEdges(ctx, unit, root)
		}
	}
	pidx.buildReverseEdges(unit, rootOutputs)

	if len(unit.ByID) == 0 {
		return nil, true
	}
	return unit, true
}

// decodePlanExactNumbers decodes a Terraform plan JSON once with UseJSONNumber
// enabled on both the outer Plan and any nested prior_state State so exact
// numbers (including values outside float64) never fail or round.
type planRawConfigMeta struct {
	explicitNulls map[string]bool
	exactVals     map[string]any
	rootModule    json.RawMessage // configuration.root_module
}

func decodePlanExactNumbers(raw []byte) (
	plan *tfjson.Plan,
	priorState *tfjson.State,
	rawCfgMeta planRawConfigMeta,
	explicitIncomplete bool,
	ok bool,
) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		return nil, nil, planRawConfigMeta{}, false, false
	}
	if rawComplete, has := top["complete"]; has {
		var complete *bool
		if json.Unmarshal(rawComplete, &complete) == nil && complete != nil && !*complete {
			explicitIncomplete = true
		}
	}
	if rawCfg, hasCfg := top["configuration"]; hasCfg && len(rawCfg) > 0 && string(rawCfg) != jsonLiteralNull {
		rawCfgMeta = collectPlanRawConfigMeta(rawCfg)
	}
	if rawPrior, hasPrior := top["prior_state"]; hasPrior && len(rawPrior) > 0 && string(rawPrior) != jsonLiteralNull {
		var st tfjson.State
		st.UseJSONNumber(true)
		if err := json.Unmarshal(rawPrior, &st); err != nil {
			return nil, nil, planRawConfigMeta{}, false, false
		}
		priorState = &st
		delete(top, "prior_state")
		var err error
		raw, err = json.Marshal(top)
		if err != nil {
			return nil, nil, planRawConfigMeta{}, false, false
		}
	}
	var p tfjson.Plan
	p.UseJSONNumber(true)
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, nil, planRawConfigMeta{}, false, false
	}
	return &p, priorState, rawCfgMeta, explicitIncomplete, true
}

func newPlanIndex(plan *tfjson.Plan, cfgMeta planRawConfigMeta) *planIndex {
	pidx := &planIndex{
		deletedAddrs:       make(map[string]bool),
		afterUnknownByAddr: make(map[string]any),
		providerKeyByID:    make(map[string]string),
		seenAddrs:          make(map[string]bool),
		idCounts:           make(map[string]int),
		byModuleBlock:      make(map[string]map[string][]string),
		byExactAddr:        make(map[string]string),
		childModAddrs:      make(map[string]map[string][]string),
		parentByModAddr:    make(map[string]string),
		callExprsByChild:   make(map[string]map[string][]string),
		outputsByModAddr:   make(map[string]map[string][]string),
		providerHasDefTags: make(map[string]bool),
		providerRegion:     make(map[string]string),
		providerRegionUnk:  make(map[string]bool),
		explicitNullExprs:  cfgMeta.explicitNulls,
		exactConfigVals:    cfgMeta.exactVals,
		literals:           tfeval.NewLiteralCandidateIndex(),
		openedBy:           make(map[string]map[string]bool),
		contradicted:       make(map[string]map[string]bool),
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
				hop += tfaddress.InstanceSuffix(idxStep.Key)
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
		// The candidate's provider configuration and region are read at lookup,
		// once the configuration and the provider regions are attached.
		for _, idAttr := range tfeval.LiteralIdentityAttrs() {
			if s, ok := values[idAttr].(string); ok && s != "" {
				pidx.literals.AddCandidate(s, tfeval.LiteralCandidate{ID: resID, Type: resType})
			}
		}
		if key, ok := tfeval.AzureIDKey(resType, func(name string) (string, bool) {
			v, isString := values[name].(string)
			return v, isString
		}); ok {
			pidx.literals.AddCandidate(key, tfeval.LiteralCandidate{ID: resID, Type: resType})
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
		Locate:           newPlanScopedLocator(f, block, sourceSection, "", nil, pidx.unknownLineFunc(addr, unknowns)),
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
		return key + tfaddress.InstanceSuffix(cty.StringVal(idx))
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
	computedUnknowns = extractPlanPolicyComputedUnknowns(unknowns)
	if resType == "aws_cloudwatch_log_metric_filter" {
		if computed == nil {
			computed = make(map[string]any)
		}
		if computedUnknowns == nil {
			computedUnknowns = make(map[string]any)
		}
		tfeval.AttachCloudWatchFilterComputed(resType, attrs, unknowns, computed, computedUnknowns)
	}
	if len(computed) == 0 {
		computed = nil
	}
	if len(computedUnknowns) == 0 {
		computedUnknowns = nil
	}
	return computed, computedUnknowns
}

func extractPlanPolicyComputedUnknowns(unknowns map[string]any) map[string]any {
	if len(unknowns) == 0 {
		return nil
	}
	var out map[string]any
	if b, ok := unknowns[planUnknownBlockKey].(bool); ok && b {
		return map[string]any{planUnknownBlockKey: true}
	}
	for k, u := range unknowns {
		if u == nil || !tfeval.IsPolicyAttrName(k) {
			continue
		}
		if out == nil {
			out = make(map[string]any)
		}
		out[k+"_doc"] = true
	}
	return out
}

func extractPlanPolicyComputed(attrs map[string]any) map[string]any {
	var computed map[string]any
	for k, v := range attrs {
		// Only the policy attributes the HCL scan decodes get a *_doc: a JSON string in any other
		// attribute is not a policy document.
		s, ok := v.(string)
		if !ok || !tfeval.IsPolicyAttrName(k) {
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
	// A child module with no planned resources (a passthrough of inputs to
	// outputs) is absent from planned_values; register it from configuration
	// before its inputs and outputs are indexed, so references through it
	// resolve.
	childAddrs := pidx.childModAddrs[modAddr][callName]
	if mc.Module != nil {
		childAddrs = pidx.configChildAddrs(modAddr, callName, mc)
	}
	for _, childAddr := range childAddrs {
		if len(argMap) > 0 {
			pidx.callExprsByChild[childAddr] = argMap
		}
		if mc.Module != nil {
			pidx.indexConfigModuleIO(mc.Module, childAddr)
		}
	}
}

func (pidx *planIndex) attachConfigModule(f *model.FileMetadata, unit *engine.ScopedUnit, cfgMod *tfjson.ConfigModule, modAddr string) {
	if cfgMod == nil {
		return
	}
	// Only planned instances exist: a configured resource missing from
	// planned_values has no instance, and a partial plan is incomplete.
	pidx.attachConfigModuleRefs(f, unit, cfgMod, modAddr)
}

func isPlanEmpty(plan *tfjson.Plan, priorState *tfjson.State) bool {
	return plan.PlannedValues == nil && priorState == nil && len(plan.ResourceChanges) == 0 && plan.Config == nil
}

func (pidx *planIndex) configChildAddrs(modAddr, callName string, mc *tfjson.ModuleCall) []string {
	if existing := pidx.childModAddrs[modAddr][callName]; len(existing) > 0 {
		return existing
	}
	if mc.CountExpression != nil || mc.ForEachExpression != nil || planExprMapRefsEachOrCount(mc.Expressions) {
		return nil
	}
	// A child module declaring managed resources yet planning none was
	// disabled (e.g. `for_each = toset([])` with constant arguments, where
	// Terraform omits both `for_each_expression` and `each.*` refs). Only a
	// module without resources, which planned_values leaves out, is given an
	// address here so references through its outputs resolve.
	if planConfigModuleHasManagedResources(mc.Module) {
		return nil
	}
	childAddr := "module." + callName
	if modAddr != "" {
		childAddr = modAddr + "." + childAddr
	}
	pidx.registerChildModule(modAddr, childAddr)
	return []string{childAddr}
}

func planConfigModuleHasManagedResources(cfgMod *tfjson.ConfigModule) bool {
	if cfgMod == nil {
		return false
	}
	for _, cr := range cfgMod.Resources {
		if cr != nil && cr.Mode == tfjson.ManagedResourceMode {
			return true
		}
	}
	for _, mc := range cfgMod.ModuleCalls {
		if mc != nil && planConfigModuleHasManagedResources(mc.Module) {
			return true
		}
	}
	return false
}

// planExprMapRefsEachOrCount reports whether a module call's expressions
// reference `each.*` or `count.*`, which Terraform Plan JSON preserves even
// when `for_each = toset([])` omits `for_each_expression`.
func planExprMapRefsEachOrCount(exprs map[string]*tfjson.Expression) bool {
	for _, expr := range exprs {
		if expr == nil {
			continue
		}
		for _, ref := range expr.References {
			if ref == resourceEachRoot || strings.HasPrefix(ref, resourceEachRoot+".") ||
				ref == planRefCount || strings.HasPrefix(ref, planRefCount+".") {
				return true
			}
		}
		for _, nested := range expr.NestedBlocks {
			if planExprMapRefsEachOrCount(nested) {
				return true
			}
		}
	}
	return false
}

func (pidx *planIndex) attachConfigModuleRefs(f *model.FileMetadata, unit *engine.ScopedUnit, cfgMod *tfjson.ConfigModule, modAddr string) {
	if cfgMod == nil {
		return
	}
	for _, cr := range cfgMod.Resources {
		pidx.attachConfigResource(unit, cr, modAddr)
	}
	pidx.attachConfigDeclarations(f, unit, cfgMod, modAddr)
	for _, callName := range slices.Sorted(maps.Keys(cfgMod.ModuleCalls)) {
		mc := cfgMod.ModuleCalls[callName]
		if mc == nil || mc.Module == nil {
			continue
		}
		for _, childAddr := range pidx.childModAddrs[modAddr][callName] {
			pidx.attachConfigModuleRefs(f, unit, mc.Module, childAddr)
		}
	}
}

func (pidx *planIndex) indexProviderConfigs(configs map[string]*tfjson.ProviderConfig) {
	for key, pc := range configs {
		if pc == nil || pc.Expressions == nil {
			continue
		}
		if pc.Expressions["default_tags"] != nil || pc.Expressions["default_labels"] != nil {
			pidx.providerHasDefTags[key] = true
		}
		if regExpr := pc.Expressions["region"]; regExpr != nil {
			if isKnownPlanConstant(regExpr) {
				if s, ok := regExpr.ConstantValue.(string); ok && s != "" {
					pidx.providerRegion[key] = s
				}
			} else if !pidx.explicitNullExprs[planNullExprKey("", "provider."+key, "region")] {
				pidx.providerRegionUnk[key] = true
			}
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
	cfgScope := stripModuleIndices(modAddr)
	nullCheck := func(attrKey string) bool {
		return pidx.explicitNullExprs[planNullExprKey(cfgScope, cr.Address, attrKey)]
	}
	for _, id := range instanceIDs {
		res := unit.ByID[id]
		if res == nil {
			continue
		}
		// Preserve after_unknown for data sources (especially pending
		// ActionRead outputs that are computed by the provider even though
		// they are not written in configuration.expressions).
		var pendingCond []string
		if cr.Mode == tfjson.DataResourceMode {
			projectPlanDataConfigConstants(res, cr.Expressions)
		} else if len(res.Unknowns) > 0 {
			pendingCond = conditionalPlanUnknowns(cr.Type, res.Unknowns, cr.Expressions)
			res.Unknowns = pruneUnconfiguredUnknowns(res.Attrs, res.Unknowns, cr.Expressions, provHasDefaults, nullCheck)
		}
		stripPlannedNestedBlockNulls(res.Attrs, cr.Expressions)
		pidx.attachPlanProviderRegion(res, cr.ProviderConfigKey)
		pidx.providerKeyByID[res.ID] = cr.ProviderConfigKey
		attachPlanProvisioners(res, cr.Provisioners)
		if cr.Type == "aws_instance" {
			restorePlanUserDataConstants(res, cr.Expressions)
		}
		if cr.Type == "aws_security_group" {
			stripUnconfiguredSGDefaultDescription(res, cr.Expressions, nullCheck)
		}
		res.Unknowns = tfeval.ApplyProviderFacts(res.Type, res.Attrs, res.Unknowns)
		res.Unknowns = restoreUnresolvedConditionalDefaults(res.Attrs, res.Unknowns, pendingCond)
	}
	pidx.attachPlanExprMap(unit, cr.Expressions, "", modAddr, instanceIDs, true)
}

// conditionalDefaultAttrs maps each resource type with a conditional provider default to the
// top-level attributes that default depends on, built once.
var conditionalDefaultAttrs = sync.OnceValue(func() map[string]map[string]bool {
	out := make(map[string]map[string]bool)
	for resType, spec := range tfeval.AllProviderFacts() {
		for _, cd := range spec.ConditionalDefaults {
			if out[resType] == nil {
				out[resType] = make(map[string]bool)
			}
			out[resType][cd.Path] = true
		}
	}
	return out
})

// conditionalPlanUnknowns returns the omitted attributes of resType that the provider defaults
// conditionally and the plan marks unknown, before the plan's unknown marks are pruned.
func conditionalPlanUnknowns(resType string, unknowns map[string]any, exprs map[string]*tfjson.Expression) []string {
	var out []string
	for attr := range conditionalDefaultAttrs()[resType] {
		if _, written := exprs[attr]; written {
			continue
		}
		if unknown, _ := unknowns[attr].(bool); unknown {
			out = append(out, attr)
		}
	}
	return out
}

// restoreUnresolvedConditionalDefaults marks unknown each of attrs the provider facts did not
// set: the plan says the provider decides them at apply, and a condition of their default that
// is not known leaves them unresolved, so a rule must not read them as absent.
func restoreUnresolvedConditionalDefaults(attrs, unknowns map[string]any, attrNames []string) map[string]any {
	for _, attr := range attrNames {
		if _, present := attrs[attr]; present {
			continue
		}
		if unknowns == nil {
			unknowns = make(map[string]any)
		}
		unknowns[attr] = true
	}
	return unknowns
}

// stripUnconfiguredSGDefaultDescription removes the AWS provider's schema
// default description ("Managed by Terraform") when description was omitted in
// configuration so Plan JSON matches HCL's dd.is_absent(sg, ["description"]).
func stripUnconfiguredSGDefaultDescription(
	res *engine.ScopedResource,
	exprs map[string]*tfjson.Expression,
	isExplicitNull func(string) bool,
) {
	if res == nil || !isNullOrUnsetPlanExpr(exprs["description"], isExplicitNull("description")) {
		return
	}
	if desc, ok := res.Attrs["description"].(string); ok && desc == "Managed by Terraform" {
		delete(res.Attrs, "description")
	}
}

// attachPlanProvisioners projects configuration.resources[].provisioners into
// computed.provisioners with the same shape as HCL (`[{"type": ..., ...}]`).
func attachPlanProvisioners(res *engine.ScopedResource, provs []*tfjson.ConfigProvisioner) {
	if res == nil || len(provs) == 0 {
		return
	}
	out := make([]any, 0, len(provs))
	for _, p := range provs {
		if p == nil || p.Type == "" {
			continue
		}
		entry := map[string]any{planAttrType: p.Type}
		for k, expr := range p.Expressions {
			if isKnownPlanConstant(expr) {
				entry[k] = expr.ConstantValue
			}
		}
		out = append(out, entry)
	}
	if len(out) > 0 {
		if res.Computed == nil {
			res.Computed = make(map[string]any)
		}
		res.Computed["provisioners"] = out
	}
}

// restorePlanUserDataConstants preserves static literal user_data /
// user_data_base64 from configuration.expressions on aws_instance because
// Terraform Plan JSON replaces planned_values.user_data with its SHA1 digest.
func restorePlanUserDataConstants(res *engine.ScopedResource, exprs map[string]*tfjson.Expression) {
	if res == nil || len(exprs) == 0 {
		return
	}
	for _, k := range [...]string{"user_data", "user_data_base64"} {
		expr := exprs[k]
		if !isKnownPlanConstant(expr) {
			continue
		}
		if s, ok := expr.ConstantValue.(string); ok && s != "" {
			if res.Attrs == nil {
				res.Attrs = make(map[string]any)
			}
			res.Attrs[k] = s
			delete(res.Unknowns, k)
		}
	}
}

func (pidx *planIndex) attachPlanProviderRegion(res *engine.ScopedResource, provKey string) {
	if res == nil || provKey == "" {
		return
	}
	if pidx.providerRegionUnk[provKey] {
		setComputedUnknown(res, "provider_region", true)
		return
	}
	if reg := pidx.providerRegion[provKey]; reg != "" {
		if res.Computed == nil {
			res.Computed = make(map[string]any)
		}
		res.Computed["provider_region"] = reg
	}
}

func (pidx *planIndex) attachConfigDeclarations(
	f *model.FileMetadata,
	unit *engine.ScopedUnit,
	cfgMod *tfjson.ConfigModule,
	modAddr string,
) {
	pidx.attachPlanConfigVariables(f, unit, cfgMod.Variables, modAddr)
	pidx.attachPlanConfigOutputs(f, unit, cfgMod.Outputs, modAddr)
	pidx.attachPlanConfigModules(f, unit, cfgMod.ModuleCalls, modAddr)
}

// planDeclarationName is the name a Plan declaration's findings are reported
// under: the dotted path of the module calls that declare it, then its own
// name ("network.subnets.cidr"). A Plan holds every module in one file, so the
// call path is what keeps the same name in two modules apart.
func planDeclarationName(cfgScope, name string) string {
	if cfgScope == "" {
		return name
	}
	var b strings.Builder
	parts := strings.Split(cfgScope, ".")
	for i := 1; i < len(parts); i += 2 {
		b.WriteString(parts[i])
		b.WriteByte('.')
	}
	b.WriteString(name)
	return b.String()
}

func (pidx *planIndex) attachPlanConfigVariables(
	f *model.FileMetadata,
	unit *engine.ScopedUnit,
	vars map[string]*tfjson.ConfigVariable,
	modAddr string,
) {
	for _, name := range slices.Sorted(maps.Keys(vars)) {
		v := vars[name]
		if v == nil {
			continue
		}
		id := tfaddress.Instance(modAddr, tfaddress.Block{Kind: tfaddress.KindVariable, Name: name}, "")
		if unit.ByID[id] != nil {
			continue
		}
		attrs := make(map[string]any)
		if v.Description != "" {
			attrs["description"] = v.Description
		}
		if v.Default != nil {
			key := planNullExprKey(stripModuleIndices(modAddr), "var."+name, "default")
			if exact, ok := pidx.exactConfigVals[key]; ok {
				attrs["default"] = exact
			} else {
				attrs["default"] = v.Default
			}
		}
		if v.Sensitive {
			attrs["sensitive"] = true
		}
		block := model.TerraformBlock{Kind: tfaddress.KindVariable, Name: name}
		res := &engine.ScopedResource{
			ID:    id,
			Attrs: attrs,
			// Terraform Plan JSON configuration.variables omits source `type`
			// constraints; mark `type` unknown so absence checks fail closed.
			Unknowns:       map[string]any{planAttrType: true},
			Type:           tfeval.ScopedTypeVariable,
			FindingType:    tfaddress.KindVariable,
			Name:           planDeclarationName(stripModuleIndices(modAddr), name),
			FileID:         f.ID,
			TerraformBlock: block,
			Locate:         newPlanScopedLocator(f, block, tfaddress.KindVariable, stripModuleIndices(modAddr), pidx.configLines, nil),
		}
		unit.Resources[tfeval.ScopedTypeVariable] = append(unit.Resources[tfeval.ScopedTypeVariable], res)
		unit.ByID[id] = res
	}
}

func (pidx *planIndex) attachPlanConfigOutputs(
	f *model.FileMetadata,
	unit *engine.ScopedUnit,
	outputs map[string]*tfjson.ConfigOutput,
	modAddr string,
) {
	cfgScope := stripModuleIndices(modAddr)
	for _, name := range slices.Sorted(maps.Keys(outputs)) {
		out := outputs[name]
		if out == nil {
			continue
		}
		id := tfaddress.Instance(modAddr, tfaddress.Block{Kind: tfaddress.KindOutput, Name: name}, "")
		if unit.ByID[id] != nil {
			continue
		}
		attrs := make(map[string]any)
		var unknowns map[string]any
		if out.Description != "" {
			attrs["description"] = out.Description
		}
		if out.Sensitive {
			attrs["sensitive"] = true
		}
		if out.Expression != nil {
			outKey := planNullExprKey(cfgScope, "output."+name, planAttrValue)
			if isKnownPlanConstant(out.Expression) {
				if exact, ok := pidx.exactConfigVals[outKey]; ok {
					attrs[planAttrValue] = exact
				} else {
					attrs[planAttrValue] = out.Expression.ConstantValue
				}
			} else if !pidx.explicitNullExprs[outKey] {
				unknowns = map[string]any{planAttrValue: true}
			}
		}
		block := model.TerraformBlock{Kind: tfaddress.KindOutput, Name: name}
		res := &engine.ScopedResource{
			ID:             id,
			Attrs:          attrs,
			Unknowns:       unknowns,
			Type:           tfeval.ScopedTypeOutput,
			FindingType:    tfaddress.KindOutput,
			Name:           planDeclarationName(cfgScope, name),
			FileID:         f.ID,
			TerraformBlock: block,
			Locate:         newPlanScopedLocator(f, block, tfaddress.KindOutput, cfgScope, pidx.configLines, nil),
		}
		unit.Resources[tfeval.ScopedTypeOutput] = append(unit.Resources[tfeval.ScopedTypeOutput], res)
		unit.ByID[id] = res
		if out.Expression != nil {
			pidx.attachPlanExprMap(unit, map[string]*tfjson.Expression{planAttrValue: out.Expression}, "", modAddr, []string{id}, true)
		}
	}
}

func (pidx *planIndex) attachPlanConfigModules(
	f *model.FileMetadata,
	unit *engine.ScopedUnit,
	calls map[string]*tfjson.ModuleCall,
	modAddr string,
) {
	cfgScope := stripModuleIndices(modAddr)
	for _, name := range slices.Sorted(maps.Keys(calls)) {
		mc := calls[name]
		if mc == nil {
			continue
		}
		id := tfaddress.Instance(modAddr, tfaddress.Block{Kind: tfaddress.KindModule, Name: name}, "")
		if unit.ByID[id] != nil {
			continue
		}
		disabled, conditional := planModuleCallCardinality(mc, len(pidx.childModAddrs[modAddr][name]))
		attrs, unknowns := pidx.planModuleCallAttrs(cfgScope, name, mc)
		if conditional {
			if unit.Incomplete.Types == nil {
				unit.Incomplete.Types = make(map[string]bool)
			}
			unit.Incomplete.Types[tfeval.ScopedTypeModule] = true
		}
		block := model.TerraformBlock{Kind: tfaddress.KindModule, Name: name}
		res := &engine.ScopedResource{
			ID:             id,
			Attrs:          attrs,
			Unknowns:       unknowns,
			Type:           tfeval.ScopedTypeModule,
			FindingType:    tfaddress.KindModule,
			Name:           planDeclarationName(cfgScope, name),
			FileID:         f.ID,
			TerraformBlock: block,
			Locate:         newPlanScopedLocator(f, block, tfaddress.KindModule, cfgScope, pidx.configLines, nil),
		}
		unit.Resources[tfeval.ScopedTypeModule] = append(unit.Resources[tfeval.ScopedTypeModule], res)
		unit.ByID[id] = res
		// Keep disabled `terraform.module` declarations for source-pinning checks
		// (matching HCL) while omitting dependency edges for zero-instance calls.
		if !disabled && len(mc.Expressions) > 0 {
			pidx.attachPlanExprMap(unit, mc.Expressions, "", modAddr, []string{id}, !conditional)
		}
	}
}

func (pidx *planIndex) planModuleCallAttrs(cfgScope, name string, mc *tfjson.ModuleCall) (attrs, unknowns map[string]any) {
	attrs = make(map[string]any)
	if mc.Source != "" {
		attrs["source"] = mc.Source
	}
	if mc.VersionConstraint != "" {
		attrs["version"] = mc.VersionConstraint
	}
	for k, expr := range mc.Expressions {
		if expr == nil {
			continue
		}
		if isKnownPlanConstant(expr) {
			key := planNullExprKey(cfgScope, "module."+name, k)
			if exact, ok := pidx.exactConfigVals[key]; ok {
				attrs[k] = exact
			} else {
				attrs[k] = expr.ConstantValue
			}
		} else if !pidx.explicitNullExprs[planNullExprKey(cfgScope, "module."+name, k)] {
			if unknowns == nil {
				unknowns = make(map[string]any)
			}
			unknowns[k] = true
		}
	}
	return attrs, unknowns
}

func planModuleCallCardinality(mc *tfjson.ModuleCall, childCount int) (disabled, conditional bool) {
	if mc == nil {
		return false, false
	}
	if mc.CountExpression != nil {
		if isKnownPlanConstant(mc.CountExpression) {
			return isZeroPlanNumber(mc.CountExpression.ConstantValue), false
		}
		return false, childCount == 0
	}
	if mc.ForEachExpression != nil {
		if isKnownPlanConstant(mc.ForEachExpression) {
			return isEmptyPlanCollection(mc.ForEachExpression.ConstantValue), false
		}
		return false, childCount == 0
	}
	return false, false
}

func isZeroPlanNumber(v any) bool {
	switch n := v.(type) {
	case json.Number:
		f, err := n.Float64()
		return err == nil && f == 0
	case float64:
		return n == 0
	case int:
		return n == 0
	case int64:
		return n == 0
	}
	return false
}

func isEmptyPlanCollection(v any) bool {
	switch c := v.(type) {
	case map[string]any:
		return len(c) == 0
	case []any:
		return len(c) == 0
	}
	return false
}

// projectPlanDataConfigConstants copies static literal input arguments from
// configuration.expressions onto deferred ActionRead data sources whose
// planned_values/prior_state entry was absent, preserving unknown outputs.
func projectPlanDataConfigConstants(res *engine.ScopedResource, exprs map[string]*tfjson.Expression) {
	if res == nil || len(exprs) == 0 {
		return
	}
	for k, expr := range exprs {
		if !isKnownPlanConstant(expr) {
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

func isKnownPlanConstant(expr *tfjson.Expression) bool {
	return expr != nil &&
		expr.ConstantValue != nil &&
		expr.ConstantValue != tfjson.UnknownConstantValue &&
		len(expr.References) == 0 &&
		len(expr.NestedBlocks) == 0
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

// attachPlanExprMap records the references of exprs on the instances of one block.
// certain says whether those instances certainly exist: a conditional module call
// may not, and a reference from it is then never a certain link.
func (pidx *planIndex) attachPlanExprMap(
	unit *engine.ScopedUnit,
	exprs map[string]*tfjson.Expression,
	prefix, modAddr string,
	instanceIDs []string,
	certain bool,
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
					pidx.applyPlanExprRefs(unit, []string{id}, attrPath, targets, hasOpen, certain && pidx.planRefsDirect(instRefs, modAddr, 0))
				}
			} else {
				targets, hasOpen := pidx.resolvePlanExprRefs(expr.References, modAddr, make(map[string]bool), 0)
				pidx.applyPlanExprRefs(unit, instanceIDs, attrPath, targets, hasOpen, certain && pidx.planRefsDirect(expr.References, modAddr, 0))
			}
		}
		for _, nested := range expr.NestedBlocks {
			pidx.attachPlanExprMap(unit, nested, attrPath, modAddr, instanceIDs, certain)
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
// string matches a target self-identity attribute, or when the consumer's value
// is unknown and the expression is direct (see applyPlanSingleTarget); otherwise
// they are recorded as `inferred_refs` (or `incomplete.refs` if ambiguous/contradicted).
func (pidx *planIndex) applyPlanExprRefs(
	unit *engine.ScopedUnit,
	instanceIDs []string,
	attrPath string,
	targets []string,
	hasOpen, direct bool,
) {
	for _, id := range instanceIDs {
		res := unit.ByID[id]
		if res == nil {
			continue
		}
		if len(targets) > 0 {
			if len(targets) == 1 {
				pidx.applyPlanSingleTarget(unit, res, attrPath, targets[0], hasOpen, direct)
			} else {
				pidx.applyPlanMultiTargets(unit, res, attrPath, targets)
			}
		}
		if hasOpen {
			pidx.markOpenRef(unit, res.Type, res.ID, attrPath)
		}
	}
}

// applyPlanSingleTarget records a link from res.attrPath to its only target. The
// link is certain when the value is known to match the target, or when the value
// is unknown in a block the plan has, the expression is direct, and the argument
// names the target's type (tfeval.ArgumentNamesType): Plan JSON lists the
// references of an expression, not its shape, so a template that embeds the
// target's ID (`"${aws_s3_bucket.b.id}-logs"`) reads like a bare reference, and
// only an argument meant to name such a resource makes the reference its
// identity. The target is one instance only because an unindexed reference to a
// counted or for_each block resolves to several. A known value that does not
// match is contradicted and never a link.
func (pidx *planIndex) applyPlanSingleTarget(
	unit *engine.ScopedUnit, res *engine.ScopedResource, attrPath, targetID string, hasOpen, direct bool,
) {
	attrPath = refinePlanFlatBlockAttrPath(res, attrPath)
	target := unit.ByID[targetID]
	if target == nil {
		if tfeval.IsExternalModuleOutputID(targetID) {
			tfeval.AddTypedEdge(&res.InferredRefs, tfeval.ScopedTypeOutput, attrPath, targetID)
		}
		return
	}
	kind := planTargetMatchKind(res, attrPath, target)
	if kind == planMatchPossible && direct && !strings.HasPrefix(target.Type, "terraform.") &&
		tfeval.ArgumentNamesType(attrPath, target.Type) && planValueUnknownInPlace(res, attrPath) {
		kind = planMatchConfirmed
	}
	switch kind {
	case planMatchConfirmed:
		if hasOpen {
			tfeval.AddTypedEdge(&res.InferredRefs, target.Type, attrPath, target.ID)
		} else {
			tfeval.AddTypedEdge(&res.Refs, target.Type, attrPath, target.ID)
		}
	case planMatchPossible:
		tfeval.AddTypedEdge(&res.InferredRefs, target.Type, attrPath, target.ID)
	case planMatchContradicted:
		pidx.markContradicted(res.ID, attrPath, target.ID)
		pidx.markOpenRef(unit, res.Type, res.ID, attrPath)
	}
}

func (pidx *planIndex) applyPlanMultiTargets(unit *engine.ScopedUnit, res *engine.ScopedResource, attrPath string, targets []string) {
	attrPath = refinePlanFlatBlockAttrPath(res, attrPath)
	for _, tid := range targets {
		target := unit.ByID[tid]
		switch {
		case target == nil:
			if tfeval.IsExternalModuleOutputID(tid) {
				tfeval.AddTypedEdge(&res.InferredRefs, tfeval.ScopedTypeOutput, attrPath, tid)
			}
		case planTargetMatchKind(res, attrPath, target) == planMatchContradicted:
			pidx.markContradicted(res.ID, attrPath, target.ID)
		default:
			tfeval.AddTypedEdge(&res.InferredRefs, target.Type, attrPath, target.ID)
		}
	}
	pidx.markOpenRef(unit, res.Type, res.ID, attrPath)
}

// markContradicted records that the known value of the resource resID at
// attrPath is not the identity of targetID, which its references name.
func (pidx *planIndex) markContradicted(resID, attrPath, targetID string) {
	key := resID + "\x00" + attrPath
	if pidx.contradicted[key] == nil {
		pidx.contradicted[key] = make(map[string]bool)
	}
	pidx.contradicted[key][targetID] = true
}

// refinePlanFlatBlockAttrPath recovers the exact nested attribute path when
// Terraform Plan JSON flattens a SetNestedAttribute's references (e.g.
// aws_security_group `ingress`/`egress`) onto the outer attribute name while
// `after_unknown` pinpoints a single nested field (e.g. `security_groups`).
func refinePlanFlatBlockAttrPath(res *engine.ScopedResource, attrPath string) string {
	if res == nil || strings.Contains(attrPath, ".") || len(res.Unknowns) == 0 {
		return attrPath
	}
	blocks, ok := res.Unknowns[attrPath].([]any)
	if !ok || len(blocks) != 1 {
		return attrPath
	}
	blk, ok := blocks[0].(map[string]any)
	if !ok {
		return attrPath
	}
	soleField := ""
	for k, v := range blk {
		if !planUnknownHasTrue(v) {
			continue
		}
		if soleField != "" {
			return attrPath
		}
		soleField = k
	}
	if soleField == "" {
		return attrPath
	}
	return attrPath + "." + soleField
}

// planValueUnknownInPlace reports whether the plan leaves the value at the dotted
// attrPath unknown, inside a block the plan has: an unknown ancestor or element
// counts. A block the plan does not have holds no reference at all.
func planValueUnknownInPlace(res *engine.ScopedResource, attrPath string) bool {
	segs := strings.Split(attrPath, ".")
	return planPathPresent(res.Attrs, segs[:len(segs)-1]) && planUnknownAt(res.Unknowns, segs)
}

// planPathPresent reports whether the plan's values hold the path segs: each block
// on it is a list with an element that holds the rest of the path.
func planPathPresent(v any, segs []string) bool {
	if len(segs) == 0 {
		return true
	}
	switch x := v.(type) {
	case []any:
		return slices.ContainsFunc(x, func(e any) bool { return planPathPresent(e, segs) })
	case map[string]any:
		child, ok := x[segs[0]]
		return ok && child != nil && planPathPresent(child, segs[1:])
	}
	return false
}

// planUnknownAt reports whether the value at the path segs is unknown in the
// plan's unknowns u: the path or an ancestor is unknown, or a list on the path
// holds an unknown element.
func planUnknownAt(u any, segs []string) bool {
	switch v := u.(type) {
	case bool:
		return v
	case []any:
		return slices.ContainsFunc(v, func(e any) bool { return planUnknownAt(e, segs) })
	case map[string]any:
		if len(segs) == 0 {
			return false
		}
		child, ok := v[segs[0]]
		return ok && planUnknownAt(child, segs[1:])
	}
	return false
}

// planRefsDirect reports whether the value of an expression in modAddr is the value of
// the resource or data source it references: every reference names one, directly or
// through a variable or module output whose own expression does. Anything else (a
// local, each, count, path, terraform or self, or a variable or output that is not a
// plain reference) can make the value something other than the target, as in
// `var.x ? aws_a.b.id : null`.
func (pidx *planIndex) planRefsDirect(refs []string, modAddr string, depth int) bool {
	if len(refs) == 0 || depth > maxPlanRefDepth {
		return false
	}
	for _, ref := range refs {
		trav, diags := hclsyntax.ParseTraversalAbs([]byte(ref), "", hcl.InitialPos)
		if diags.HasErrors() || len(trav) < 2 || !pidx.planTraversalDirect(trav, modAddr, depth) {
			return false
		}
	}
	return true
}

// planTraversalDirect is planRefsDirect for one reference of at least two steps.
func (pidx *planIndex) planTraversalDirect(trav hcl.Traversal, modAddr string, depth int) bool {
	switch trav.RootName() {
	case moduleVariableRoot:
		varName := traversalPartName(trav[1])
		return len(trav) == 2 && modAddr != "" && varName != "" &&
			pidx.planRefsDirect(pidx.callExprsByChild[modAddr][varName], pidx.parentByModAddr[modAddr], depth+1)
	case moduleCallRoot:
		if len(trav) < 3 {
			return false
		}
		childAddr, outIdx := pidx.matchPlanChildModule(modAddr, traversalPartName(trav[1]), trav)
		return childAddr != "" && len(trav) == outIdx+1 &&
			pidx.planRefsDirect(pidx.outputsByModAddr[childAddr][traversalPartName(trav[outIdx])], childAddr, depth+1)
	case moduleLocalRoot, resourceEachRoot, planRefCount, planRefPath, planRefTerraform, planRefSelf:
		return false
	}
	return true
}

func planUnknownHasTrue(v any) bool {
	if b, ok := v.(bool); ok {
		return b
	}
	if s, ok := v.([]any); ok {
		for _, elem := range s {
			if planUnknownHasTrue(elem) {
				return true
			}
		}
	}
	return false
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
	// A known value is compared with the target's identity: a string, or a list of
	// strings (an attribute such as `groups`) that holds one of them. A list with an
	// unknown element may hold the reference's value there, so it does not contradict.
	var actual []string
	switch v := res.Attrs[attrPath].(type) {
	case string:
		actual = []string{v}
	case []any:
		for _, e := range v {
			s, ok := e.(string)
			if !ok {
				return planMatchPossible
			}
			actual = append(actual, s)
		}
		if planUnknownAt(res.Unknowns, strings.Split(attrPath, ".")) {
			return planMatchPossible
		}
	}
	if len(actual) == 0 || slices.Contains(actual, "") {
		return planMatchPossible
	}
	for k, raw := range target.Attrs {
		if !tfeval.IsResourceIdentityAttrForType(target.Type, k) {
			continue
		}
		if tv, ok := raw.(string); ok && slices.Contains(actual, tv) {
			return planMatchConfirmed
		}
	}
	return planMatchContradicted
}

// markOpenRef marks resType.attrPath open in unit, recording the resource
// whose reference opened it ("" when no resource did).
func (pidx *planIndex) markOpenRef(unit *engine.ScopedUnit, resType, openedBy, attrPath string) {
	key := resType + "." + attrPath
	if unit.Incomplete.Refs == nil {
		unit.Incomplete.Refs = make(map[string]bool)
	}
	unit.Incomplete.Refs[key] = true
	if pidx.openedBy[key] == nil {
		pidx.openedBy[key] = make(map[string]bool)
	}
	pidx.openedBy[key][openedBy] = true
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
	childAddr, outIdx := pidx.matchPlanChildModule(modAddr, callName, trav)
	if childAddr == "" || len(trav) <= outIdx {
		return planExternalModuleOutputFallback(modAddr, callName, trav[2:])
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
		return []string{tfaddress.Instance(childAddr, tfaddress.Block{Kind: tfaddress.KindOutput, Name: outName}, "")}, true
	}
	visited[key] = true
	targets, open := pidx.resolvePlanExprRefs(outRefs, childAddr, visited, depth+1)
	if len(trav) > outIdx+1 || len(targets) > 1 {
		return targets, true
	}
	return targets, open
}

func (pidx *planIndex) matchPlanChildModule(modAddr, callName string, trav hcl.Traversal) (childAddr string, outIdx int) {
	children := pidx.childModAddrs[modAddr][callName]
	if len(children) == 0 {
		return "", 2
	}
	if idxStep, isIdx := trav[2].(hcl.TraverseIndex); isIdx {
		want := "module." + callName + tfaddress.InstanceSuffix(idxStep.Key)
		if modAddr != "" {
			want = modAddr + "." + want
		}
		if slices.Contains(children, want) {
			return want, 3
		}
		return "", 3
	}
	if len(children) == 1 {
		return children[0], 2
	}
	return "", 2
}

func planExternalModuleOutputFallback(modAddr, callName string, rest hcl.Traversal) ([]string, bool) {
	if outID := planExternalModuleOutputID(modAddr, callName, rest); outID != "" {
		return []string{outID}, true
	}
	return nil, true
}

func planExternalModuleOutputID(modAddr, callName string, rest hcl.Traversal) string {
	if len(rest) == 0 {
		return ""
	}
	outIdx := 0
	suffix := ""
	if idxStep, isIdx := rest[0].(hcl.TraverseIndex); isIdx {
		suffix = tfaddress.InstanceSuffix(idxStep.Key)
		outIdx = 1
	}
	if len(rest) <= outIdx {
		return ""
	}
	outName := traversalPartName(rest[outIdx])
	if outName == "" {
		return ""
	}
	childAddr := tfaddress.Instance(modAddr, tfaddress.Block{Kind: tfaddress.KindModule, Name: callName}, suffix)
	return tfaddress.Instance(childAddr, tfaddress.Block{Kind: tfaddress.KindOutput, Name: outName}, "")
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
	if len(trav) > attrStepIdx && !planAttrRefNamesTarget(prefix != "", typ, trav[attrStepIdx:]) {
		return nil, true
	}
	return targets, false
}

// planAttrRefNamesTarget reports whether a reference through steps (from the
// first attribute on) names the block it starts from: through an identity
// attribute or, for a data source, an ID read from its result, as in HCL.
func planAttrRefNamesTarget(data bool, typ string, steps hcl.Traversal) bool {
	attrName := traversalPartName(steps[0])
	if attrName == "" || tfeval.IsResourceIdentityAttrForType(typ, attrName) {
		return true
	}
	return data && tfeval.TraversalEndsInID(steps)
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
	return tfaddress.InstanceSuffix(k)
}

func (pidx *planIndex) attachEffectiveTagsAndLiteralRefs(unit *engine.ScopedUnit) {
	for _, res := range unit.ByID {
		if strings.HasPrefix(res.Type, "terraform.") {
			continue
		}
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
		cand := cands[0]
		cand.Provider = pidx.providerKeyByID[cand.ID]
		cand.Region = planEffectiveRegion(unit.ByID[cand.ID])
		refProvider := pidx.providerKeyByID[res.ID]
		switch {
		case truncated:
			pidx.markOpenRef(unit, res.Type, res.ID, attrName)
		case refProvider != "" && tfeval.LiteralMatchIsCertain(res.Type, attrName, refProvider, planEffectiveRegion(res), cand):
			// As in HCL: a unique match that names the target, under the same
			// provider configuration and, for AWS, the same region, is confirmed.
			tfeval.AddTypedEdge(&res.Refs, cand.Type, attrName, cand.ID)
		default:
			tfeval.AddTypedEdge(&res.InferredRefs, cand.Type, attrName, cand.ID)
		}
	case 0:
		if truncated {
			pidx.markOpenRef(unit, res.Type, res.ID, attrName)
		}
	default:
		pidx.markOpenRef(unit, res.Type, res.ID, attrName)
	}
}

// planEffectiveRegion is the region a planned resource acts in, as
// tfeval.ResourceRegion gives it for HCL: its region value when it sets one,
// else its provider configuration's region. Known is false when either is
// unknown in the plan.
func planEffectiveRegion(res *engine.ScopedResource) tfeval.EffectiveRegion {
	if res == nil {
		return tfeval.EffectiveRegion{}
	}
	if res.Unknowns["region"] != nil {
		return tfeval.EffectiveRegion{}
	}
	if name, ok := res.Attrs["region"].(string); ok {
		return tfeval.EffectiveRegion{Name: name, Known: true}
	}
	if res.ComputedUnknowns["provider_region"] != nil {
		return tfeval.EffectiveRegion{}
	}
	name, _ := res.Computed["provider_region"].(string)
	return tfeval.EffectiveRegion{Name: name, Known: true}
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
				tfeval.AddTypedEdge(&target.InferredReferencedBy, tfaddress.KindOutput, "value", tfaddress.KindOutput+"."+outName)
			}
		}
		if open {
			pidx.markOpenRef(unit, tfaddress.KindOutput, "", "value")
		}
	}
}

// pruneUnconfiguredUnknowns drops the unknown marks of the attributes the configuration does not
// write, which are known to the plan as absent.
func pruneUnconfiguredUnknowns(
	attrs, unknowns map[string]any,
	exprs map[string]*tfjson.Expression,
	providerHasDefaultTags bool,
	isExplicitNull func(string) bool,
) map[string]any {
	if len(unknowns) == 0 {
		return nil
	}
	for k, u := range unknowns {
		if k == planUnknownBlockKey {
			continue
		}
		if k == planAttrTagsAll || k == planAttrEffLabels {
			pruneEmptyPlanTagsUnknown(unknowns, exprs, k, providerHasDefaultTags, isExplicitNull)
			continue
		}
		expr := exprs[k]
		if isNullOrUnsetPlanExpr(expr, isExplicitNull(k)) {
			delete(unknowns, k)
			continue
		}
		if restoreLiteralConstantUnknown(attrs, unknowns, k, u, expr) {
			continue
		}
		if uSlice, ok := u.([]any); ok && len(expr.NestedBlocks) > 0 {
			pruneNestedPlanUnknowns(attrs, unknowns, k, uSlice, expr.NestedBlocks, isExplicitNull)
		}
	}
	if len(unknowns) == 0 {
		return nil
	}
	return unknowns
}

func pruneEmptyPlanTagsUnknown(
	unknowns map[string]any,
	exprs map[string]*tfjson.Expression,
	k string,
	providerHasDefaultTags bool,
	isExplicitNull func(string) bool,
) {
	rawKey := planAttrTags
	if k == planAttrEffLabels {
		rawKey = planAttrLabels
	}
	if !providerHasDefaultTags && isNullOrUnsetPlanExpr(exprs[rawKey], isExplicitNull(rawKey)) {
		delete(unknowns, k)
	}
}

func restoreLiteralConstantUnknown(attrs, unknowns map[string]any, k string, u any, expr *tfjson.Expression) bool {
	b, isBool := u.(bool)
	if !isBool || !b || !isKnownPlanConstant(expr) {
		return false
	}
	if attrs != nil {
		attrs[k] = expr.ConstantValue
	}
	delete(unknowns, k)
	return true
}

func pruneNestedPlanUnknowns(
	attrs, unknowns map[string]any,
	k string,
	uSlice []any,
	nested []map[string]*tfjson.Expression,
	isExplicitNull func(string) bool,
) {
	var attrSlice []any
	if attrs != nil {
		attrSlice, _ = attrs[k].([]any)
	}
	if pruned := pruneUnconfiguredUnknownSlice(attrSlice, uSlice, nested, k, isExplicitNull); pruned == nil {
		delete(unknowns, k)
	} else {
		unknowns[k] = pruned
	}
}

func isNullOrUnsetPlanExpr(expr *tfjson.Expression, explicitNull bool) bool {
	return expr == nil || explicitNull
}

func planNullExprKey(cfgScope, owner, attr string) string {
	return cfgScope + "|" + owner + "|" + attr
}

// stripModuleIndices normalizes a concrete module address like
// `module.parent[0].module.child["a"]` to its configuration path
// `module.parent.module.child` so explicit-null lookups match configuration.
func stripModuleIndices(modAddr string) string {
	if !strings.Contains(modAddr, "[") {
		return modAddr
	}
	var b strings.Builder
	inBracket := false
	inQuote := false
	escaped := false
	for i := 0; i < len(modAddr); i++ {
		ch := modAddr[i]
		if inBracket {
			if inQuote {
				if escaped {
					escaped = false
				} else if ch == '\\' {
					escaped = true
				} else if ch == '"' {
					inQuote = false
				}
				continue
			}
			switch ch {
			case '"':
				inQuote = true
			case ']':
				inBracket = false
			}
			continue
		}
		if ch == '[' {
			inBracket = true
			continue
		}
		b.WriteByte(ch)
	}
	return b.String()
}

// collectPlanRawConfigMeta scans the raw JSON `configuration` block with
// json.Decoder.UseNumber() to:
//  1. Identify expression entries written with explicit `"constant_value": null`
//     (distinct from empty nonconstant expressions `{}` that terraform-json also
//     unmarshals with nil fields).
//  2. Preserve exact json.Number values for variable defaults and expression
//     constant_values (terraform-json's configuration decoders use plain
//     json.Unmarshal, which rounds integers above 2^53).
func collectPlanRawConfigMeta(rawCfg json.RawMessage) planRawConfigMeta {
	var cfg struct {
		ProviderConfig map[string]struct {
			Expressions map[string]json.RawMessage `json:"expressions"`
		} `json:"provider_config"`
		RootModule json.RawMessage `json:"root_module"`
	}
	if err := json.Unmarshal(rawCfg, &cfg); err != nil {
		return planRawConfigMeta{}
	}
	meta := planRawConfigMeta{
		explicitNulls: make(map[string]bool),
		exactVals:     make(map[string]any),
		rootModule:    cfg.RootModule,
	}
	for key, pc := range cfg.ProviderConfig {
		recordRawExprMeta("", "provider."+key, "", pc.Expressions, &meta)
	}
	if len(cfg.RootModule) > 0 {
		walkRawConfigMeta("", cfg.RootModule, &meta)
	}
	if len(meta.explicitNulls) == 0 {
		meta.explicitNulls = nil
	}
	if len(meta.exactVals) == 0 {
		meta.exactVals = nil
	}
	return meta
}

func walkRawConfigMeta(cfgScope string, rawMod json.RawMessage, meta *planRawConfigMeta) {
	var mod struct {
		Variables map[string]struct {
			Default json.RawMessage `json:"default"`
		} `json:"variables"`
		Resources []struct {
			Address     string                     `json:"address"`
			Expressions map[string]json.RawMessage `json:"expressions"`
		} `json:"resources"`
		Outputs map[string]struct {
			Expression json.RawMessage `json:"expression"`
		} `json:"outputs"`
		ModuleCalls map[string]struct {
			Expressions map[string]json.RawMessage `json:"expressions"`
			Module      json.RawMessage            `json:"module"`
		} `json:"module_calls"`
	}
	if err := json.Unmarshal(rawMod, &mod); err != nil {
		return
	}
	for name, v := range mod.Variables {
		if val, ok := decodeExactJSONValue(v.Default); ok && val != nil {
			meta.exactVals[planNullExprKey(cfgScope, "var."+name, "default")] = val
		}
	}
	for _, r := range mod.Resources {
		recordRawExprMeta(cfgScope, r.Address, "", r.Expressions, meta)
	}
	for name, o := range mod.Outputs {
		recordRawSingleExprMeta(cfgScope, "output."+name, planAttrValue, o.Expression, meta)
	}
	for name, mc := range mod.ModuleCalls {
		recordRawExprMeta(cfgScope, "module."+name, "", mc.Expressions, meta)
		if len(mc.Module) > 0 {
			childScope := "module." + name
			if cfgScope != "" {
				childScope = cfgScope + "." + childScope
			}
			walkRawConfigMeta(childScope, mc.Module, meta)
		}
	}
}

func recordRawExprMeta(cfgScope, owner, prefix string, exprs map[string]json.RawMessage, meta *planRawConfigMeta) {
	for k, raw := range exprs {
		fullKey := k
		if prefix != "" {
			fullKey = prefix + "." + k
		}
		if recordRawSingleExprMeta(cfgScope, owner, fullKey, raw, meta) {
			continue
		}
		// Nested blocks in configuration.expressions serialize as JSON arrays of objects.
		var blocks []map[string]json.RawMessage
		if json.Unmarshal(raw, &blocks) == nil {
			for i, blk := range blocks {
				recordRawExprMeta(cfgScope, owner, fmt.Sprintf("%s[%d]", fullKey, i), blk, meta)
			}
		}
	}
}

func recordRawSingleExprMeta(cfgScope, owner, attrKey string, raw json.RawMessage, meta *planRawConfigMeta) bool {
	if len(raw) == 0 {
		return false
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return false
	}
	cv, hasCV := m["constant_value"]
	if !hasCV {
		return true
	}
	if len(m) == 1 && strings.TrimSpace(string(cv)) == jsonLiteralNull {
		meta.explicitNulls[planNullExprKey(cfgScope, owner, attrKey)] = true
		return true
	}
	if val, ok := decodeExactJSONValue(cv); ok && val != nil {
		meta.exactVals[planNullExprKey(cfgScope, owner, attrKey)] = val
	}
	return true
}

func decodeExactJSONValue(raw json.RawMessage) (any, bool) {
	if len(raw) == 0 || strings.TrimSpace(string(raw)) == jsonLiteralNull {
		return nil, false
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, false
	}
	return v, true
}

func pruneUnconfiguredUnknownSlice(
	attrSlice, uSlice []any,
	nested []map[string]*tfjson.Expression,
	blockKey string,
	isExplicitNull func(string) bool,
) []any {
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
			elemPrefix := fmt.Sprintf("%s[%d].", blockKey, i)
			childNullCheck := func(attr string) bool {
				return isExplicitNull != nil && isExplicitNull(elemPrefix+attr)
			}
			p := pruneUnconfiguredUnknowns(attrMap, elemMap, nested[i], false, childNullCheck)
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
	switch blockKind {
	case tfaddress.KindOutput, tfaddress.KindVariable, tfaddress.KindModule:
		return []string{blockKind}
	case dataRoot:
		if sourceSection == dataRoot {
			return []string{dataRoot, terraformResourceBlock}
		}
		return []string{terraformResourceBlock, dataRoot}
	default:
		return []string{terraformResourceBlock}
	}
}

func newPlanScopedLocator(
	file *model.FileMetadata,
	block model.TerraformBlock,
	sourceSection, cfgScope string,
	cfgLines *planConfigKeyLines,
	unknownLine func(path []any) (line int, unknown bool),
) engine.ScopedLocator {
	kinds := planLocatorKinds(block.Kind, sourceSection)
	return func(
		ctx context.Context,
		path []any,
		d *detector.DetectLine,
	) (model.VulnerabilityLines, *model.FileMetadata, *model.TerraformOverrideFinding) {
		locate := func(path []any) model.VulnerabilityLines {
			var lines model.VulnerabilityLines
			for _, kind := range kinds {
				if lines = detectPlanScopedLine(ctx, file, d, block, kind, cfgScope, cfgLines, path); lines.Line > 0 {
					break
				}
			}
			return lines
		}
		var lines model.VulnerabilityLines
		if d != nil {
			if unknownLine != nil {
				if line, unknown := unknownLine(path); unknown {
					// The plan holds no value for it, so searching for the path
					// would find another resource's key of the same name: use
					// its after_unknown entry, or else its resource.
					if resolved, ok := buildPlanLineMatch(file, line); line > 0 && ok {
						return resolved, file, nil
					}
					path = nil
				}
			}
			lines = locate(path)
			if lines.Line <= 0 && len(path) > 0 {
				// Nothing locates the path, such as an attribute unknown until
				// apply: report the finding where its resource is reported.
				lines = locate(nil)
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

// unknownLineFunc returns, for a resource, whether a finding path starts with
// an attribute the plan marks unknown until apply, and the line of its
// after_unknown entry (-1 if none).
func (pidx *planIndex) unknownLineFunc(addr string, unknowns map[string]any) func(path []any) (int, bool) {
	return func(path []any) (int, bool) {
		if len(path) == 0 {
			return 0, false
		}
		attr, isAttr := path[0].(string)
		if unknown, _ := unknowns[attr].(bool); !isAttr || !unknown {
			return 0, false
		}
		if pidx.configLines == nil {
			return -1, true
		}
		return pidx.configLines.unknownLine(addr, attr), true
	}
}

func detectPlanScopedLine(
	ctx context.Context,
	file *model.FileMetadata,
	d *detector.DetectLine,
	block model.TerraformBlock,
	kind, cfgScope string,
	cfgLines *planConfigKeyLines,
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
	if block.Type == "" {
		// Non-resource Plan declarations (`output`, `variable`, `module`) live
		// under `configuration.root_module` (or its nested `module_calls`).
		if lineNr := resolvePlanConfigDeclLine(cfgLines, kind, block.Name, cfgScope, path); lineNr > 1 {
			if resolved, ok := buildPlanLineMatch(file, lineNr); ok {
				return resolved
			}
		}
		lines = d.DetectLine(ctx, file.WithoutLineInfoView(), searchKey)
		return lines
	}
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

func resolvePlanConfigDeclLine(cfgLines *planConfigKeyLines, kind, name, cfgScope string, path []any) int {
	sectionKey := planConfigSectionKey(kind)
	if cfgLines == nil || sectionKey == "" || name == "" {
		return -1
	}
	var keys []string
	if cfgScope != "" {
		parts := strings.Split(cfgScope, ".")
		for p := 0; p+1 < len(parts); p += 2 {
			if parts[p] != tfaddress.KindModule || parts[p+1] == "" {
				return -1
			}
			keys = append(keys, planConfigModuleCalls, parts[p+1], planConfigModule)
		}
	}
	keys = append(keys, sectionKey, name)
	declLine := cfgLines.line(keys)
	if declLine < 0 || len(path) == 0 {
		return declLine
	}
	if leaf, ok := path[0].(string); ok && leaf != "" {
		if l := cfgLines.line(append(keys, leaf)); l > 0 {
			return l
		}
	}
	return declLine
}

const (
	planConfigOutputs     = "outputs"
	planConfigVariables   = "variables"
	planConfigModuleCalls = "module_calls"
	planConfigModule      = "module"
)

// planConfigKeyLines records the line of every declaration key in a Plan's
// configuration: the outputs, variables and module_calls entries of
// root_module and of each nested module_calls[*].module, and the keys directly
// inside each entry. Keys are recorded by their path below root_module. The
// file is decoded once, on first use, with a JSON token walk, so strings,
// escapes, nesting and minified files cannot be mistaken for structure.
type planConfigKeyLines struct {
	once  sync.Once
	file  *model.FileMetadata
	lines map[string]int
}

func newPlanConfigKeyLines(file *model.FileMetadata) *planConfigKeyLines {
	return &planConfigKeyLines{file: file}
}

// line returns the 1-based line of the key at path below
// configuration.root_module, or -1 when the plan declares no such key.
func (k *planConfigKeyLines) line(path []string) int {
	k.once.Do(k.index)
	if l, ok := k.lines[strings.Join(path, "\x00")]; ok {
		return l
	}
	return -1
}

func (k *planConfigKeyLines) index() {
	k.lines = make(map[string]int)
	w := planConfigWalker{lines: k.lines, src: k.file.Lines()}
	w.dec = json.NewDecoder(&linesReader{lines: w.src})
	if !w.enter() {
		return
	}
	for w.err == nil && w.dec.More() {
		key, ok := w.key()
		if !ok {
			return
		}
		switch key {
		case "configuration":
			if w.enter() {
				w.configuration()
			}
		case "resource_changes":
			if w.enterArray() {
				w.resourceChanges()
			}
		default:
			w.skip()
		}
	}
}

// unknownLine returns the 1-based line of attr in the after_unknown of the
// resource_changes entry for address, or -1 when it has none.
func (k *planConfigKeyLines) unknownLine(address, attr string) int {
	return k.line([]string{planUnknownLinesKey, address, attr})
}

const (
	planAfterUnknown = "after_unknown"
	// planUnknownLinesKey prefixes the after_unknown key lines; it cannot be
	// a key of configuration.root_module.
	planUnknownLinesKey = "\x01" + planAfterUnknown
)

// planConfigWalker walks a Plan JSON token stream, recording key lines. Any
// decoding error stops the walk; the keys seen so far stay recorded.
type planConfigWalker struct {
	dec   *json.Decoder
	src   []string
	lines map[string]int
	err   error
	// line and lineStart track the line holding the decoder's offset.
	line, lineStart int
}

func (w *planConfigWalker) module(prefix []string) {
	for w.err == nil && w.dec.More() {
		key, ok := w.key()
		if !ok {
			return
		}
		switch key {
		case planConfigOutputs, planConfigVariables, planConfigModuleCalls:
			if w.enter() {
				w.entries(appendPath(prefix, key), key == planConfigModuleCalls)
			}
		default:
			w.skip()
		}
	}
	w.close()
}

// entries walks a declaration section: each key names a declaration, whose
// own keys are recorded too. A module call's "module" object is walked as a
// module.
func (w *planConfigWalker) entries(prefix []string, calls bool) {
	for w.err == nil && w.dec.More() {
		name, ok := w.key()
		if !ok {
			return
		}
		entry := appendPath(prefix, name)
		w.record(entry)
		if !w.enter() {
			continue
		}
		for w.err == nil && w.dec.More() {
			key, ok := w.key()
			if !ok {
				return
			}
			w.record(appendPath(entry, key))
			if calls && key == planConfigModule && w.enter() {
				w.module(appendPath(entry, key))
				continue
			}
			w.skip()
		}
		w.close()
	}
	w.close()
}

func appendPath(prefix []string, key string) []string {
	return append(slices.Clip(prefix), key)
}

// key reads an object key and moves the line cursor to it.
func (w *planConfigWalker) key() (string, bool) {
	tok, err := w.dec.Token()
	if err != nil {
		w.err = err
		return "", false
	}
	key, ok := tok.(string)
	if !ok {
		w.err = errors.New("plan JSON: expected an object key")
		return "", false
	}
	// The offset follows the key's closing quote; a JSON string never spans
	// lines, so the key is on the line holding the quote.
	pos := int(w.dec.InputOffset()) - 1
	for w.line < len(w.src) && pos >= w.lineStart+len(w.src[w.line])+1 {
		w.lineStart += len(w.src[w.line]) + 1
		w.line++
	}
	return key, true
}

func (w *planConfigWalker) record(path []string) {
	k := strings.Join(path, "\x00")
	if _, seen := w.lines[k]; !seen {
		w.lines[k] = w.line + 1
	}
}

func (w *planConfigWalker) configuration() {
	for w.err == nil && w.dec.More() {
		key, ok := w.key()
		if !ok {
			return
		}
		if key == "root_module" && w.enter() {
			w.module(nil)
			continue
		}
		w.skip()
	}
	w.close()
}

// resourceChanges records the line of each top-level key of every entry's
// change.after_unknown, under the entry's address.
func (w *planConfigWalker) resourceChanges() {
	for w.err == nil && w.dec.More() {
		if !w.enter() {
			continue
		}
		var address string
		var unknown map[string]int
		for w.err == nil && w.dec.More() {
			key, ok := w.key()
			if !ok {
				return
			}
			switch key {
			case "address":
				tok, err := w.dec.Token()
				if err != nil {
					w.err = err
					return
				}
				address, _ = tok.(string)
			case "change":
				if w.enter() {
					unknown = w.afterUnknown()
				}
			default:
				w.skip()
			}
		}
		w.close()
		if address == "" {
			continue
		}
		for attr, line := range unknown {
			w.lines[strings.Join([]string{planUnknownLinesKey, address, attr}, "\x00")] = line
		}
	}
	w.close()
}

// afterUnknown walks a change object and returns the line of each top-level
// key of its after_unknown.
func (w *planConfigWalker) afterUnknown() map[string]int {
	lines := map[string]int{}
	for w.err == nil && w.dec.More() {
		key, ok := w.key()
		if !ok {
			return lines
		}
		if key != planAfterUnknown {
			w.skip()
			continue
		}
		if !w.enter() {
			continue
		}
		for w.err == nil && w.dec.More() {
			attr, ok := w.key()
			if !ok {
				return lines
			}
			lines[attr] = w.line + 1
			w.skip()
		}
		w.close()
	}
	w.close()
	return lines
}

// enterArray opens the next value when it is an array, and skips it otherwise.
func (w *planConfigWalker) enterArray() bool {
	tok, err := w.dec.Token()
	if err != nil {
		w.err = err
		return false
	}
	switch tok {
	case json.Delim('['):
		return true
	case json.Delim('{'):
		w.skipNested()
	}
	return false
}

// enter reads the next value and reports whether it opens an object. Any
// other value is consumed whole.
func (w *planConfigWalker) enter() bool {
	tok, err := w.dec.Token()
	if err != nil {
		w.err = err
		return false
	}
	switch tok {
	case json.Delim('{'):
		return true
	case json.Delim('['):
		w.skipNested()
	}
	return false
}

// skip consumes the next value whole.
func (w *planConfigWalker) skip() {
	if w.enter() {
		w.skipNested()
	}
}

// skipNested consumes the rest of the object or array just opened.
func (w *planConfigWalker) skipNested() {
	for depth := 1; depth > 0; {
		tok, err := w.dec.Token()
		if err != nil {
			w.err = err
			return
		}
		switch tok {
		case json.Delim('{'), json.Delim('['):
			depth++
		case json.Delim('}'), json.Delim(']'):
			depth--
		}
	}
}

// close consumes the closing brace of the object being walked.
func (w *planConfigWalker) close() {
	if w.err != nil {
		return
	}
	if _, err := w.dec.Token(); err != nil {
		w.err = err
	}
}

// linesReader reads lines as one newline-joined stream, so a file kept as
// lines is decoded without joining it into one string.
type linesReader struct {
	lines     []string
	line, col int
}

func (r *linesReader) Read(p []byte) (int, error) {
	n := 0
	for n < len(p) && r.line < len(r.lines) {
		if l := r.lines[r.line]; r.col < len(l) {
			c := copy(p[n:], l[r.col:])
			n += c
			r.col += c
			continue
		}
		p[n] = '\n'
		n++
		r.line++
		r.col = 0
	}
	if n == 0 {
		return 0, io.EOF
	}
	return n, nil
}

func planConfigSectionKey(kind string) string {
	switch kind {
	case tfaddress.KindOutput:
		return planConfigOutputs
	case tfaddress.KindVariable:
		return planConfigVariables
	case tfaddress.KindModule:
		return planConfigModuleCalls
	default:
		return ""
	}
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
	lineMap := resNode["_dd_lines"]
	if lineMap == nil {
		return -1
	}
	cur := planLineCursor{
		node:     resNode,
		lineMap:  lineMap,
		bestLine: -1,
	}
	for _, rawSeg := range path {
		switch seg := rawSeg.(type) {
		case string:
			if !cur.stepKey(seg) {
				return cur.bestLine
			}
		case int, float64, json.Number:
			if !cur.stepIndex(seg) {
				return cur.bestLine
			}
		default:
			return cur.bestLine
		}
	}
	return cur.bestLine
}

type planLineCursor struct {
	node     map[string]interface{}
	arr      []interface{}
	lineMap  interface{}
	lineObj  interface{}
	bestLine int
}

func (c *planLineCursor) stepKey(key string) bool {
	next, ok := planLineMapChild(c.lineMap, "_dd_"+key)
	if !ok {
		return false
	}
	c.lineObj = next
	c.node, c.arr, c.lineMap = planLineChildStep(c.node, key)
	if l := planLineObjLine(next); l > 0 {
		c.bestLine = l
	}
	return true
}

func (c *planLineCursor) stepIndex(seg any) bool {
	idx, valid := planPathIndex(seg)
	if !valid {
		return false
	}
	elem, found := planLineObjArrElem(c.lineObj, idx)
	if !found {
		// Mirror data.datadog.scoped._walk_mixed: index 0 on a singleton JSON
		// object steps transparently onto that object.
		return idx == 0 && c.node != nil && c.arr == nil
	}
	c.lineMap = elem
	c.lineObj = nil
	c.node, c.arr = planLineArrStep(c.arr, idx)
	if def, hasDef := planLineMapChild(elem, "_dd__default"); hasDef {
		if l := planLineObjLine(def); l > 0 {
			c.bestLine = l
		}
	}
	return true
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
	if resName == "" || (resType == "" && kind == "") {
		return ""
	}
	var b strings.Builder
	if resType == "" {
		b.WriteString(kind)
	} else {
		if len(path) == 0 || kind == dataRoot {
			b.WriteString(kind)
			b.WriteByte('.')
		}
		b.WriteString(resType)
	}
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
