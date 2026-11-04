/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package detector

import (
	"context"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/DataDog/datadog-iac-scanner/pkg/ctyutil"
	"github.com/DataDog/datadog-iac-scanner/pkg/logger"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	jsonParser "github.com/DataDog/datadog-iac-scanner/pkg/parser/json"
	terraformParser "github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform"
	tfaddress "github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/address"
	tfmodules "github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/modules"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/registry"
	"github.com/DataDog/datadog-iac-scanner/pkg/tfpath"
	"github.com/DataDog/datadog-iac-scanner/pkg/utils"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	hcljson "github.com/hashicorp/hcl/v2/json"
	"github.com/zclconf/go-cty/cty"
)

// Origin hint values for a TFPlan attribute, as attached by tfplan.go's
// annotateOriginsFromConfig: where the offending value was actually set.
const (
	originModuleHardcoded = "module_hardcoded"
	originModuleDefault   = "module_default"
	originCall            = "call"
	// originUnknown is a value the module computes (local.acl, say): reported on the module call,
	// without a fix, as neither a constant of the module nor an input tells it.
	originUnknown = "unknown"
)

const (
	// tfOriginKey holds a plan resource's per-attribute origin hints in its _dd_tfplan_meta entry
	// (see pkg/parser/json/tfplan.go).
	tfOriginKey = "origin"
	// tfplanConfigurationKey is the plan document's copy of the plan's configuration section.
	tfplanConfigurationKey = "configuration"
	// planResourceIndexMemo memoizes a plan's PlanResourceIndex in its scope.
	planResourceIndexMemo = "plan_resource_index"
	// hclCommentToken starts the HCL comments dd-iac-scan directives are read from.
	hclCommentToken = "#"
)

// TFPlanDetectLine maps a finding raised on a Terraform plan back to the HCL that declares it.
//
// The finding's resource instance is located in the plan (see LocatePlanResource), its address is
// resolved to an HCL block through the plan's PlanScope, and the line inside that block is detected
// by the scan's Terraform line detector, with the search key an HCL rule raising the same finding
// would use. Mapped findings therefore carry the same location data as HCL findings.
type TFPlanDetectLine struct {
	registry *registry.AddressRegistry
	// fsys reads the HCL files, which are not documents of the plan's scan service.
	fsys vfs.FS
	// hcl detects lines in the HCL files.
	hcl             *DetectLine
	defaultDetector defaultDetectLine
}

// NewTFPlanDetectLine creates a TFPlanDetectLine resolving addresses with reg, reading HCL files
// through fsys and detecting their lines with hclDetector.
func NewTFPlanDetectLine(reg *registry.AddressRegistry, fsys vfs.FS, hclDetector *DetectLine) *TFPlanDetectLine {
	if fsys == nil {
		fsys = vfs.DiskFS{}
	}
	return &TFPlanDetectLine{registry: reg, fsys: fsys, hcl: hclDetector, defaultDetector: defaultDetectLine{}}
}

// hclTarget is an HCL block a plan finding is reported on, and the search key of the finding
// inside it, as an HCL rule would write it.
type hclTarget struct {
	location  registry.Location
	searchKey string
	// ruleKey is searchKey with the index of each repeated nested block the finding is in, as the
	// plan tells: tried first, as searchKey names the first of the blocks. Empty when the finding
	// is in no repeated block.
	ruleKey string
	// resource is set for the resource block itself, where the rule's fix applies. A module call
	// or a variable default is reported without one: the fix names the resource's attribute.
	resource bool
	// moduleCall is set for a module call block: an ignore comment on its header line suppresses
	// the findings reported in it, as it does the HCL scan's findings of the module.
	moduleCall bool
}

// DetectLine is DetectResourceLine for a finding whose resource type and name are unknown.
func (t *TFPlanDetectLine) DetectLine(
	ctx context.Context, file *model.FileMetadata, searchKey string, outputLines int,
) model.VulnerabilityLines {
	return t.DetectResourceLine(ctx, file, searchKey, "", "", outputLines)
}

// DetectResourceLine maps a plan finding to its HCL source line, or detects it in the plan file
// when the finding cannot be mapped. resourceType and resourceName are what the rule reported
// (see LocatePlanResource).
func (t *TFPlanDetectLine) DetectResourceLine(
	ctx context.Context, file *model.FileMetadata, searchKey, resourceType, resourceName string, outputLines int,
) model.VulnerabilityLines {
	contextLogger := logger.FromContext(ctx)
	if t.registry == nil {
		contextLogger.Error().Msg("TFPlan detector created without registry - this is a bug")
		return t.defaultDetector.DetectLine(ctx, file, searchKey, outputLines)
	}

	scope := t.registry.ScopeForPlan(file.FilePath, func() *registry.ConfigModule { return planConfigModule(file.LineInfoDocument) })
	index, _ := scope.Memo(planResourceIndexMemo, func() any { return NewPlanResourceIndex(file.Lines()) }).(*PlanResourceIndex)
	res, ok := LocatePlanResource(ctx, file, searchKey, resourceType, resourceName, index)
	if !ok {
		contextLogger.Debug().Str("searchKey", searchKey).Str("tfplanFile", file.FilePath).
			Msg("TFPlan: finding is not inside a plan resource, detecting it in the plan file")
		return t.defaultDetector.DetectLine(ctx, file, searchKey, outputLines)
	}

	target, ok := t.target(ctx, file, scope, &res)
	if target.resource {
		if key, repeated := t.repeatedBlockKey(ctx, file, searchKey, &res, index); repeated {
			// Never the first of the blocks by default: the matched block, or else the resource
			// block's own line, so another block's ignore comment cannot suppress the finding.
			target.ruleKey = key
			target.searchKey = blockSearchKey(target.searchKey)
		}
	}
	if !ok {
		contextLogger.Debug().Str("address", res.Address).Str("tfplanFile", file.FilePath).Str("strategy", scope.Strategy).
			Msg("TFPlan: no HCL block declares the address, detecting it in the plan file")
		return t.unmappedLines(ctx, file, searchKey, &res, outputLines)
	}
	lines, ok := t.linesAt(ctx, scope, &target, outputLines)
	if !ok {
		return t.unmappedLines(ctx, file, searchKey, &res, outputLines)
	}
	lines.TFPlanResource = t.planResourceIdentity(ctx, scope, &res)
	lines.TFPlanResource.PlanAction = PlanResourceAction(file.LineInfoDocument, &res)
	return lines
}

// target picks the HCL block a plan finding is reported on.
//
// A root resource is reported on its own block. A module resource is reported where its offending
// value is set, as the plan's configuration tells: the module's own resource block for a value the
// module hardcodes, the variable's default for a default the call leaves in place, and otherwise
// the module call, on the argument the value comes from. A module the scan downloaded is not part
// of the scanned code: its findings are reported at the scanned call reaching it, as the HCL scan
// reports them.
func (t *TFPlanDetectLine) target(
	ctx context.Context, file *model.FileMetadata, scope *registry.PlanScope, res *PlanResource,
) (hclTarget, bool) {
	address := tfaddress.Config(res.Address)
	modulePath, local := registry.SplitModulePath(address)
	resourceKey := hclResourceSearchKey(local, res.AttributePath)
	attr := topAttribute(res.AttributePath)
	if modulePath == "" {
		location, found := t.lookup(ctx, scope, address, attr)
		return hclTarget{location: location, searchKey: resourceKey, resource: true}, found
	}

	hints, _ := planMetaEntry(file.LineInfoDocument, res)[tfOriginKey].(map[string]interface{})
	origin, varName := planResourceOrigin(file.LineInfoDocument, res, hintedAttribute(hints, res.AttributePath))
	switch origin {
	case originModuleHardcoded:
		if location, found := t.lookup(ctx, scope, address, attr); found && !scope.Downloaded(location.FilePath) {
			return hclTarget{location: location, searchKey: resourceKey, resource: true}, true
		}
	case originModuleDefault:
		variable := tfaddress.Instance(modulePath, tfaddress.Block{Kind: tfaddress.KindVariable, Name: varName}, "")
		if location, found := t.lookup(ctx, scope, variable, "default"); found && !scope.Downloaded(location.FilePath) {
			return hclTarget{location: location, searchKey: "variable[" + varName + "].default"}, true
		}
	}
	argument := ""
	if origin == originCall || origin == "" {
		argument = varName
	}
	return t.moduleCall(ctx, scope, modulePath, argument)
}

// repeatedBlockKey returns the HCL search key of a finding inside a repeated nested block (such as
// the second of several ingress blocks) naming that block by its index in the HCL. repeated is
// false when the finding is in no list of several elements.
//
// The plan tells which element of its list encloses the line the finding is detected at, but not
// which block declares it: Terraform orders the elements of a set (ingress blocks, say) by value,
// not as written. The element is matched to the block whose constant arguments, as the plan's
// configuration records them, it agrees with. key is "" when no single block matches. A finding
// naming the whole list is not in one of its blocks: repeated is false for it.
func (t *TFPlanDetectLine) repeatedBlockKey(
	ctx context.Context, file *model.FileMetadata, searchKey string, res *PlanResource, index *PlanResourceIndex,
) (key string, repeated bool) {
	values := planResourceValues(file.LineInfoDocument, res)
	if !inRepeatedBlock(values, res.AttributePath) {
		return "", false
	}
	line := t.defaultDetector.DetectLine(ctx, file, searchKey, 0).Line
	indexed, ok := index.listIndices(res.Address, line, res.AttributePath)
	if !ok {
		// The finding names the list, not one of its elements: it stays on the first block, as
		// the HCL scan reports it.
		return "", false
	}
	indexed, ok = hclBlockIndices(values, configResourceExpressions(file.LineInfoDocument, res.Address), indexed)
	if !ok {
		return "", true
	}
	_, local := registry.SplitModulePath(tfaddress.Config(res.Address))
	return hclResourceSearchKey(local, indexed), true
}

// hclBlockIndices rewrites the plan list indices of indexed (["ingress[1]", "from_port"]) as the
// indices of the HCL blocks the elements match among expressions, the resource's configuration
// expressions. ok is false when an element matches no single block.
func hclBlockIndices(values, expressions map[string]interface{}, indexed []string) (out []string, ok bool) {
	node, config := values, expressions
	out = make([]string, 0, len(indexed))
	for _, segment := range indexed {
		name, planIndex, isIndexed := splitListIndex(segment)
		if !isIndexed {
			out = append(out, segment)
			node, config = singleElement(node[name]), singleElement(config[name])
			continue
		}
		if documentMap(config[name]) != nil {
			// A list argument (cidr_blocks = [...]), not repeated blocks: the finding is on the
			// argument, which is written once.
			out = append(out, name)
			for _, rest := range indexed[len(out):] {
				rest, _, _ = splitListIndex(rest)
				out = append(out, rest)
			}
			return out, true
		}
		elements, _ := node[name].([]interface{})
		blocks, _ := config[name].([]interface{})
		if planIndex >= len(elements) {
			return nil, false
		}
		element := documentMap(elements[planIndex])
		block, found := matchingBlock(element, blocks)
		if !found {
			return nil, false
		}
		out = append(out, name+"["+strconv.Itoa(block)+"]")
		node, config = element, documentMap(blocks[block])
	}
	return out, true
}

// splitListIndex splits "ingress[1]" into its name and index.
func splitListIndex(segment string) (name string, index int, ok bool) {
	open := strings.LastIndexByte(segment, '[')
	if open < 0 || !strings.HasSuffix(segment, "]") {
		return segment, 0, false
	}
	index, err := strconv.Atoi(segment[open+1 : len(segment)-1])
	if err != nil {
		return segment, 0, false
	}
	return segment[:open], index, true
}

// singleElement returns v as an object, or the object a one-element list of v holds.
func singleElement(v interface{}) map[string]interface{} {
	if list, ok := v.([]interface{}); ok && len(list) == 1 {
		return documentMap(list[0])
	}
	return documentMap(v)
}

// matchingBlock returns the index of the only block of blocks whose constant arguments element,
// a plan value, agrees with. A block without constant arguments matches no element.
func matchingBlock(element map[string]interface{}, blocks []interface{}) (index int, ok bool) {
	index = -1
	for i, b := range blocks {
		block := documentMap(b)
		constants := 0
		agrees := true
		for name, e := range block {
			constant, isConstant := documentMap(e)["constant_value"]
			if !isConstant {
				continue
			}
			constants++
			if !planValueEqual(element[name], constant) {
				agrees = false
				break
			}
		}
		if !agrees || constants == 0 {
			continue
		}
		if index >= 0 {
			return -1, false
		}
		index = i
	}
	return index, index >= 0
}

// planValueEqual compares a plan document value with a configuration constant, ignoring the line
// information the plan document carries.
func planValueEqual(value, constant interface{}) bool {
	switch c := constant.(type) {
	case map[string]interface{}:
		v := documentMap(value)
		if v == nil {
			return false
		}
		for key, cv := range c {
			if strings.HasPrefix(key, "_dd_") {
				continue
			}
			if !planValueEqual(v[key], cv) {
				return false
			}
		}
		for key := range v {
			if _, found := c[key]; !found && !strings.HasPrefix(key, "_dd_") {
				return false
			}
		}
		return true
	case []interface{}:
		v, ok := value.([]interface{})
		if !ok || len(v) != len(c) {
			return false
		}
		for i := range c {
			if !planValueEqual(v[i], c[i]) {
				return false
			}
		}
		return true
	default:
		return reflect.DeepEqual(value, constant)
	}
}

// configResourceExpressions returns the expressions the plan's configuration records for the
// resource or data source block of the instance address, nil when it records none.
func configResourceExpressions(doc map[string]interface{}, address string) map[string]interface{} {
	module := documentMap(documentMap(doc[tfplanConfigurationKey])["root_module"])
	modulePath, local := registry.SplitModulePath(tfaddress.Config(address))
	if modulePath != "" {
		parts := strings.Split(modulePath, ".")
		for i := 0; i+1 < len(parts); i += 2 {
			module = documentMap(documentMap(documentMap(module["module_calls"])[parts[i+1]])["module"])
		}
	}
	resources, _ := module["resources"].([]interface{})
	for _, r := range resources {
		resource := documentMap(r)
		if address, _ := resource["address"].(string); address == local {
			return documentMap(resource["expressions"])
		}
	}
	return nil
}

// planResourceValues returns the plan document values of the resource instance res.
func planResourceValues(doc map[string]interface{}, res *PlanResource) map[string]interface{} {
	key := PlanDocumentKey(res.Address)
	if values := documentMap(documentMap(documentMap(doc[resourceKeyword])[res.Type])[key]); values != nil {
		return values
	}
	return documentMap(documentMap(documentMap(doc[dataKeyword])[res.Type])[key])
}

// inRepeatedBlock reports whether attributePath goes through a list of several elements of values.
func inRepeatedBlock(values map[string]interface{}, attributePath []string) bool {
	node := values
	for _, segment := range attributePath {
		switch v := node[segment].(type) {
		case []interface{}:
			if len(v) > 1 {
				return true
			}
			if len(v) == 0 {
				return false
			}
			node = documentMap(v[0])
		default:
			node = documentMap(v)
		}
		if node == nil {
			return false
		}
	}
	return false
}

// moduleCall returns the module call block of modulePath, on argument when it is set. When that
// call is not found, or is in a downloaded module, the closest enclosing call that is found in the
// scanned code is returned instead.
func (t *TFPlanDetectLine) moduleCall(ctx context.Context, scope *registry.PlanScope, modulePath, argument string) (hclTarget, bool) {
	for path := modulePath; path != ""; {
		parent, local := registry.SplitModulePath(path)
		attr := ""
		if path == modulePath {
			attr = argument
		}
		if location, found := t.lookup(ctx, scope, path, attr); found && !scope.Downloaded(location.FilePath) {
			searchKey := moduleKeyword + "[" + strings.TrimPrefix(local, moduleKeyword+".") + "]"
			if argument != "" && path == modulePath {
				searchKey += "." + argument
			}
			return hclTarget{location: location, searchKey: searchKey, moduleCall: true}, true
		}
		path = parent
	}
	return hclTarget{}, false
}

// hclResourceSearchKey is the search key an HCL rule gives a finding on the resource or data block
// local ("aws_s3_bucket.logs", "data.aws_ami.ubuntu") at attributePath.
func hclResourceSearchKey(local string, attributePath []string) string {
	key := local
	parts := strings.Split(local, ".")
	if len(parts) == 2 {
		key = parts[0] + "[" + parts[1] + "]"
	} else if len(parts) == 3 && parts[0] == dataKeyword {
		key = dataKeyword + "." + parts[1] + "[" + parts[2] + "]"
	}
	for _, segment := range attributePath {
		// An element index the search key gives is written as the HCL detector reads it.
		if _, err := strconv.Atoi(segment); err == nil {
			key += "[" + segment + "]"
		} else {
			key += "." + segment
		}
	}
	return key
}

// linesAt detects the finding's line in the target's HCL file with the scan's Terraform line
// detector. When the search key cannot be followed to the end (an attribute the HCL leaves to a
// default, say), the block's own line is reported.
func (t *TFPlanDetectLine) linesAt(
	ctx context.Context, scope *registry.PlanScope, target *hclTarget, outputLines int,
) (model.VulnerabilityLines, bool) {
	source := t.hclSource(ctx, scope, target.location.FilePath)
	if source.err != nil {
		contextLogger := logger.FromContext(ctx)
		contextLogger.Warn().Err(source.err).Str("file", target.location.FilePath).Msg("TFPlan: failed to read mapped HCL file")
		return model.VulnerabilityLines{}, false
	}
	hclFile := source.file
	if t.hcl != nil {
		for _, key := range []string{target.ruleKey, target.searchKey, blockSearchKey(target.searchKey)} {
			if key == "" {
				continue
			}
			if lines := t.hcl.DetectLine(ctx, hclFile, key); lines.Line > 0 && blockLineMatches(&lines, target.location, hclFile) {
				lines.TransformedSearchKey = target.searchKey
				if key == target.ruleKey {
					lines.TransformedSearchKey = target.ruleKey
				}
				if !target.resource {
					withoutFix(&lines, key == target.searchKey)
				}
				lines.ReportedComments = reportedComments(source.comments, target, lines.Line)
				return lines, true
			}
		}
	}
	lines := locationLines(target.location, hclFile.Lines(), outputLines, target.searchKey)
	lines.ReportedComments = reportedComments(source.comments, target, lines.Line)
	if !target.resource {
		lines.RemediationLocation = model.ResourceLocation{}
	}
	return lines, true
}

// blockSearchKey is searchKey without the attribute path: the block it names.
func blockSearchKey(searchKey string) string {
	if end := strings.Index(searchKey, "]"); end >= 0 {
		return searchKey[:end+1]
	}
	return searchKey
}

// blockLineMatches reports whether lines were detected in the block the registry located, so a
// text match landing in another block of the file is not reported. A Terraform JSON configuration
// reports a key's own line as its block: the line must be inside the block's object.
func blockLineMatches(lines *model.VulnerabilityLines, location registry.Location, file *model.FileMetadata) bool {
	if tfpath.IsJSONConfig(location.FilePath) {
		return lines.Line >= location.Line && lines.Line <= jsonObjectEndLine(file.OriginalData, location.Line)
	}
	start := lines.BlockLocation.Start.Line
	return start == 0 || start == location.Line
}

// locationLines reports a finding on the registered line of its block, when its line cannot be
// detected in the HCL file.
func locationLines(location registry.Location, lines []string, outputLines int, searchKey string) model.VulnerabilityLines {
	start := model.ResourceLine{Line: location.Line, Col: location.Column}
	end := start
	lineText := ""
	if location.Line >= 1 && location.Line <= len(lines) {
		lineText = lines[location.Line-1]
		end.Col = len(lineText)
	}
	loc := model.ResourceLocation{Start: start, End: end}
	return model.VulnerabilityLines{
		Line:                   location.Line,
		VulnLines:              GetAdjacentVulnLines(location.Line-1, outputLines, lines),
		LineWithVulnerability:  lineText,
		ResolvedFile:           location.FilePath,
		VulnerablilityLocation: loc,
		RemediationLocation:    loc,
		BlockLocation:          loc,
		FileSource:             lines,
		TransformedSearchKey:   searchKey,
	}
}

// planResourceOrigin reads the origin hint of attrName on the plan resource (see
// resolveAttributeOrigin), or the most significant hint of the resource for a resource-level
// finding (see resolveResourceLevelOrigin). Returns ("", "") when the plan has no hint.
func planResourceOrigin(doc map[string]interface{}, res *PlanResource, attrName string) (origin, varName string) {
	hints, _ := planMetaEntry(doc, res)[tfOriginKey].(map[string]interface{})
	if !hasKnownOrigin(hints) {
		// Without a constant or input the module is known to set, an argument the module leaves
		// out is not told from one it computes.
		if _, hinted := hints[attrName]; attrName == "" || !hinted {
			return "", ""
		}
	}
	if attrName != "" {
		return resolveAttributeOrigin(hints, attrName)
	}
	return resolveResourceLevelOrigin(hints)
}

// planMetaEntry returns the _dd_tfplan_meta entry of a resource instance, found under its plan
// document key, in its type's section or, for a data source read from the prior state, its
// data.<type> section.
func planMetaEntry(doc map[string]interface{}, res *PlanResource) map[string]interface{} {
	meta, _ := doc[jsonParser.TfplanMetaKey].(map[string]interface{})
	for _, section := range []string{res.Type, tfaddress.DataPrefix + res.Type} {
		entries, _ := meta[section].(map[string]interface{})
		if entry, _ := entries[PlanDocumentKey(res.Address)].(map[string]interface{}); entry["address"] == res.Address {
			return entry
		}
		for _, e := range entries {
			entry, _ := e.(map[string]interface{})
			if address, _ := entry["address"].(string); address == res.Address {
				return entry
			}
		}
	}
	return nil
}

// resolveAttributeOrigin looks up the origin hint for one specific attribute, including a
// dotted-prefix match for nested attributes and a module_hardcoded fallback when the module
// never declared the attribute at all.
func resolveAttributeOrigin(hints map[string]interface{}, attrName string) (origin, varName string) {
	hint, found := hints[attrName]
	if !found {
		// Nested attributes are hinted by their full path (e.g. "metadata_options.http_endpoint").
		if origin, varName, nested := resolveNestedOrigin(hints, attrName); nested {
			return origin, varName
		}
	}
	if !found {
		// The module resource never sets the attribute and a module call cannot add it: its
		// absence is hardcoded in the module.
		return originModuleHardcoded, ""
	}
	hintMap, _ := hint.(map[string]interface{})
	origin, _ = hintMap["origin"].(string)
	varName, _ = hintMap["variable"].(string)
	return origin, varName
}

// resolveResourceLevelOrigin scans every attribute hint on a resource and returns the most
// significant origin (module_hardcoded > module_default > call), for resource-level Rego
// queries that flag an entire resource without naming an attribute. Ties are broken by variable
// name so the result does not depend on map order.
func resolveResourceLevelOrigin(hints map[string]interface{}) (origin, varName string) {
	originPriority := map[string]int{originModuleHardcoded: 3, originModuleDefault: 2, originCall: 1}
	for _, h := range hints {
		hintMap, _ := h.(map[string]interface{})
		o, _ := hintMap["origin"].(string)
		v, _ := hintMap["variable"].(string)
		if originPriority[o] > originPriority[origin] || o == origin && origin != "" && v < varName {
			origin, varName = o, v
		}
	}
	return origin, varName
}

// planConfigModule reads the plan's configuration section into the module tree PlanScope matches
// directories against, completed with the plan's resource instance addresses so a plan with a
// partial or missing configuration section still resolves.
func planConfigModule(doc map[string]interface{}) *registry.ConfigModule {
	configuration, _ := doc[tfplanConfigurationKey].(map[string]interface{})
	root, ok := configuration["root_module"].(map[string]interface{})
	if !ok {
		return configModuleFromAddresses(doc, nil)
	}
	return configModuleFromAddresses(doc, configModule(root))
}

func configModule(module map[string]interface{}) *registry.ConfigModule {
	out := &registry.ConfigModule{ModuleCalls: make(map[string]registry.ConfigModuleCall)}
	resources, _ := module["resources"].([]interface{})
	for _, r := range resources {
		resource, _ := r.(map[string]interface{})
		if address, _ := resource["address"].(string); address != "" {
			out.Resources = append(out.Resources, address)
			if literals := constantLiterals(resource); literals != nil {
				if out.Literals == nil {
					out.Literals = make(map[string]map[string]string)
				}
				out.Literals[address] = literals
			}
		}
	}
	variables, _ := module["variables"].(map[string]interface{})
	for name, v := range variables {
		out.Variables = append(out.Variables, name)
		variable, _ := v.(map[string]interface{})
		if def, ok := registry.JSONLiteral(variable["default"]); ok {
			if out.VariableDefaults == nil {
				out.VariableDefaults = make(map[string]string)
			}
			out.VariableDefaults[name] = def
		}
	}
	calls, _ := module["module_calls"].(map[string]interface{})
	for name, c := range calls {
		call, _ := c.(map[string]interface{})
		source, _ := call["source"].(string)
		version, _ := call["version_constraint"].(string)
		moduleCall := registry.ConfigModuleCall{Source: source, Version: version, Literals: constantLiterals(call)}
		if child, ok := call["module"].(map[string]interface{}); ok {
			moduleCall.Module = configModule(child)
		}
		out.ModuleCalls[name] = moduleCall
	}
	return out
}

// constantLiterals returns the arguments a resource or module call of the plan's configuration
// sets to a constant scalar, as registry.JSONLiteral writes them. Nil when none.
func constantLiterals(resource map[string]interface{}) map[string]string {
	expressions, _ := resource["expressions"].(map[string]interface{})
	var out map[string]string
	for name, e := range expressions {
		expression, _ := e.(map[string]interface{})
		if literal, ok := registry.JSONLiteral(expression["constant_value"]); ok {
			if out == nil {
				out = make(map[string]string)
			}
			out[name] = literal
		}
	}
	return out
}

// configModuleFromAddresses adds the plan's resource instances to the module tree root, creating
// it when nil.
func configModuleFromAddresses(doc map[string]interface{}, root *registry.ConfigModule) *registry.ConfigModule {
	meta, _ := doc[jsonParser.TfplanMetaKey].(map[string]interface{})
	if len(meta) == 0 {
		return root
	}
	if root == nil {
		root = &registry.ConfigModule{ModuleCalls: make(map[string]registry.ConfigModuleCall)}
	}
	for _, keys := range meta {
		entries, _ := keys.(map[string]interface{})
		for _, e := range entries {
			entry, _ := e.(map[string]interface{})
			address, _ := entry["address"].(string)
			addConfigAddress(root, strings.Split(tfaddress.Config(address), "."))
		}
	}
	return root
}

func addConfigAddress(module *registry.ConfigModule, parts []string) {
	if len(parts) > 2 && parts[0] == moduleKeyword {
		call := module.ModuleCalls[parts[1]]
		if call.Module == nil {
			call.Module = &registry.ConfigModule{ModuleCalls: make(map[string]registry.ConfigModuleCall)}
			module.ModuleCalls[parts[1]] = call
		}
		addConfigAddress(call.Module, parts[2:])
		return
	}
	if len(parts) >= 2 {
		module.Resources = append(module.Resources, strings.Join(parts, "."))
	}
}

// withoutFix drops the fix location of lines detected outside the resource block, so no fix is
// offered there. When the detected line is the argument or default the value comes from (exact),
// the finding is narrowed to it.
func withoutFix(lines *model.VulnerabilityLines, exact bool) {
	lines.RemediationLocation = model.ResourceLocation{}
	if !exact || lines.LineWithVulnerability == "" {
		return
	}
	text := lines.LineWithVulnerability
	lines.VulnerablilityLocation = model.ResourceLocation{
		Start: model.ResourceLine{Line: lines.Line, Col: len(text) - len(strings.TrimLeft(text, " \t")) + 1},
		End:   model.ResourceLine{Line: lines.Line, Col: len(text) + 1},
	}
}

// planResourceIdentity describes the plan resource res and where its HCL lives.
func (t *TFPlanDetectLine) planResourceIdentity(
	ctx context.Context, scope *registry.PlanScope, res *PlanResource,
) *model.TFPlanResource {
	config := tfaddress.Config(res.Address)
	modulePath, local := registry.SplitModulePath(config)
	localSegs := strings.Split(local, ".")
	out := &model.TFPlanResource{
		Address:        res.Address,
		DocumentKey:    PlanDocumentKey(res.Address),
		Name:           localSegs[len(localSegs)-1],
		ModuleInstance: hclModuleInstance(res.Address),
		ModuleConfig:   modulePath,
	}
	// The file the offending attribute is set in, an override file's when it replaces the primary
	// block's, as the HCL scan reports it.
	if location, found := t.lookup(ctx, scope, config, topAttribute(res.AttributePath)); found {
		out.DeclarationFile = location.FilePath
	}
	if modulePath != "" {
		// The primary block of the call, which the HCL scan names the call by, not an override's.
		if location, found := t.lookup(ctx, scope, strings.Join(strings.SplitN(modulePath, ".", 3)[:2], "."), ""); found {
			out.ModuleCallFile, out.ModuleCallLine = location.FilePath, location.Line
			if source := t.hclSource(ctx, scope, location.FilePath); source.err == nil {
				out.ModuleCallComments = source.comments
			}
		}
	}
	return out
}

// hclModuleInstance returns the module instance path of a plan resource address, e.g.
// module.vpc["a"] for module.vpc["a"].aws_s3_bucket.logs[0], with its keys formatted as the HCL
// scan's module evaluation formats them in module addresses and call chains, so a plan finding
// gets the exact call chain of its HCL finding whatever characters its keys hold. Empty for a
// root module resource or an address that is not a valid traversal.
func hclModuleInstance(address string) string {
	traversal, diags := hclsyntax.ParseTraversalAbs([]byte(address), "", hcl.Pos{Line: 1, Column: 1})
	if diags.HasErrors() {
		return ""
	}
	var out strings.Builder
	for i := 0; i+2 < len(traversal); {
		if traversalStepName(traversal[i]) != moduleKeyword {
			break
		}
		name, ok := traversal[i+1].(hcl.TraverseAttr)
		if !ok {
			break
		}
		if out.Len() > 0 {
			out.WriteByte('.')
		}
		out.WriteString(moduleKeyword + "." + name.Name)
		i += 2
		if index, ok := traversal[i].(hcl.TraverseIndex); ok {
			if key, ok := ctyutil.FormatIndexKey(index.Key); ok {
				out.WriteString(key)
			}
			i++
		}
	}
	return out.String()
}

// traversalStepName is the name of a root or attribute traversal step, "" for an index.
func traversalStepName(step hcl.Traverser) string {
	switch t := step.(type) {
	case hcl.TraverseRoot:
		return t.Name
	case hcl.TraverseAttr:
		return t.Name
	default:
		return ""
	}
}

// hclIgnoreLines returns the lines of an HCL file its ignore-line and ignore-block comments
// suppress findings on, as the Terraform parser computes them for the file's own findings.
func hclIgnoreLines(content []byte, filePath string) []int {
	file, diags := hclsyntax.ParseConfig(content, filePath, hcl.Pos{Line: 1, Column: 1})
	body, ok := file.Body.(*hclsyntax.Body)
	if diags.HasErrors() || !ok {
		return nil
	}
	ignore, err := terraformParser.ParseComments(content, filePath)
	if err != nil {
		return nil
	}
	return terraformParser.GetIgnoreLines(ignore, body)
}

// hclSourceFile is an HCL file a plan's findings are mapped to, read once per plan.
type hclSourceFile struct {
	file     *model.FileMetadata
	comments *model.FileComments
	err      error
}

// hclSource reads the HCL file at path through the scan filesystem, following a checkout link
// placeholder as the Terraform parser does, once per plan scope: the findings of a plan map to
// few files.
func (t *TFPlanDetectLine) hclSource(ctx context.Context, scope *registry.PlanScope, path string) *hclSourceFile {
	source, _ := scope.Memo("hcl:"+path, func() any {
		content, err := tfmodules.ReadConfigFile(ctx, t.fsys, path, "")
		if err != nil {
			return &hclSourceFile{err: err}
		}
		return &hclSourceFile{
			file: &model.FileMetadata{
				FilePath:          path,
				Kind:              model.KindTerraform,
				OriginalData:      string(content),
				LinesOriginalData: utils.SplitLines(string(content)),
			},
			comments: &model.FileComments{
				Commands:    model.FileCommands(hclCommentToken, path, string(content)),
				IgnoreLines: hclIgnoreLines(content, path),
			},
		}
	}).(*hclSourceFile)
	return source
}

// unmappedLines detects a finding located in the plan but not mapped to HCL in the plan file,
// keeping the plan resource it was located on.
func (t *TFPlanDetectLine) unmappedLines(
	ctx context.Context, file *model.FileMetadata, searchKey string, res *PlanResource, outputLines int,
) model.VulnerabilityLines {
	lines := t.defaultDetector.DetectLine(ctx, file, searchKey, outputLines)
	lines.TFPlanResource = &model.TFPlanResource{Address: res.Address, PlanAction: PlanResourceAction(file.LineInfoDocument, res)}
	return lines
}

// resolveNestedOrigin returns the origin standing for a nested attribute from the hints of its
// sub-attributes: a value taken from a variable (its default, then the module call) over a value
// the module hardcodes, as the variable is what the finding depends on. Ties go to the first
// sub-attribute in path order. A sub-attribute whose repeated blocks disagree on its origin leaves
// the origin undecided. nested is false when attrName has no hinted sub-attribute.
func resolveNestedOrigin(hints map[string]interface{}, attrName string) (origin, varName string, nested bool) {
	priority := map[string]int{originModuleDefault: 3, originCall: 2, originModuleHardcoded: 1}
	keys := make([]string, 0, len(hints))
	for key, hint := range hints {
		// A computed sub-attribute does not weigh in the block's ranking.
		if o, _ := documentMap(hint)["origin"].(string); strings.HasPrefix(key, attrName+".") && o != originUnknown {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	for _, key := range keys {
		hintMap, _ := hints[key].(map[string]interface{})
		o, _ := hintMap["origin"].(string)
		if o == "" {
			// Repeated blocks disagree on where this sub-attribute comes from: the finding is
			// reported on the module call rather than on a guess.
			return "", "", true
		}
		if priority[o] > priority[origin] {
			origin, _ = hintMap["origin"].(string)
			varName, _ = hintMap["variable"].(string)
		}
	}
	return origin, varName, len(keys) > 0
}

// hintedAttribute returns the attribute of attributePath whose origin decides a finding's target:
// its longest prefix the origin hints name (hints name nested attributes by their full path, as
// "metadata_options.http_endpoint", without list indices), so a sibling's origin does not stand
// for it, and otherwise its full path: an argument the module leaves out is the module's own, and
// only a finding on a whole block (its full path being a prefix of hinted ones) takes the ranking
// of its hinted sub-attributes. "" for a resource-level finding.
func hintedAttribute(hints map[string]interface{}, attributePath []string) string {
	names := make([]string, 0, len(attributePath))
	for _, segment := range attributePath {
		if i := strings.IndexByte(segment, '['); i >= 0 {
			segment = segment[:i]
		}
		if _, err := strconv.Atoi(segment); err == nil || segment == "" {
			continue
		}
		names = append(names, segment)
	}
	for n := len(names); n > 0; n-- {
		if attr := strings.Join(names[:n], "."); hints[attr] != nil {
			return attr
		}
	}
	return strings.Join(names, ".")
}

// reportedComments returns the dd-iac-scan comments of the HCL file a finding is reported at line
// in. A finding reported in a module call whose header line an ignore comment covers is ignored
// too, as the HCL scan ignores the findings of the module at that call.
func reportedComments(comments *model.FileComments, target *hclTarget, line int) *model.FileComments {
	if !target.moduleCall || line == target.location.Line ||
		!slices.Contains(comments.IgnoreLines, target.location.Line) || slices.Contains(comments.IgnoreLines, line) {
		return comments
	}
	return &model.FileComments{Commands: comments.Commands, IgnoreLines: append(slices.Clone(comments.IgnoreLines), line)}
}

// topAttribute is the top-level attribute or nested block name of attributePath, "" for a
// resource-level finding.
func topAttribute(attributePath []string) string {
	if len(attributePath) == 0 {
		return ""
	}
	name, _, _ := splitListIndex(attributePath[0])
	if eq := strings.IndexByte(name, '='); eq >= 0 {
		name = name[:eq]
	}
	return name
}

// lookup returns the block declaring address that sets attr, as Terraform merges override files:
// a block of an override file (override.tf, *_override.tf) in the same directory as the primary
// block replaces the arguments and nested blocks it sets, override files applying in lexical
// order. The last override block setting attr gives its source, and otherwise the primary block
// does, as for a resource-level finding (attr "").
func (t *TFPlanDetectLine) lookup(ctx context.Context, scope *registry.PlanScope, address, attr string) (registry.Location, bool) {
	location, found := scope.Lookup(address)
	declarations := scope.Declarations(address)
	if !found || len(declarations) < 2 {
		return location, found
	}
	sort.Slice(declarations, func(i, j int) bool {
		if declarations[i].FilePath != declarations[j].FilePath {
			return declarations[i].FilePath < declarations[j].FilePath
		}
		return declarations[i].Line < declarations[j].Line
	})
	var overrides []registry.Location
	primary := false
	for _, declaration := range declarations {
		switch {
		case tfpath.IsOverrideFile(declaration.FilePath):
			overrides = append(overrides, declaration)
		case !primary:
			location, primary = declaration, true
		}
	}
	if attr == "" {
		return location, true
	}
	for i := len(overrides) - 1; i >= 0; i-- {
		if t.blockSets(ctx, scope, overrides[i], attr) {
			return overrides[i], true
		}
	}
	return location, true
}

// blockSets reports whether the HCL block at location sets the argument or nested block attr.
func (t *TFPlanDetectLine) blockSets(ctx context.Context, scope *registry.PlanScope, location registry.Location, attr string) bool {
	source := t.hclSource(ctx, scope, location.FilePath)
	if source.err != nil {
		return false
	}
	set, _ := scope.Memo("hclargs:"+location.FilePath, func() any {
		return blockArguments(location.FilePath, []byte(source.file.OriginalData))
	}).(map[int]map[string]struct{})
	_, found := set[location.Line][attr]
	return found
}

// dynamicBlockType is the type of a dynamic block, which generates the nested blocks its label names.
const dynamicBlockType = "dynamic"

// jsonBlockSchema selects the top-level blocks of a Terraform JSON configuration the registry
// registers.
var jsonBlockSchema = &hcl.BodySchema{Blocks: []hcl.BlockHeaderSchema{
	{Type: tfaddress.KindResource, LabelNames: []string{"type", "name"}},
	{Type: tfaddress.KindData, LabelNames: []string{"type", "name"}},
	{Type: tfaddress.KindModule, LabelNames: []string{"name"}},
	{Type: tfaddress.KindVariable, LabelNames: []string{"name"}},
}}

// blockArguments returns, by the line each top-level block of a configuration file is registered
// at, the arguments and nested blocks (dynamic ones by their name) it sets. A Terraform JSON
// configuration (.tf.json, .tofu.json) is read with the HCL JSON parser.
func blockArguments(path string, content []byte) map[int]map[string]struct{} {
	if tfpath.IsJSONConfig(path) {
		return jsonBlockArguments(path, content)
	}
	out := make(map[int]map[string]struct{})
	file, diags := hclsyntax.ParseConfig(content, path, hcl.Pos{Line: 1, Column: 1})
	body, ok := file.Body.(*hclsyntax.Body)
	if diags.HasErrors() || !ok {
		return out
	}
	for _, block := range body.Blocks {
		names := make(map[string]struct{}, len(block.Body.Attributes)+len(block.Body.Blocks))
		for name := range block.Body.Attributes {
			names[name] = struct{}{}
		}
		for _, nested := range block.Body.Blocks {
			names[nested.Type] = struct{}{}
			if nested.Type == dynamicBlockType && len(nested.Labels) > 0 {
				names[nested.Labels[0]] = struct{}{}
			}
		}
		out[block.DefRange().Start.Line] = names
	}
	return out
}

// hasKnownOrigin reports whether hints name the origin of an argument other than a value the
// module computes.
func hasKnownOrigin(hints map[string]interface{}) bool {
	for _, hint := range hints {
		if origin, _ := documentMap(hint)["origin"].(string); origin != originUnknown {
			return true
		}
	}
	return false
}

// jsonObjectEndLine returns the line the JSON object opened on or after line (1-based) of content
// closes at, line when there is none.
func jsonObjectEndLine(content string, line int) int {
	offset, current := 0, 1
	for current < line && offset < len(content) {
		next := strings.IndexByte(content[offset:], '\n')
		if next < 0 {
			return line
		}
		offset += next + 1
		current++
	}
	depth, quoted, escaped := 0, false, false
	for i := offset; i < len(content); i++ {
		c := content[i]
		switch {
		case c == '\n':
			current++
		case escaped:
			escaped = false
		case quoted && c == '\\':
			escaped = true
		case c == '"':
			quoted = !quoted
		case quoted:
		case c == '{':
			depth++
		case c == '}':
			depth--
			if depth == 0 {
				return current
			}
		}
	}
	return line
}

// jsonBlockArguments is blockArguments for a Terraform JSON configuration, read with the HCL JSON
// parser, where a nested block is an object argument and a dynamic block an object keyed by name.
func jsonBlockArguments(path string, content []byte) map[int]map[string]struct{} {
	out := make(map[int]map[string]struct{})
	file, diags := hcljson.Parse(content, path)
	if diags.HasErrors() || file == nil {
		return out
	}
	body, _, _ := file.Body.PartialContent(jsonBlockSchema)
	if body == nil {
		return out
	}
	for _, block := range body.Blocks {
		attributes, _ := block.Body.JustAttributes()
		names := make(map[string]struct{}, len(attributes))
		for name, attr := range attributes {
			names[name] = struct{}{}
			if name != dynamicBlockType {
				continue
			}
			pairs, _ := hcl.ExprMap(attr.Expr)
			for _, pair := range pairs {
				if key, keyDiags := pair.Key.Value(nil); !keyDiags.HasErrors() && key.Type() == cty.String {
					names[key.AsString()] = struct{}{}
				}
			}
		}
		out[block.DefRange.Start.Line] = names
	}
	return out
}
