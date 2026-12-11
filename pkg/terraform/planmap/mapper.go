/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package planmap

import (
	"context"
	"encoding/json"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/DataDog/datadog-iac-scanner/pkg/ctyutil"
	"github.com/DataDog/datadog-iac-scanner/pkg/detector"
	"github.com/DataDog/datadog-iac-scanner/pkg/logger"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	jsonParser "github.com/DataDog/datadog-iac-scanner/pkg/parser/json"
	terraformParser "github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform"
	tfaddress "github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/address"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/dynamicblock"
	tfmodules "github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/modules"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/registry"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/tfeval"
	"github.com/DataDog/datadog-iac-scanner/pkg/tfpath"
	"github.com/DataDog/datadog-iac-scanner/pkg/utils"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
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
	// planChangesMemo memoizes a plan's planChanges in its scope.
	planChangesMemo = "plan_changes"
	// planConfigBlocksMemo memoizes a plan's configBlockIndex in its scope.
	planConfigBlocksMemo = "plan_config_blocks"
	// planMetaKeysMemo memoizes a plan's metaKeyIndex in its scope.
	planMetaKeysMemo = "plan_meta_keys"
	// hclCommentToken starts the HCL comments dd-iac-scan directives are read from.
	hclCommentToken = "#"
)

// Mapper maps the findings raised on a scan's Terraform plans back to the HCL that declares them.
//
// The finding's resource instance is located in the plan (see LocatePlanResource), its address is
// resolved to an HCL block through the plan's PlanScope, and the line inside that block is detected
// by the scan's Terraform line detector, with the search key an HCL rule raising the same finding
// would use. Mapped findings therefore carry the same location data as HCL findings.
//
// One Mapper serves a scan: it reads the blocks the scan's Terraform parser registered, once every
// file is parsed.
type Mapper struct {
	registry *registry.AddressRegistry
	// fsys reads the HCL files, which are not documents of the plan's scan service.
	fsys         vfs.FS
	remoteModule RemoteModuleResolver
	isExternal   func(filePath string) bool
	configFiles  ConfigSelector
	overrides    OverrideReader

	// mutex guards the directory index, built from the registry at version, and the plan scopes
	// resolved against it.
	mutex   sync.Mutex
	index   *dirIndex
	version uint64
	scopes  map[string]*PlanScope
}

// Options tells a Mapper what the scan knows of its Terraform configuration.
type Options struct {
	// FS reads the HCL files; nil reads the disk.
	FS vfs.FS
	// RemoteModule locates the modules the scan downloaded; nil when it downloaded none.
	RemoteModule RemoteModuleResolver
	// IsExternal reports whether a file is in a module the scan downloaded, outside the scanned
	// code; nil when it downloaded none.
	IsExternal func(filePath string) bool
	// ConfigFiles selects the configuration files the evaluation reads in a directory; nil reads
	// every registered file.
	ConfigFiles ConfigSelector
	// Overrides reads the override blocks the evaluation merges in a directory; nil reads them
	// with an evaluator of its own over FS.
	Overrides OverrideReader
}

// OverrideReader returns the override blocks the evaluation merges into the blocks of dir.
type OverrideReader func(ctx context.Context, dir string) []tfeval.BlockOverride

// New returns a Mapper resolving plan addresses to the blocks reg holds.
func New(reg *registry.AddressRegistry, opts Options) *Mapper {
	fsys := opts.FS
	if fsys == nil {
		fsys = vfs.DiskFS{}
	}
	overrides := opts.Overrides
	if overrides == nil {
		overrides = tfeval.NewWithFS(fsys).Overrides
	}
	return &Mapper{
		registry: reg, fsys: fsys, remoteModule: opts.RemoteModule, isExternal: opts.IsExternal, configFiles: opts.ConfigFiles,
		overrides: overrides,
	}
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

// LineInfoSections returns the sections of a plan's line-info document locating its findings
// reads beyond the ones line detection reads: the plan's resource metadata.
func (m *Mapper) LineInfoSections(file *model.FileMetadata) []string {
	if file.Kind != model.KindTerraformPlan {
		return nil
	}
	return []string{jsonParser.TfplanMetaKey}
}

// Locate maps a Terraform finding raised on a plan file to its HCL source line. resourceType and
// resourceName are what the rule reported (see LocatePlanResource), unused for a finding on a change
// object of the plan's resource_changes, located by that object alone. A finding located on a plan
// resource but not mapped is detected in the plan file, with the resource it was located on (see
// MapResource). ok is false for a finding of another file or platform, and for one on no plan
// resource, which the caller detects in the plan file as usual.
func (m *Mapper) Locate(
	ctx context.Context, file *model.FileMetadata, platform, searchKey, resourceType, resourceName string, d *detector.DetectLine,
) (model.VulnerabilityLines, bool) {
	// KindForContent (see pkg/parser/json) already refines a real tfplan's Kind to
	// KindTerraformPlan; anything still KindJSON is ordinary JSON, not a tfplan.
	if file.Kind != model.KindTerraformPlan || !strings.EqualFold(platform, terraformPlatform) {
		return model.VulnerabilityLines{}, false
	}
	scope := m.scopeFor(ctx, file)
	// The finding's line in the plan, detected at most once: to locate its resource, then to report it
	// in the plan file when it is not mapped.
	detect := planLineDetection(ctx, file, searchKey, d)
	res, line, ok := locatePlanResource(file, searchKey, resourceType, resourceName, detect, planResourceIndex(scope, file),
		func() *planChanges { return planChangesOf(scope, file) })
	if !ok {
		contextLogger := logger.FromContext(ctx)
		contextLogger.Debug().Str("searchKey", searchKey).Str("tfplanFile", file.FilePath).
			Msg("TFPlan: finding is not inside a plan resource, detecting it in the plan file")
		return model.VulnerabilityLines{}, false
	}
	if line > 0 {
		detect = planLineAt(file, line, outputLines(d), searchKey)
	}
	res.elementValue, res.readsChange, res.searchKey = trailingAnchorValue(searchKey), readsChange(searchKey), searchKey
	lines, _ := m.mapResource(ctx, scope, file, &res, detect, d)
	return lines, true
}

// MapResource maps a finding on the plan resource res of plan to its HCL source line. searchKey,
// the finding's search key in the plan, tells which of several repeated nested blocks the finding
// is in. mapped is false when the finding cannot be mapped: lines are then detected in the plan
// file, with the resource and its change action.
func (m *Mapper) MapResource(
	ctx context.Context, plan *model.FileMetadata, res *PlanResource, searchKey string, d *detector.DetectLine,
) (lines model.VulnerabilityLines, mapped bool) {
	located := *res
	located.elementValue, located.readsChange, located.searchKey = trailingAnchorValue(searchKey), readsChange(searchKey), searchKey
	return m.mapResource(ctx, m.scopeFor(ctx, plan), plan, &located, planLineDetection(ctx, plan, searchKey, d), d)
}

// terraformPlatform is the platform of the rules whose plan findings are mapped.
const terraformPlatform = "terraform"

// PlanRootDir returns the directory the root module of the plan in file resolves to, as Locate
// resolves it, "" when it resolves to none (see ScopeForPlan). It reads the plan's line-info
// document as Locate does.
func (m *Mapper) PlanRootDir(ctx context.Context, file *model.FileMetadata) string {
	var dir string
	_ = file.UseLineInfoDocumentSections(ctx, m.LineInfoSections(file), func(map[string]interface{}) error {
		dir = m.scopeFor(ctx, file).RootDir()
		return nil
	})
	return dir
}

// scopeFor returns the scope of the plan file.
func (m *Mapper) scopeFor(ctx context.Context, file *model.FileMetadata) *PlanScope {
	return m.ScopeForPlan(ctx, file.FilePath, func() *ConfigModule { return planConfigModule(file.LineInfoDocument) })
}

// planResourceIndex returns the plan's resource index, built once per scope: the raw plan is
// indexed only for a finding the plan document cannot locate, or one inside a repeated block, as
// most findings are answered from the document and its metadata.
func planResourceIndex(scope *PlanScope, file *model.FileMetadata) func() *PlanResourceIndex {
	return func() *PlanResourceIndex {
		index, _ := scope.Memo(planResourceIndexMemo, func() any { return NewPlanResourceIndex(file.Lines()) }).(*PlanResourceIndex)
		return index
	}
}

// mapResource is MapResource in the plan's scope, detect detecting the finding's line in the plan.
func (m *Mapper) mapResource(
	ctx context.Context, scope *PlanScope, file *model.FileMetadata, res *PlanResource,
	detect func() model.VulnerabilityLines, d *detector.DetectLine,
) (model.VulnerabilityLines, bool) {
	contextLogger := logger.FromContext(ctx)
	target, ok := m.target(ctx, file, scope, res)
	if target.resource {
		if priorListElement(file, scope, res) {
			// The element is one of the object's prior values, which the HCL blocks need not follow:
			// the finding is reported on the resource block's own line.
			target.searchKey = blockSearchKey(target.searchKey)
		} else if key, repeated := m.repeatedBlockKey(file, scope, res, detect); repeated {
			// Never the first of the blocks by default: the matched block, or else the resource
			// block's own line, so another block's ignore comment cannot suppress the finding.
			target.ruleKey = key
			target.searchKey = blockSearchKey(target.searchKey)
		}
	}
	if !ok {
		contextLogger.Debug().Str("address", res.Address).Str("tfplanFile", file.FilePath).Str("strategy", scope.Strategy).
			Msg("TFPlan: no HCL block declares the address, detecting it in the plan file")
		return m.unmappedLines(scope, file, res, detect, d), false
	}
	lines, ok := m.linesAt(ctx, scope, &target, d)
	if !ok {
		return m.unmappedLines(scope, file, res, detect, d), false
	}
	lines.TFPlanResource = m.planResourceIdentity(ctx, scope, res)
	setPlanChange(lines.TFPlanResource, scope, file, res)
	return lines, true
}

// target picks the HCL block a plan finding is reported on.
//
// A root resource is reported on its own block. A module resource is reported where its offending
// value is set, as the plan's configuration tells: the module's own resource block for a value the
// module hardcodes, the variable's default for a default the call leaves in place, and otherwise
// the module call, on the argument the value comes from. A module the scan downloaded is not part
// of the scanned code: its findings are reported at the scanned call reaching it, as the HCL scan
// reports them.
func (m *Mapper) target(
	ctx context.Context, file *model.FileMetadata, scope *PlanScope, res *PlanResource,
) (hclTarget, bool) {
	address := tfaddress.Config(res.Address)
	modulePath, local := SplitModulePath(address)
	resourceKey := hclResourceSearchKey(local, res.AttributePath)
	attr := topAttribute(res.AttributePath)
	if modulePath == "" {
		// Only scanned code is reported on: a downloaded block found by proximity leaves the
		// finding on the plan.
		location, found := m.lookup(ctx, scope, address, attr)
		return hclTarget{location: location, searchKey: resourceKey, resource: true}, found && !scope.Downloaded(location.FilePath)
	}

	hints, _ := planMetaEntry(scope, file.LineInfoDocument, res)[tfOriginKey].(map[string]interface{})
	origin, varName := planResourceOrigin(hints, hintedAttribute(hints, res.AttributePath))
	switch origin {
	case originModuleHardcoded:
		if location, found := m.lookup(ctx, scope, address, attr); found && !scope.Downloaded(location.FilePath) {
			return hclTarget{location: location, searchKey: resourceKey, resource: true}, true
		}
	case originModuleDefault:
		variable := tfaddress.Instance(modulePath, tfaddress.Block{Kind: tfaddress.KindVariable, Name: varName}, "")
		if location, found := m.lookup(ctx, scope, variable, "default"); found && !scope.Downloaded(location.FilePath) {
			return hclTarget{location: location, searchKey: "variable[" + varName + "].default"}, true
		}
	}
	argument := ""
	if origin == originCall || origin == "" {
		argument = varName
	}
	return m.moduleCall(ctx, scope, modulePath, argument)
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
func (m *Mapper) repeatedBlockKey(
	file *model.FileMetadata, scope *PlanScope, res *PlanResource, detect func() model.VulnerabilityLines,
) (key string, repeated bool) {
	values := resourceValues(file.LineInfoDocument, res, planResourceIndex(scope, file))
	if !inRepeatedBlock(values, res.AttributePath) {
		return "", false
	}
	// A value the key gives the attribute tells the element; else the line the finding is detected at.
	indexed, ok := planResourceIndex(scope, file)().valueIndices(res.Address, res.AttributePath, res.elementValue)
	if !ok {
		indexed, ok = planResourceIndex(scope, file)().listIndices(res.Address, detect().Line, res.AttributePath)
	}
	if !ok {
		// The finding names the list, not one of its elements: it stays on the first block, as
		// the HCL scan reports it.
		return "", false
	}
	if indexed == nil {
		// The line is in an element of other values no planned element is equal to: no block is known.
		return "", true
	}
	blocks, _ := scope.Memo(planConfigBlocksMemo, func() any { return newConfigBlockIndex(file.LineInfoDocument) }).(configBlockIndex)
	indexed, ok = hclBlockIndices(values, blocks.expressions(file.LineInfoDocument, res.Address), indexed)
	if !ok {
		return "", true
	}
	_, local := SplitModulePath(tfaddress.Config(res.Address))
	return hclResourceSearchKey(local, indexed), true
}

// priorListElement reports whether the finding on res is in an element of a list of the prior
// values of an object: of one the plan has no planned values for (a deposed object, or a resource
// it deletes or forgets), or of any object when the search key reads its prior values
// (change.before). The element is named by its index, or in a list of several elements. No current
// element tells which HCL block the element stands for: the planned values need not list the
// elements as the prior ones do.
func priorListElement(file *model.FileMetadata, scope *PlanScope, res *PlanResource) bool {
	if res.Deposed == "" && !res.Prior && resourceValues(file.LineInfoDocument, res, planResourceIndex(scope, file)) != nil {
		return false
	}
	indexed := slices.ContainsFunc(res.AttributePath, func(segment string) bool {
		_, err := strconv.Atoi(segment)
		_, _, indexed := splitListIndex(segment)
		return err == nil || indexed
	})
	return indexed || planResourceIndex(scope, file)().priorList(changeObject{address: res.Address, deposed: res.Deposed}, res.AttributePath)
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

// configBlockIndex locates the resource and data source blocks of a plan's configuration: by
// module path ("module.a.module.b", "" for the root module) and block address, the position of
// the block in its module's resources. It holds positions rather than the blocks, so it keeps no
// part of a line-info document the scan may discard and load again.
type configBlockIndex map[string]map[string]int

// newConfigBlockIndex indexes the configuration blocks of the plan document doc. The first block
// of an address is kept.
func newConfigBlockIndex(doc map[string]interface{}) configBlockIndex {
	index := configBlockIndex{}
	var walk func(module map[string]interface{}, modulePath string)
	walk = func(module map[string]interface{}, modulePath string) {
		resources, _ := module["resources"].([]interface{})
		for at, r := range resources {
			address, _ := documentMap(r)["address"].(string)
			if index[modulePath] == nil {
				index[modulePath] = make(map[string]int, len(resources))
			}
			if _, seen := index[modulePath][address]; !seen {
				index[modulePath][address] = at
			}
		}
		for name, call := range documentMap(module["module_calls"]) {
			child := moduleKeyword + "." + name
			if modulePath != "" {
				child = modulePath + "." + child
			}
			walk(documentMap(documentMap(call)["module"]), child)
		}
	}
	walk(documentMap(documentMap(doc[tfplanConfigurationKey])["root_module"]), "")
	return index
}

// expressions returns the expressions the configuration of the plan document doc, the one the
// index was built from, records for the resource or data source block of the instance address,
// nil when it records none.
func (index configBlockIndex) expressions(doc map[string]interface{}, address string) map[string]interface{} {
	modulePath, local := SplitModulePath(tfaddress.Config(address))
	at, ok := index[modulePath][local]
	if !ok {
		return nil
	}
	module := documentMap(documentMap(doc[tfplanConfigurationKey])["root_module"])
	if modulePath != "" {
		parts := strings.Split(modulePath, ".")
		for i := 0; i+1 < len(parts); i += 2 {
			module = documentMap(documentMap(documentMap(module["module_calls"])[parts[i+1]])["module"])
		}
	}
	resources, _ := module["resources"].([]interface{})
	if at >= len(resources) {
		return nil
	}
	return documentMap(documentMap(resources[at])["expressions"])
}

// planResourceValues returns the plan document values of the resource instance res: a data
// source's under data.<type>, never those of the managed resource of its type and name under
// resource.<type>. held is false when the document does not hold the section, as the data section,
// built only for the findings whose search key reads it (see detector.LineInfoSections).
func planResourceValues(doc map[string]interface{}, res *PlanResource) (values map[string]interface{}, held bool) {
	entries, held := planResourceEntries(doc, res)
	return documentMap(entries[PlanDocumentKey(res.Address)]), held
}

// planResourceEntries returns the plan document entries of the type of the resource instance res,
// with their header lines (see planResourceValues).
func planResourceEntries(doc map[string]interface{}, res *PlanResource) (entries map[string]interface{}, held bool) {
	section := resourceKeyword
	if typeSection, _, ok := addressType(res.Address); ok && typeSection != res.Type {
		section = dataKeyword
	}
	types, held := doc[section]
	return documentMap(documentMap(types)[res.Type]), held
}

// resourceValues returns the values planResourceValues gives res, read from the raw plan when the
// document does not hold their section (see PlanResourceIndex.plannedValues).
func resourceValues(doc map[string]interface{}, res *PlanResource, index func() *PlanResourceIndex) map[string]interface{} {
	if values, held := planResourceValues(doc, res); held {
		return values
	}
	return index().plannedValues(res.Address)
}

// inRepeatedBlock reports whether attributePath goes through a list of several elements of values.
// The index a search key gives a single block (default_cache_behavior[0]) is that block's.
func inRepeatedBlock(values map[string]interface{}, attributePath []string) bool {
	node := values
	for i := 0; i < len(attributePath); i++ {
		switch v := node[attributePath[i]].(type) {
		case []interface{}:
			if len(v) > 1 {
				return true
			}
			if len(v) == 0 {
				return false
			}
			node = documentMap(v[0])
			if i+1 < len(attributePath) {
				if _, err := strconv.Atoi(attributePath[i+1]); err == nil {
					i++
				}
			}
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
func (m *Mapper) moduleCall(ctx context.Context, scope *PlanScope, modulePath, argument string) (hclTarget, bool) {
	for path := modulePath; path != ""; {
		parent, local := SplitModulePath(path)
		attr := ""
		if path == modulePath {
			attr = argument
		}
		if location, found := m.lookup(ctx, scope, path, attr); found && !scope.Downloaded(location.FilePath) {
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
func (m *Mapper) linesAt(
	ctx context.Context, scope *PlanScope, target *hclTarget, d *detector.DetectLine,
) (model.VulnerabilityLines, bool) {
	source := m.hclSource(ctx, scope, target.location.FilePath)
	if source.err != nil {
		contextLogger := logger.FromContext(ctx)
		contextLogger.Warn().Err(source.err).Str("file", target.location.FilePath).Msg("TFPlan: failed to read mapped HCL file")
		return model.VulnerabilityLines{}, false
	}
	hclFile := source.file
	if d != nil {
		for _, key := range []string{target.ruleKey, target.searchKey, blockSearchKey(target.searchKey)} {
			if key == "" {
				continue
			}
			if lines := d.DetectLine(ctx, hclFile, key); lines.Line > 0 && blockLineMatches(&lines, target.location, hclFile) {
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
	lines := locationLines(target.location, hclFile.Lines(), outputLines(d), target.searchKey)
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
		VulnLines:              detector.GetAdjacentVulnLines(location.Line-1, outputLines, lines),
		LineWithVulnerability:  lineText,
		ResolvedFile:           location.FilePath,
		VulnerablilityLocation: loc,
		RemediationLocation:    loc,
		BlockLocation:          loc,
		FileSource:             lines,
		TransformedSearchKey:   searchKey,
	}
}

// planResourceOrigin reads the origin hint of attrName among hints, a plan resource's (see
// resolveAttributeOrigin), or the most significant hint of the resource for a resource-level
// finding (see resolveResourceLevelOrigin). Returns ("", "") when the plan has no hint.
func planResourceOrigin(hints map[string]interface{}, attrName string) (origin, varName string) {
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
// document key, in its type's section or, for a data source (read during the plan or at apply),
// its data.<type> section. An entry under another key is found by the plan's metaKeyIndex, built once
// per scope, so a resource without an entry (one the plan deletes, say) costs no scan of its
// section.
func planMetaEntry(scope *PlanScope, doc map[string]interface{}, res *PlanResource) map[string]interface{} {
	meta, _ := doc[jsonParser.TfplanMetaKey].(map[string]interface{})
	var keys metaKeyIndex
	for _, section := range []string{res.Type, tfaddress.DataPrefix + res.Type} {
		entries, _ := meta[section].(map[string]interface{})
		if entry, _ := entries[PlanDocumentKey(res.Address)].(map[string]interface{}); entry["address"] == res.Address {
			return entry
		}
		if len(entries) == 0 {
			continue
		}
		if keys == nil {
			keys, _ = scope.Memo(planMetaKeysMemo, func() any { return newMetaKeyIndex(meta) }).(metaKeyIndex)
		}
		if key, found := keys[section][res.Address]; found {
			entry, _ := entries[key].(map[string]interface{})
			return entry
		}
	}
	return nil
}

// metaKeyIndex locates the _dd_tfplan_meta entries of a plan: by section and resource instance
// address, the key of the entry. It holds keys rather than the entries, so it keeps no part of a
// line-info document the scan may discard and load again.
type metaKeyIndex map[string]map[string]string

// newMetaKeyIndex indexes the entries of meta, a plan's _dd_tfplan_meta section.
func newMetaKeyIndex(meta map[string]interface{}) metaKeyIndex {
	index := make(metaKeyIndex, len(meta))
	for section, e := range meta {
		entries, _ := e.(map[string]interface{})
		keys := make(map[string]string, len(entries))
		for key, e := range entries {
			entry, _ := e.(map[string]interface{})
			if address, _ := entry["address"].(string); address != "" {
				keys[address] = key
			}
		}
		index[section] = keys
	}
	return index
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
func planConfigModule(doc map[string]interface{}) *ConfigModule {
	configuration, _ := doc[tfplanConfigurationKey].(map[string]interface{})
	root, ok := configuration["root_module"].(map[string]interface{})
	if !ok {
		return configModuleFromAddresses(doc, nil)
	}
	return configModuleFromAddresses(doc, configModule(root))
}

// ConfigModuleOf reads a plan's configuration.root_module, decoded from JSON, into the module tree
// ScopeForPlan matches directories against.
func ConfigModuleOf(rootModule map[string]interface{}) *ConfigModule {
	return configModule(rootModule)
}

func configModule(module map[string]interface{}) *ConfigModule {
	out := &ConfigModule{ModuleCalls: make(map[string]ConfigModuleCall)}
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
		moduleCall := ConfigModuleCall{Source: source, Version: version, Literals: constantLiterals(call)}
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
func configModuleFromAddresses(doc map[string]interface{}, root *ConfigModule) *ConfigModule {
	meta, _ := doc[jsonParser.TfplanMetaKey].(map[string]interface{})
	if len(meta) == 0 {
		return root
	}
	if root == nil {
		root = &ConfigModule{ModuleCalls: make(map[string]ConfigModuleCall)}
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

func addConfigAddress(module *ConfigModule, parts []string) {
	if len(parts) > 2 && parts[0] == moduleKeyword {
		call := module.ModuleCalls[parts[1]]
		if call.Module == nil {
			call.Module = &ConfigModule{ModuleCalls: make(map[string]ConfigModuleCall)}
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
func (m *Mapper) planResourceIdentity(
	ctx context.Context, scope *PlanScope, res *PlanResource,
) *model.TFPlanResource {
	config := tfaddress.Config(res.Address)
	modulePath, local := SplitModulePath(config)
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
	if location, found := m.identityLookup(ctx, scope, config, topAttribute(res.AttributePath)); found {
		out.DeclarationFile = location.FilePath
	}
	if modulePath != "" {
		// The primary block of the call, not an override's: the one the plan was made from, whose
		// header and file comments have the caller's say. The HCL scan names a call declared in
		// several files by the first of them in its call chain.
		call := strings.Join(strings.SplitN(modulePath, ".", 3)[:2], ".")
		if location, found := m.lookup(ctx, scope, call, ""); found {
			out.ModuleCallFile, out.ModuleCallLine = location.FilePath, location.Line
			if source := m.hclSource(ctx, scope, location.FilePath); source.err == nil {
				out.ModuleCallComments = source.comments
			}
			if named, _ := m.identityLookup(ctx, scope, call, ""); named.FilePath != location.FilePath {
				out.ModuleCallChainFile = named.FilePath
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
func (m *Mapper) hclSource(ctx context.Context, scope *PlanScope, path string) *hclSourceFile {
	source, _ := scope.Memo("hcl:"+path, func() any {
		content, err := tfmodules.ReadConfigFile(ctx, m.fsys, path, "")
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
// keeping the plan resource it was located on, and on a line of its object (see objectLine). A
// finding on an attribute of the planned values the plan document holds is reported on that
// attribute's line, which the document gives (see plannedAttributeLine), and a resource-level one
// detected on its header line keeps it (see headerLines): the raw plan is indexed only for any
// other, as a finding on a deposed object, on prior values or on a change, on an attribute the
// planned values lack, or detected elsewhere.
func (m *Mapper) unmappedLines(
	scope *PlanScope, file *model.FileMetadata, res *PlanResource, detect func() model.VulnerabilityLines, d *detector.DetectLine,
) model.VulnerabilityLines {
	var lines model.VulnerabilityLines
	if line, ok := plannedAttributeLine(file.LineInfoDocument, res); ok {
		lines = planLineAt(file, line, outputLines(d), res.searchKey)()
	} else if header, ok := headerLines(file, res, detect); ok {
		lines = header
	} else {
		index := planResourceIndex(scope, file)()
		if line, ok := index.attributeLineOf(res); ok {
			// Not detected: the text matcher can land anywhere, and costs a read of the plan.
			lines = planLineAt(file, line, outputLines(d), res.searchKey)()
		} else {
			lines = detect()
			if line := index.objectLine(lines.Line, res); line != lines.Line {
				relocate(file, &lines, line, outputLines(d), res.searchKey)
			}
		}
	}
	lines.TFPlanResource = &model.TFPlanResource{Address: res.Address}
	setPlanChange(lines.TFPlanResource, scope, file, res)
	return lines
}

// setPlanChange gives resource, the plan resource of a finding on res, the change the plan makes
// to the change object res is on: none when that object is not known.
func setPlanChange(resource *model.TFPlanResource, scope *PlanScope, file *model.FileMetadata, res *PlanResource) {
	if res.unknownChange {
		return
	}
	change := planChange(scope, file, res)
	resource.PlanAction, resource.PlanImporting = change.action, change.importing
}

// planChange returns the plan's change for the change object res is on: its normalized action, ""
// when the plan does not say, and whether it also imports the object. The current object's change
// is in its metadata entry. A deposed object, a resource only the plan's resource_changes lists
// (one it deletes, say) and an unknown action are looked up in the plan's change objects, read once
// per plan.
func planChange(scope *PlanScope, file *model.FileMetadata, res *PlanResource) objectChange {
	if res.Deposed == "" {
		if change := planMetaChange(file.LineInfoDocument, res); change.action != "" {
			return change
		}
	}
	return planChangesOf(scope, file).change(res.Address, res.Deposed)
}

// planMetaChange returns the plan_action and plan_importing of the metadata entry of the resource
// instance res, found by its key alone: a resource without an entry is not looked for among the
// others.
func planMetaChange(doc map[string]interface{}, res *PlanResource) objectChange {
	meta, _ := doc[jsonParser.TfplanMetaKey].(map[string]interface{})
	for _, section := range []string{res.Type, tfaddress.DataPrefix + res.Type} {
		entries, _ := meta[section].(map[string]interface{})
		if entry, _ := entries[PlanDocumentKey(res.Address)].(map[string]interface{}); entry["address"] == res.Address {
			action, _ := entry["plan_action"].(string)
			importing, _ := entry["plan_importing"].(bool)
			return objectChange{action: action, importing: importing}
		}
	}
	return objectChange{}
}

// planChangesOf returns the plan's change objects, read once per scope from the raw plan, without
// their values.
func planChangesOf(scope *PlanScope, file *model.FileMetadata) *planChanges {
	changes, _ := scope.Memo(planChangesMemo, func() any { return newPlanChanges([]byte(planContent(file))) }).(*planChanges)
	return changes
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
// block replaces the arguments and nested blocks it sets. The override file the evaluation's merge
// of the directory takes attr from gives its source, and otherwise the primary block does, as for
// a resource-level finding (attr ""). Of several primary blocks (one file per cloud, say), the
// plan's is the one its configuration's constants agree with (see planDeclaration).
func (m *Mapper) lookup(ctx context.Context, scope *PlanScope, address, attr string) (registry.Location, bool) {
	return m.declaration(ctx, scope, address, attr, true)
}

// identityLookup is lookup taking the first primary block by file name, whatever the plan
// agrees with: the block the HCL scan names a finding's module call and declaration by, so the
// plan finding keeps the identity of the HCL finding it merges with.
func (m *Mapper) identityLookup(ctx context.Context, scope *PlanScope, address, attr string) (registry.Location, bool) {
	return m.declaration(ctx, scope, address, attr, false)
}

// declaration is lookup, choosing among several primary blocks by the plan when byPlan is set,
// else the first by file name.
func (m *Mapper) declaration(
	ctx context.Context, scope *PlanScope, address, attr string, byPlan bool,
) (registry.Location, bool) {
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
	var primaries, overrides []registry.Location
	for _, declaration := range declarations {
		if tfpath.IsOverrideFile(declaration.FilePath) {
			overrides = append(overrides, declaration)
		} else {
			primaries = append(primaries, declaration)
		}
	}
	switch {
	case byPlan && len(primaries) > 1:
		location = planDeclaration(scope.planLiterals(address), primaries, overrides)
	case len(primaries) > 0:
		location = primaries[0]
	}
	if attr == "" || len(overrides) == 0 {
		return location, true
	}
	file := m.overridingFile(ctx, filepath.Dir(location.FilePath), address, attr)
	for i := len(overrides) - 1; i >= 0; i-- {
		if samePath(overrides[i].FilePath, file) {
			return overrides[i], true
		}
	}
	return location, true
}

// planDeclaration returns the block of primaries, several primary blocks declaring one address,
// whose constants agree with the most of want, the plan configuration's for the address, the
// directory's overrides merged over each as Terraform merges them: the one the plan was made
// from, as the root was found by its best block. The first wins a tie.
func planDeclaration(want map[string]string, primaries, overrides []registry.Location) registry.Location {
	best, agreeing := primaries[0], 0
	for _, primary := range primaries {
		written := effectiveLiterals(append([]registry.Location{primary}, overrides...))[0]
		if score := agreeingLiterals(want, written); score > agreeing {
			best, agreeing = primary, score
		}
	}
	return best
}

// overridingFile returns the file the effective block of address in dir takes the argument or
// nested block attr from, as the evaluation merges the directory's override files; "" when no
// override file merges into the block.
func (m *Mapper) overridingFile(ctx context.Context, dir, address, attr string) string {
	_, local := SplitModulePath(tfaddress.Config(address))
	for _, override := range m.overrides(ctx, dir) {
		block := override.Effective
		if block == nil || len(block.Labels) == 0 {
			continue
		}
		kind := tfaddress.Block{Kind: block.Type, Type: block.Labels[0], Name: block.Labels[len(block.Labels)-1]}
		if tfaddress.Addr(kind) != local {
			continue
		}
		if argument, ok := block.Body.Attributes[attr]; ok {
			return argument.SrcRange.Filename
		}
		file := ""
		for _, nested := range block.Body.Blocks {
			if nested.Type == attr || dynamicblock.Is(nested) && dynamicblock.GeneratedType(nested) == attr {
				file = nested.TypeRange.Filename
			}
		}
		return file
	}
	return ""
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

// outputLines is the number of lines around a detected line d shows.
func outputLines(d *detector.DetectLine) int {
	if d == nil {
		return 0
	}
	return d.OutputLines()
}

// plannedAttributeLine returns the plan line of res's attribute in its planned values, as the plan
// document holds them with their lines (see planResourceValues): the line attributeLineOf gives, in
// the object holding them, a data source's own and not the managed resource's of its type and name,
// without indexing the raw plan. ok is false for a finding on a deposed object, on prior values or
// on a change, which another object holds, and for an attribute the document does not hold below
// maps alone.
func plannedAttributeLine(doc map[string]interface{}, res *PlanResource) (int, bool) {
	if res.Deposed != "" || res.Prior || res.readsChange || len(res.AttributePath) == 0 {
		return 0, false
	}
	node, _ := planResourceValues(doc, res)
	last := len(res.AttributePath) - 1
	for _, segment := range res.AttributePath[:last] {
		node = documentMap(node[segment])
	}
	if _, held := node[res.AttributePath[last]]; !held {
		return 0, false
	}
	return documentLine(node["_dd_lines"], "_dd_"+res.AttributePath[last])
}

// headerLines returns the lines detected for a resource-level finding on the current object of res
// when they are on its header line, the line of the "values" key of the object the plan document
// reads its values from, as for a managed resource key (type[name]): that line is in res's own
// object, so objectLine keeps the lines, columns included, and the raw plan need not be indexed to
// tell. The line must begin with that key and hold no other, so its first character, which
// objectLine looks up, is in the object, and that object must be res's (see headerOwnedBy): the
// marker can be another object's, as the line annotator queues a string value with the keys it
// spells. ok is false for any other finding, as one on a data source the text matcher detects in its
// change object.
func headerLines(file *model.FileMetadata, res *PlanResource, detect func() model.VulnerabilityLines) (model.VulnerabilityLines, bool) {
	if res.Deposed != "" || res.Prior || res.readsChange || len(res.AttributePath) != 0 {
		return model.VulnerabilityLines{}, false
	}
	entries, _ := planResourceEntries(file.LineInfoDocument, res)
	header, ok := documentLine(entries["_dd_lines"], "_dd_"+PlanDocumentKey(res.Address))
	lines := file.Lines()
	if !ok || header <= 1 || header > len(lines) {
		return model.VulnerabilityLines{}, false
	}
	const valuesKey = `"` + planValuesKey + `"`
	if text := lines[header-1]; !strings.HasPrefix(strings.TrimLeft(text, " \t"), valuesKey) || strings.Count(text, valuesKey) != 1 ||
		!headerOwnedBy(lines, header, res.Address) {
		return model.VulnerabilityLines{}, false
	}
	detected := detect()
	return detected, detected.Line == header
}

// headerSearchLines bounds how far above a header line headerOwnedBy looks for its object's
// address: Terraform writes the address first, a few members before "values".
const headerSearchLines = 16

// headerOwnedBy reports whether the "values" key on line header (1-based) of lines is a member of
// the object at address: its "address" member, a line of the object above it at the same
// indentation, or on the object's opening line, holds address. A member at the same indentation
// naming another address, the object's first line without it, or no address within
// headerSearchLines lines, is not ownership.
func headerOwnedBy(lines []string, header int, address string) bool {
	const addressKey = `"` + addressField + `":`
	indent := len(lines[header-1]) - len(strings.TrimLeft(lines[header-1], " \t"))
	for line := header - 1; line >= 1 && line >= header-headerSearchLines; line-- {
		text := strings.TrimLeft(lines[line-1], " \t")
		lineIndent := len(lines[line-1]) - len(text)
		if lineIndent > indent {
			// A line of the value of a member above.
			continue
		}
		opening := lineIndent < indent
		if opening {
			text = strings.TrimLeft(strings.TrimPrefix(text, "{"), " \t")
		}
		if value, ok := strings.CutPrefix(text, addressKey); ok {
			return jsonStringIs(strings.TrimLeft(value, " \t"), address)
		}
		if opening {
			return false
		}
	}
	return false
}

// jsonStringIs reports whether text begins with a JSON string whose value is s. The string is
// decoded only when it holds an escape.
func jsonStringIs(text, s string) bool {
	if !strings.HasPrefix(text, `"`) {
		return false
	}
	escaped := false
	for i := 1; i < len(text); i++ {
		switch text[i] {
		case '\\':
			escaped = true
			i++
		case '"':
			if !escaped {
				return text[1:i] == s
			}
			var value string
			return json.Unmarshal([]byte(text[:i+1]), &value) == nil && value == s
		}
	}
	return false
}

// documentLine returns the line a document node's line markers, lines, give its key marked key.
func documentLine(lines interface{}, key string) (int, bool) {
	switch lines := lines.(type) {
	case map[string]*model.LineObject:
		if line := lines[key]; line != nil && line.Line > 0 {
			return line.Line, true
		}
	case map[string]interface{}:
		if line, ok := documentMap(lines[key])["_dd_line"].(float64); ok && line > 0 {
			return int(line), true
		}
	}
	return 0, false
}
