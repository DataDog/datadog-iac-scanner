/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package planmap

import (
	"context"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/DataDog/datadog-iac-scanner/pkg/detector"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	jsonParser "github.com/DataDog/datadog-iac-scanner/pkg/parser/json"
	tfaddress "github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/address"
	"github.com/tidwall/gjson"
)

const (
	dataKeyword = tfaddress.KindData
	// moduleKeyword is the "module" path segment in a dotted Terraform address.
	moduleKeyword = "module"
	// resourceKeyword is the top-level "resource" key plan documents are remapped under.
	resourceKeyword = "resource"
	// resourceChangesKey is the plan JSON list of planned changes, one object per resource instance.
	resourceChangesKey = "resource_changes"
	// planValuesKey holds a resource object's values in planned_values and prior_state.
	planValuesKey = "values"
)

// planResourceSections are the parts of a plan JSON whose objects are resource instances carrying
// their full "address". configuration is left out: its addresses are relative to their module.
var planResourceSections = []string{"planned_values.root_module", "prior_state.values.root_module", resourceChangesKey}

// documentMap returns v as a document node. HCL documents nest model.Document values, plan
// documents plain maps after their JSON round trip.
func documentMap(v interface{}) map[string]interface{} {
	switch node := v.(type) {
	case map[string]interface{}:
		return node
	case model.Document:
		return node
	default:
		return nil
	}
}

// PlanResource is the resource instance a finding raised on a Terraform plan document belongs to.
type PlanResource struct {
	// Address is the full instance address, as in resource_changes[].address,
	// e.g. module.vpc.aws_s3_bucket.logs[0].
	Address string
	// Type is the resource type, e.g. aws_s3_bucket.
	Type string
	// AttributePath is the path below the resource the finding points at, e.g. ["tags", "Name"].
	// Empty for a resource-level finding.
	AttributePath []string
}

// LocatePlanResource finds the resource instance a finding raised on the Terraform plan file
// belongs to, given the resource type and name the rule reported:
//   - a resource name that is the resource's key in the plan document (what rules report unless
//     the resource is named otherwise, e.g. by a tag) gives the instance directly;
//   - otherwise the search key is resolved the way the plan line detector resolves it, as a path
//     into the plan document whose resource node gives the address;
//   - otherwise the line is detected in the plan JSON and the resource object enclosing it is
//     taken, provided its type and key agree with what the rule reported.
//
// A finding the plan line detector can locate can therefore be mapped, whatever the shape of its
// search key. The attribute path is the part of the search key below the resource, if any.
// d is the scan's line detector, which detects the line in the plan file.
// index returns the index locating the plan's resource objects by line, called only for a finding
// the plan document does not locate; nil builds one.
func LocatePlanResource(
	ctx context.Context, file *model.FileMetadata, searchKey, resourceType, resourceName string, d *detector.DetectLine,
	index func() *PlanResourceIndex,
) (PlanResource, bool) {
	doc := file.LineInfoDocument
	comps := planSearchKeyComponents(searchKey)
	// The resource the search key walks to is exact. The reported name is not: a rule may report a
	// value (a bucket name, a tag) as the name, which can be another resource's label, and a
	// data source under its bare type, which also names the managed resources.
	if walked, ok := planResourceFromSearchKey(doc, searchKey); ok {
		return walked, true
	}
	if address := planMetaAddress(doc, resourceType, resourceName); address != "" {
		return PlanResource{Address: address, Type: resourceType, AttributePath: attributePathAfterKey(comps, resourceName)}, true
	}
	detected := d.DetectLine(ctx, file, searchKey)
	if detected.Line <= 0 {
		return PlanResource{}, false
	}
	if index == nil {
		index = func() *PlanResourceIndex { return NewPlanResourceIndex(file.Lines()) }
	}
	res, ok := index().at(detected.Line, comps)
	if !ok || !typeConsistent(doc, comps, res.Type) || !keyConsistent(doc, resourceType, resourceName, &res) {
		return PlanResource{}, false
	}
	return res, true
}

// planResourceFromSearchKey walks the search key into the plan document, with its components as
// the plan line detector expands them, then with its dot-separated segments kept whole, so a key
// like "aws_s3_bucket.counted[0].acl" keeps its instance key.
func planResourceFromSearchKey(doc map[string]interface{}, searchKey string) (PlanResource, bool) {
	if res, ok := planResourceFromDocument(doc, planSearchKeyComponents(searchKey)); ok {
		return res, true
	}
	return planResourceFromDocument(doc, planSearchKeySegments(searchKey))
}

// planSearchKeySegments splits a search key on the dots outside brackets and templates, without
// expanding bracket groups, and drops the optional leading "resource" root and value anchor.
func planSearchKeySegments(searchKey string) []string {
	if eq := strings.Index(searchKey, "="); eq >= 0 {
		searchKey = searchKey[:eq]
	}
	protected, templates := protectTemplates(searchKey)
	var segs []string
	for _, seg := range restoreTemplates(detector.SplitSearchKeyDots(protected), templates) {
		seg = strings.TrimSpace(seg)
		if seg != "" {
			segs = append(segs, seg)
		}
	}
	if len(segs) > 0 && segs[0] == resourceKeyword {
		segs = segs[1:]
	}
	return segs
}

// keyConsistent reports whether res can be the resource the rule reported: when the reported
// name is a key of the plan document's resources of that type, res must be that resource.
func keyConsistent(doc map[string]interface{}, resourceType, resourceName string, res *PlanResource) bool {
	keys := documentMap(documentMap(doc[resourceKeyword])[resourceType])
	if documentMap(keys[resourceName]) == nil {
		return true
	}
	return res.Type == resourceType && PlanDocumentKey(res.Address) == resourceName
}

// PlanDocumentKey returns the key of a resource instance under resource.<type> (or
// data.<type>) in the plan document: its name, prefixed by its module instance address and
// suffixed by its instance key, e.g. module.vpc["a"].logs[0] for
// module.vpc["a"].aws_s3_bucket.logs[0].
func PlanDocumentKey(address string) string {
	segs := detector.SplitSearchKeyDots(address)
	modules := 0
	for modules+2 < len(segs) && segs[modules] == moduleKeyword {
		modules += 2
	}
	return strings.Join(append(append([]string{}, segs[:modules]...), segs[len(segs)-1]), ".")
}

// attributePathAfterKey returns the components following the one naming the resource by its plan
// document key, or by its name (see attributePathAfterName).
func attributePathAfterKey(comps []string, key string) []string {
	if attributePath, ok := planNativeAttributePath(comps); ok {
		return attributePath
	}
	for i := len(comps) - 1; i >= 0; i-- {
		if comps[i] == key {
			return comps[i+1:]
		}
	}
	segs := detector.SplitSearchKeyDots(key)
	return attributePathAfterName(comps, tfaddress.Config(segs[len(segs)-1]))
}

// typeConsistent reports whether a resource of type typ can be the one comps names: when comps
// names resource types of the plan, typ must be one of them, so a text match that lands in
// another resource is not taken for it.
func typeConsistent(doc map[string]interface{}, comps []string, typ string) bool {
	resources, _ := doc[resourceKeyword].(map[string]interface{})
	data, _ := doc[dataKeyword].(map[string]interface{})
	named := false
	for _, comp := range comps {
		if comp == typ {
			return true
		}
		_, isResource := resources[comp]
		_, isData := data[comp]
		named = named || isResource || isData
	}
	return !named
}

// planSearchKeyComponents expands a plan search key into path components (see detector.SearchKeyPath),
// without the optional leading "resource" root. A {{...}} template is kept whole, so keys
// like type.{{module.x.name}} resolve.
func planSearchKeyComponents(searchKey string) []string {
	protected, templates := protectTemplates(searchKey)
	comps := restoreTemplates(detector.SearchKeyPath(protected), templates)
	if len(comps) > 0 && comps[0] == resourceKeyword {
		comps = comps[1:]
	}
	return comps
}

// planResourceFromDocument walks comps into the plan document: <type>.<key> under "resource", or
// data.<type>.<key> under "data". A key can span several components when the search key spells it
// with dots (e.g. "aws_s3_bucket.module.vpc.logs.acl"), so the longest matching key wins. A module
// prefix written before the type (e.g. "module.vpc.aws_s3_bucket.logs.acl") is part of the key.
func planResourceFromDocument(doc map[string]interface{}, comps []string) (PlanResource, bool) {
	section, metaPrefix := resourceKeyword, ""
	if len(comps) > 0 && comps[0] == dataKeyword {
		section, metaPrefix, comps = dataKeyword, tfaddress.DataPrefix, comps[1:]
	}
	types := documentMap(doc[section])
	for at, typ := range comps {
		keys := documentMap(types[typ])
		if keys == nil {
			continue
		}
		prefix := comps[:at]
		for end := len(comps); end > at+1; end-- {
			key := strings.Join(append(append([]string{}, prefix...), comps[at+1:end]...), ".")
			if documentMap(keys[key]) == nil {
				continue
			}
			address := planMetaAddress(doc, metaPrefix+typ, key)
			if address == "" {
				return PlanResource{}, false
			}
			return PlanResource{Address: address, Type: typ, AttributePath: comps[end:]}, true
		}
	}
	return PlanResource{}, false
}

// planMetaAddress reads a resource's full instance address, as the plan gives it, from its
// _dd_tfplan_meta.<section>.<key> entry; section is the resource type, prefixed with "data." for
// a data source read from the prior state.
func planMetaAddress(doc map[string]interface{}, section, key string) string {
	meta, _ := doc[jsonParser.TfplanMetaKey].(map[string]interface{})
	types, _ := meta[section].(map[string]interface{})
	entry, _ := types[key].(map[string]interface{})
	address, _ := entry["address"].(string)
	return address
}

// PlanResourceIndex locates the resource objects of a plan JSON (from planned_values,
// prior_state and resource_changes) by line. Build it once per plan file with
// NewPlanResourceIndex.
type PlanResourceIndex struct {
	// lineStarts holds the byte offset each line of the plan starts at.
	lineStarts []int
	// spans are the resource objects, sorted by start; they do not overlap.
	spans []planResourceSpan
	// content is the plan JSON the offsets point into.
	content string
}

type planResourceSpan struct {
	start, end         int
	address, typ, name string
}

// NewPlanResourceIndex indexes the resource objects of the plan JSON whose lines are lines.
func NewPlanResourceIndex(lines []string) *PlanResourceIndex {
	index := &PlanResourceIndex{lineStarts: make([]int, len(lines))}
	offset := 0
	for i, l := range lines {
		index.lineStarts[i] = offset
		offset += len(l) + 1
	}
	content := strings.Join(lines, "\n")
	index.content = content
	add := func(res gjson.Result) {
		if address := res.Get("address").String(); address != "" && res.Index > 0 {
			index.spans = append(index.spans, planResourceSpan{
				start: res.Index, end: res.Index + len(res.Raw), address: address,
				typ: res.Get("type").String(), name: res.Get("name").String(),
			})
		}
	}
	for _, section := range planResourceSections {
		root := gjson.Get(content, section)
		if section == resourceChangesKey {
			root.ForEach(func(_, change gjson.Result) bool {
				add(change)
				return true
			})
			continue
		}
		forEachStateResource(&root, add)
	}
	sort.Slice(index.spans, func(i, j int) bool { return index.spans[i].start < index.spans[j].start })
	return index
}

// at returns the resource object enclosing line. Its attribute path is what comps holds after the
// component naming the resource, when one does.
func (index *PlanResourceIndex) at(line int, comps []string) (PlanResource, bool) {
	if index == nil || line < 1 || line > len(index.lineStarts) {
		return PlanResource{}, false
	}
	span, ok := index.spanAt(index.lineStarts[line-1])
	if !ok {
		return PlanResource{}, false
	}
	attributePath, native := planNativeAttributePath(comps)
	if !native {
		attributePath = attributePathAfterName(comps, span.name)
	}
	return PlanResource{Address: span.address, Type: span.typ, AttributePath: attributePath}, true
}

// listIndices returns attributePath with, after each segment naming a list of several elements in
// the plan's values of the resource instance at address, the index of the element: the one the
// search key gives after the segment, else the one enclosing line, e.g. ["ingress[1]",
// "from_port"]. ok is false when a list's element is neither given nor enclosing line.
func (index *PlanResourceIndex) listIndices(address string, line int, attributePath []string) (indexed []string, ok bool) {
	if index == nil {
		return nil, false
	}
	offset := -1
	span, ok := planResourceSpan{}, false
	if line >= 1 && line <= len(index.lineStarts) {
		offset = index.lineStarts[line-1]
		span, ok = index.spanAt(offset)
	}
	if !ok || span.address != address {
		// The plan's line detection does not follow element indices: a search key naming every
		// element by index is placed outside them, if at all, and those indices are enough.
		if span, ok = index.spanOf(address); !ok {
			return nil, false
		}
		offset = -1
	}
	return elementIndices(index.content[span.start:span.end], offset-span.start, attributePath)
}

// spanAt returns the resource object enclosing offset. The objects do not overlap: at most one
// does.
func (index *PlanResourceIndex) spanAt(offset int) (planResourceSpan, bool) {
	i := sort.Search(len(index.spans), func(i int) bool { return index.spans[i].start > offset }) - 1
	if i < 0 || offset >= index.spans[i].end {
		return planResourceSpan{}, false
	}
	return index.spans[i], true
}

// spanOf returns the first resource object of the resource instance at address.
func (index *PlanResourceIndex) spanOf(address string) (planResourceSpan, bool) {
	for _, span := range index.spans {
		if span.address == address {
			return span, true
		}
	}
	return planResourceSpan{}, false
}

// elementIndices is listIndices inside raw, one resource object of the plan, for the line
// starting at offset in it (negative for no line).
func elementIndices(raw string, offset int, attributePath []string) (indexed []string, found bool) {
	path := planValuesKey
	if !gjson.Get(raw, path).Exists() {
		path = "change.after"
	}
	for i := 0; i < len(attributePath); i++ {
		segment := attributePath[i]
		path += "." + gjson.Escape(segment)
		indexed = append(indexed, segment)
		elements := gjson.Get(raw, path)
		given := -1
		if elements.IsArray() && i+1 < len(attributePath) {
			// An index the search key gives names the element, as the rule read the plan's list:
			// it is consumed.
			if at, err := strconv.Atoi(attributePath[i+1]); err == nil {
				given = at
				i++
			}
		}
		count := len(elements.Array())
		if !elements.IsArray() || count < 2 {
			// A single nested block is a one-element list: its blocks are under its element.
			if elements.IsArray() && count == 1 {
				path += ".0"
			}
			continue
		}
		at := given
		if at < 0 {
			at = elementAt(raw, path, count, offset)
		}
		if at < 0 || at >= count {
			return nil, false
		}
		indexed[len(indexed)-1] += "[" + strconv.Itoa(at) + "]"
		path += "." + strconv.Itoa(at)
		found = true
	}
	return indexed, found
}

// elementAt returns the index of the element of the list of count elements at path in raw that
// encloses offset, -1 when none does.
func elementAt(raw, path string, count, offset int) int {
	for i := range count {
		element := gjson.Get(raw, path+"."+strconv.Itoa(i))
		if element.Index > 0 && offset >= element.Index && offset < element.Index+len(element.Raw) {
			return i
		}
	}
	return -1
}

// forEachStateResource calls fn on every resource of a planned_values/prior_state module tree.
func forEachStateResource(module *gjson.Result, fn func(gjson.Result)) {
	module.Get("resources").ForEach(func(_, res gjson.Result) bool {
		fn(res)
		return true
	})
	module.Get("child_modules").ForEach(func(_, child gjson.Result) bool {
		forEachStateResource(&child, fn)
		return true
	})
}

// attributePathAfterName returns the components following the last one that names the resource
// (its bare name, possibly module-prefixed or instance-indexed), or nil when none does.
func attributePathAfterName(comps []string, name string) []string {
	if name == "" {
		return nil
	}
	for i := len(comps) - 1; i >= 0; i-- {
		normalized := tfaddress.Config(comps[i])
		if normalized == name || strings.HasSuffix(normalized, "."+name) {
			return comps[i+1:]
		}
	}
	return nil
}

// templatePattern matches the {{...}} templates rules wrap names in.
var templatePattern = regexp.MustCompile(`\{\{(.*?)\}\}`)

// protectTemplates replaces each {{...}} template of a search key by a placeholder that path
// splitting leaves whole, and returns the templates' contents.
func protectTemplates(searchKey string) (protected string, templates []string) {
	protected = templatePattern.ReplaceAllStringFunc(searchKey, func(match string) string {
		templates = append(templates, templatePattern.FindStringSubmatch(match)[1])
		return "\x00" + strconv.Itoa(len(templates)-1) + "\x00"
	})
	return protected, templates
}

// restoreTemplates puts back, without their braces, the templates protectTemplates replaced.
func restoreTemplates(parts, templates []string) []string {
	if len(templates) == 0 {
		return parts
	}
	out := make([]string, len(parts))
	for i, part := range parts {
		for t, template := range templates {
			part = strings.ReplaceAll(part, "\x00"+strconv.Itoa(t)+"\x00", template)
		}
		out[i] = part
	}
	return out
}

// planNativeAttributePath returns, for search key components written against the plan's own
// sections (resource_changes[0].change.after.acl, planned_values...resources[0].values.acl), the
// attribute path below the resource object's values. ok is false for any other search key.
func planNativeAttributePath(comps []string) (attributePath []string, ok bool) {
	if len(comps) == 0 {
		return nil, false
	}
	switch comps[0] {
	case resourceChangesKey:
		for i := 1; i+1 < len(comps); i++ {
			if comps[i] == "change" && (comps[i+1] == "after" || comps[i+1] == "before") {
				return comps[i+2:], true
			}
		}
	case "planned_values", "prior_state":
		for i := 1; i < len(comps); i++ {
			if comps[i] == planValuesKey && i > 1 && comps[i-2] == "resources" {
				return comps[i+1:], true
			}
		}
	}
	return nil, false
}
