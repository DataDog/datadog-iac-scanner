/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package planmap

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"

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
	// addressField is the field of a plan resource object holding its full instance address.
	addressField = "address"
	// deposedField is the field of a resource_changes object holding its deposed key.
	deposedField = "deposed"
	// stateDeposedField is the field of a planned_values or prior_state object holding its deposed key.
	stateDeposedField = "deposed_key"
	// changeField is the field of a resource_changes object holding its change.
	changeField = "change"
	// priorChangeField is the field of a resource_changes object's change holding its prior values.
	priorChangeField = "before"
	// priorValuesPath and plannedChangePath are the paths of a change object's prior and planned values.
	priorValuesPath   = changeField + "." + priorChangeField
	plannedChangePath = changeField + ".after"
	// firstElementPath is the gjson path suffix of the first element of a list.
	firstElementPath = ".0"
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
	// Deposed is the deposed key of the resource_changes object the finding is on, an object an
	// interrupted replacement left at the address (see jsonParser.DeposedKey): "" for the current
	// object, which a finding located otherwise is on.
	Deposed string
	// Prior reports whether AttributePath is below the object's prior values (change.before), as a
	// search key written against the plan's change list gives it, rather than its planned ones. The
	// planned values need not list a list's elements in the same order.
	Prior bool
	// elementValue is the value a search key ending in a value anchor gives the attribute it names
	// (ingress.from_port={{22}}), which tells the element of a list holding it (see valueIndices).
	elementValue string
	// searchKey is the finding's search key, which tells the columns of a line it is reported at (see
	// relocate).
	searchKey string
	// readsChange reports whether the search key reads the object's change (resource_changes[0].change.after.acl,
	// address={{...}}.change.after.acl) rather than its planned values.
	readsChange bool
	// unknownChange is set for a finding whose change object is not known (see anchoredChangeObject):
	// it reports no change.
	unknownChange bool
}

// LocatePlanResource finds the resource instance, and the change object, a finding raised on the
// Terraform plan file is on, given the resource type and name the rule reported (see
// locatePlanResource). The attribute path is the part of the search key below the resource, if
// any. d is the scan's line detector, which detects the line in the plan file. index returns the
// index locating the plan's resource objects by line, called only for a finding the plan document
// does not locate; nil builds one.
func LocatePlanResource(
	ctx context.Context, file *model.FileMetadata, searchKey, resourceType, resourceName string, d *detector.DetectLine,
	index func() *PlanResourceIndex,
) (PlanResource, bool) {
	res, _, ok := locatePlanResource(file, searchKey, resourceType, resourceName, planLineDetection(ctx, file, searchKey, d), index, nil)
	return res, ok
}

// locatePlanResource is LocatePlanResource, detect detecting the finding's line in the plan file.
// The change object a finding is on (its address and deposed key) is given by the first identity
// path that applies to the search key and verifies, the object's own fields agreeing with what the
// key selects it by; one that does not verify falls through to the next:
//
//	path             search key                   verified when
//	1 position       resource_changes[i]...       resource_changes has an object at i
//	2 change anchor  address={{a}}.change...      the plan has a current object at a, else as below
//	                 field={{v}}.change...        one change object holds v at its top-level field
//	                 field={{v}}[.attr]           one change object holds v at change.before.field or
//	                                              change.after.field
//	                 either, v held by one        the holder is of the reported type and mode; a
//	                                              data source of the bare type and name reported
//	                                              is the finding's, with no change; else located
//	                                              below
//	                 either, v held by several    the reported resource's, of its type and mode, is
//	                                              the only holder; else located below, with no change
//	3 document walk  type[key].attr               key is a resource of the plan document
//	4 reported name  any                          the name is a plan document key of the type, else
//	                                              the name of one current change object of the type
//	5 detected line  any                          the enclosing object's type and name agree with
//	                                              the key's types and the reported name; with no
//	                                              change when several current change objects of
//	                                              the type have the reported name
//
// Fail-safes: a finding on a change object whose action the plan does not give, on no single holder
// of its anchor's value, or on a data source holding it where the rule reports a managed resource of
// its type and name, carries no change (see setPlanChange), never another object's. One
// in an element of a list of prior values (change.before, or a deposed or deleted object), or in one
// neither its index, its value nor its line tells, is reported on its resource block's line, never
// under another block's ignore comment (see Mapper.mapResource). One left in the plan is reported
// on a line of its own object (see PlanResourceIndex.attributeLineOf).
//
// changes returns the plan's change objects, called only for a positional or anchored key; nil reads
// them. line is the plan line to report a finding on the change object an anchor selects at (see
// anchoredChangeObject), 0 otherwise.
func locatePlanResource(
	file *model.FileMetadata, searchKey, resourceType, resourceName string, detect func() model.VulnerabilityLines,
	index func() *PlanResourceIndex, changes func() *planChanges,
) (res PlanResource, line int, ok bool) {
	doc := file.LineInfoDocument
	comps := planSearchKeyComponents(searchKey)
	if index == nil {
		index = sync.OnceValue(func() *PlanResourceIndex { return NewPlanResourceIndex(file.Lines()) })
	}
	if changes == nil {
		changes = sync.OnceValue(func() *planChanges { return newPlanChanges([]byte(planContent(file))) })
	}
	if position, onChange := resourceChangesPosition(comps); onChange {
		// A deposed object, a resource only resource_changes lists (one the plan deletes, say), or one
		// whose reported name is also another resource's, as a module resource's can be a root one's.
		if res, ok := planResourceOfChange(changes(), index, position, comps); ok {
			return res, 0, true
		}
	}
	// An anchor on a change object selects it, whatever name the rule reports: a deposed object at the
	// reported resource's address, or the one an address anchor names when another resource shares the
	// reported name. It cannot walk the plan document: its first component holds the anchor.
	reported := reportedResource{typ: resourceType, name: resourceName}
	anchored, line, ok, ambiguous := anchoredObject(doc, searchKey, reported, index, changes)
	if ok {
		return anchored, line, true
	}
	// The resource the search key walks to is exact. The reported name is not: a rule may report a
	// value (a bucket name, a tag) as the name, which can be another resource's label, and a
	// data source under its bare type, which also names the managed resources.
	if walked, ok := planResourceFromSearchKey(doc, searchKey); ok {
		return walked, 0, true
	}
	res, ok = locateReportedResource(file, comps, resourceType, resourceName, detect, index)
	// An anchor whose value several change objects hold, none of them the reported resource's alone,
	// leaves the finding's change object unknown.
	res.unknownChange = res.unknownChange || ambiguous
	if field, value, rest, anchored := planSearchKeyAnchor(searchKey); ok && anchored && (len(rest) == 0 || rest[0] != changeField) {
		// An anchor selecting no change object, on an attribute of the resource reported, names the
		// finding's attribute: its path below the anchored attribute (address={{...}}.acl), else the
		// anchored attribute (acl={{public-read}}), in the prior values when the planned ones do not
		// hold the value.
		if res.AttributePath = rest; len(rest) == 0 {
			planned, held := resourceValues(doc, &res, index)[field]
			res.AttributePath, res.Prior = []string{field}, !held || fmt.Sprint(planned) != value
		}
	}
	return res, 0, ok
}

// locateReportedResource locates a finding by the resource the rule reported, resourceType and
// resourceName, else by the object enclosing its detected line (see locatePlanResource).
func locateReportedResource(
	file *model.FileMetadata, comps []string, resourceType, resourceName string, detect func() model.VulnerabilityLines,
	index func() *PlanResourceIndex,
) (PlanResource, bool) {
	doc := file.LineInfoDocument
	if address := planMetaAddress(doc, resourceType, resourceName); address != "" {
		attributePath, prior := attributePathAfterKey(comps, resourceName)
		typ := strings.TrimPrefix(resourceType, tfaddress.DataPrefix)
		return PlanResource{Address: address, Type: typ, AttributePath: attributePath, Prior: prior}, true
	}
	// A resource only resource_changes lists (one the plan deletes, say) has no metadata entry: the
	// name gives the one current change object of the type the rule reports by it.
	if span, ok := index().reportedChangeObject(resourceType, resourceName); ok {
		attributePath, prior := attributePathAfterKey(comps, resourceName)
		return PlanResource{Address: span.address, Type: span.typ, AttributePath: attributePath, Prior: prior}, true
	}
	detected := detect()
	if detected.Line <= 0 {
		return PlanResource{}, false
	}
	res, ok := index().at(detected.Line, comps)
	if !ok || !typeConsistent(doc, comps, res.Type) || !keyConsistent(doc, resourceType, resourceName, &res) ||
		!index().nameConsistent(resourceType, resourceName, &res) {
		return PlanResource{}, false
	}
	// A name several current change objects of the type have (count or for_each instances) tells none
	// of them: the text match lands in one, whose change is not known to be the finding's.
	res.unknownChange = len(index().named[resourceType+"\x00"+resourceName]) > 1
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
// document key, or by its name (see attributePathAfterName). prior is set for a path below the
// resource's prior values (see planNativeAttributePath).
func attributePathAfterKey(comps []string, key string) (attributePath []string, prior bool) {
	if attributePath, prior, ok := planNativeAttributePath(comps); ok {
		return attributePath, prior
	}
	for i := len(comps) - 1; i >= 0; i-- {
		if comps[i] == key {
			return comps[i+1:], false
		}
	}
	segs := detector.SplitSearchKeyDots(key)
	return attributePathAfterName(comps, tfaddress.Config(segs[len(segs)-1])), false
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
// a data source, whether read during the plan or at apply.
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
	// objects gives the position in spans of each change object of resource_changes, the first span of
	// a change object listed twice; addresses the position of the object holding the planned values of
	// each resource instance address: its planned_values object, else its current change object, else
	// its first object.
	objects   map[changeObject]int
	addresses map[string]int
	// named holds the positions in spans of the current objects of resource_changes by type and the
	// names a rule reports them by, their name and plan document key, as type\x00name.
	named map[string][]int
	// anchors locates the change objects of resource_changes by the value of a field a search key
	// anchors on (see anchorHolders), built per field the first time a key anchors on it.
	anchors   map[anchorField]map[string][]int
	anchorsMu sync.Mutex
	// content is the plan JSON the offsets point into.
	content string
}

type planResourceSpan struct {
	start, end         int
	address, typ, name string
	// deposed is the deposed key of a resource_changes object.
	deposed string
	// change is set for a resource_changes object, unset for a planned_values or prior_state one;
	// planned for a planned_values one.
	change, planned bool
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
	add := func(res gjson.Result, section string) {
		if address := res.Get("address").String(); address != "" && res.Index > 0 {
			// A state lists a deposed object under its deposed_key, a change object under its deposed key.
			deposed := res.Get(deposedField)
			if section != resourceChangesKey {
				deposed = res.Get(stateDeposedField)
			}
			index.spans = append(index.spans, planResourceSpan{
				start: res.Index, end: res.Index + len(res.Raw), address: address,
				typ: res.Get("type").String(), name: res.Get("name").String(), deposed: jsonParser.DeposedKey(deposed.Value()),
				change: section == resourceChangesKey, planned: section == planResourceSections[0],
			})
		}
	}
	for _, section := range planResourceSections {
		root := gjson.Get(content, section)
		if section == resourceChangesKey {
			root.ForEach(func(_, change gjson.Result) bool {
				add(change, section)
				return true
			})
			continue
		}
		forEachStateResource(&root, func(res gjson.Result) { add(res, section) })
	}
	sort.Slice(index.spans, func(i, j int) bool { return index.spans[i].start < index.spans[j].start })
	index.objects = make(map[changeObject]int, len(index.spans))
	index.addresses = make(map[string]int, len(index.spans))
	for i, span := range index.spans {
		// A planned_values or prior_state object at the address is not its change object, whose prior
		// values priorList reads: planned_values precedes resource_changes in a plan, and so does
		// prior_state in a plan with its keys sorted.
		object := changeObject{address: span.address, deposed: span.deposed}
		if _, listed := index.objects[object]; span.change && !listed {
			index.objects[object] = i
			if span.deposed == "" {
				index.addNamed(i)
			}
		}
		if at, listed := index.addresses[span.address]; !listed || valuesRank(&span) < valuesRank(&index.spans[at]) {
			index.addresses[span.address] = i
		}
	}
	return index
}

// addNamed records the current change object at position i of spans under its type and the names
// a rule reports it by.
func (index *PlanResourceIndex) addNamed(i int) {
	if index.named == nil {
		index.named = map[string][]int{}
	}
	span := &index.spans[i]
	types := []string{span.typ}
	if section, _, _ := addressType(span.address); section != span.typ {
		// A data source is also named under its data. type, which names no managed resource.
		types = append(types, section)
	}
	for _, typ := range types {
		for _, name := range slices.Compact([]string{span.name, PlanDocumentKey(span.address)}) {
			index.named[typ+"\x00"+name] = append(index.named[typ+"\x00"+name], i)
		}
	}
}

// reportedChangeObject returns the current change object of type typ a rule reports by name, its
// name or plan document key, provided exactly one has it.
func (index *PlanResourceIndex) reportedChangeObject(typ, name string) (*planResourceSpan, bool) {
	if index == nil || typ == "" || name == "" {
		return nil, false
	}
	named := index.named[typ+"\x00"+name]
	if len(named) != 1 {
		return nil, false
	}
	return &index.spans[named[0]], true
}

// nameConsistent reports whether res, located by its line, can be the resource of type typ a rule
// reports by name: when current change objects of that type have that name, res must be at the
// address of one of them.
func (index *PlanResourceIndex) nameConsistent(typ, name string, res *PlanResource) bool {
	named := index.named[typ+"\x00"+name]
	return len(named) == 0 || slices.ContainsFunc(named, func(i int) bool { return index.spans[i].address == res.Address })
}

// anchorField is a field a search key anchors on: a top-level field of a change object (address,
// deposed), or nested, a field of its prior or planned values (change.before.acl, change.after.acl).
type anchorField struct {
	name   string
	nested bool
}

// anchorHolders returns the positions in spans of the change objects holding value at field, each
// once. The values of a field are read from every change object the first time it is asked for, so
// a plan costs one read of its change objects per field its keys anchor on.
func (index *PlanResourceIndex) anchorHolders(field anchorField, value string) []int {
	index.anchorsMu.Lock()
	defer index.anchorsMu.Unlock()
	values, built := index.anchors[field]
	if !built {
		values = map[string][]int{}
		paths := []string{gjson.Escape(field.name)}
		if field.nested {
			paths = []string{priorValuesPath + "." + paths[0], plannedChangePath + "." + paths[0]}
		}
		for i := range index.spans {
			span := &index.spans[i]
			if !span.change {
				continue
			}
			for _, path := range paths {
				held := gjson.Get(index.content[span.start:span.end], path)
				if held.Exists() && !held.IsObject() && !held.IsArray() {
					if list := values[held.String()]; len(list) == 0 || list[len(list)-1] != i {
						values[held.String()] = append(list, i)
					}
				}
			}
		}
		if index.anchors == nil {
			index.anchors = map[anchorField]map[string][]int{}
		}
		index.anchors[field] = values
	}
	return values[value]
}

// at returns the resource object enclosing line, with its deposed key for a deposed object of
// resource_changes. Its attribute path is what comps holds after the component naming the
// resource, when one does.
func (index *PlanResourceIndex) at(line int, comps []string) (PlanResource, bool) {
	if index == nil || line < 1 || line > len(index.lineStarts) {
		return PlanResource{}, false
	}
	span, ok := index.spanAt(index.lineStarts[line-1])
	if !ok {
		return PlanResource{}, false
	}
	attributePath, prior, native := planNativeAttributePath(comps)
	if !native {
		attributePath = attributePathAfterName(comps, span.name)
	}
	return PlanResource{Address: span.address, Type: span.typ, AttributePath: attributePath, Deposed: span.deposed, Prior: prior}, true
}

// listIndices returns attributePath with, after each segment naming a list of several elements in
// the plan's values of the resource instance at address, the index of the element: the one the
// search key gives after the segment, else the one enclosing line, e.g. ["ingress[1]",
// "from_port"]. ok is false when a list's element is neither given nor enclosing line. A line in
// another object at the address, or in the prior values of its change, is in an element of other
// values, which need not list the elements in the same order: it gives the element equal to it, and
// indexed is nil, with ok set, when no single element is (see valueOffset), or when no line in the object
// tells the element a path continuing below the list goes through.
func (index *PlanResourceIndex) listIndices(address string, line int, attributePath []string) (indexed []string, ok bool) {
	if index == nil {
		return nil, false
	}
	planned, ok := index.spanOf(address)
	if !ok {
		return nil, false
	}
	raw := index.content[planned.start:planned.end]
	offset := -1
	if line >= 1 && line <= len(index.lineStarts) {
		// The plan's line detection does not follow element indices: a search key naming every
		// element by index is placed outside them, if at all, and those indices are enough.
		if span, ok := index.spanAt(index.lineOffset(line)); ok && span.address == address {
			offset = index.lineOffset(line) - span.start
			other := index.content[span.start:span.end]
			if prior := gjson.Get(raw, priorValuesPath); span.start != planned.start || within(&prior, offset) {
				if offset = valueOffset(other, offset, raw, attributePath); offset == unmatched {
					return nil, true
				}
			}
		}
	}
	return elementIndices(raw, offset, attributePath)
}

// valueIndices is listIndices with each element of a list of several elements along attributePath
// given by the search key's index, else by value, the one element whose attribute at the rest of
// attributePath is value. ok is false when value is "" or does not tell an element.
func (index *PlanResourceIndex) valueIndices(address string, attributePath []string, value string) (indexed []string, ok bool) {
	if index == nil || value == "" {
		return nil, false
	}
	planned, ok := index.spanOf(address)
	if !ok {
		return nil, false
	}
	raw := index.content[planned.start:planned.end]
	path := valuesPath(raw)
	ok = false
	for i := 0; i < len(attributePath); i++ {
		path += "." + gjson.Escape(attributePath[i])
		indexed = append(indexed, attributePath[i])
		elements := gjson.Get(raw, path)
		at := givenIndex(&elements, attributePath, i)
		if at >= 0 {
			i++
		} else if len(elements.Array()) > 1 {
			if at = elementHolding(elements.Array(), attributePath[i+1:], value); at == notFound {
				return nil, false
			}
		}
		if at < 0 {
			if len(elements.Array()) == 1 {
				path += firstElementPath
			}
			continue
		}
		if at >= len(elements.Array()) {
			return nil, false
		}
		if len(elements.Array()) > 1 {
			indexed[len(indexed)-1] += "[" + strconv.Itoa(at) + "]"
			ok = true
		}
		path += "." + strconv.Itoa(at)
	}
	return indexed, ok
}

// elementHolding returns the index of the one element of elements whose attribute at path is
// value, notFound when none or several are.
func elementHolding(elements []gjson.Result, path []string, value string) int {
	escaped := make([]string, len(path))
	for i, segment := range path {
		escaped[i] = gjson.Escape(segment)
	}
	at := notFound
	for e := range elements {
		if held := gjson.Get(elements[e].Raw, strings.Join(escaped, ".")); held.Exists() && held.String() == value {
			if at != notFound {
				return notFound
			}
			at = e
		}
	}
	return at
}

// notFound is the index of no element of a list.
const notFound = -1

// trailingAnchorValue returns the value of the anchor a search key's last segment holds
// (ingress.from_port={{22}}), "" for a key without one or anchored on its first segment.
func trailingAnchorValue(searchKey string) string {
	protected, templates := protectTemplates(searchKey)
	segs := detector.SplitSearchKeyDots(protected)
	if len(segs) < 2 {
		return ""
	}
	last := segs[len(segs)-1]
	if eq := strings.Index(last, "="); eq > 0 && strings.Contains(last[eq+1:], "\x00") {
		return restoreTemplates([]string{last[eq+1:]}, templates)[0]
	}
	return ""
}

// valuesRank orders the objects at an address by how well they give its planned values.
func valuesRank(span *planResourceSpan) int {
	switch {
	case span.planned:
		return 0
	case span.change && span.deposed == "":
		return 1
	case span.deposed == "":
		return 2
	}
	return 3
}

// valuesPath returns the path of the planned values in raw, a resource object of the plan.
func valuesPath(raw string) string {
	if gjson.Get(raw, planValuesKey).Exists() {
		return planValuesKey
	}
	return plannedChangePath
}

// within reports whether offset, in the object value was read from, is in value.
func within(value *gjson.Result, offset int) bool {
	return value.Index > 0 && offset >= value.Index && offset < value.Index+len(value.Raw)
}

// unmatched is the offset valueOffset returns for an element of other values no single planned
// element is equal to.
const unmatched = -2

// valueOffset returns the offset in raw, the object holding an address's planned values, of the
// element equal to the one enclosing offset in other, an object at the address (its prior state,
// its deposed object, its change), in each list of several elements along attributePath: -1 when
// offset is in none of other's values, which tells no element, and unmatched when no single
// planned element is equal to it.
func valueOffset(other string, offset int, raw string, attributePath []string) int {
	otherPath := ""
	for _, base := range []string{planValuesKey, priorValuesPath, plannedChangePath} {
		if values := gjson.Get(other, base); within(&values, offset) {
			otherPath = base
		}
	}
	if otherPath == "" {
		return -1
	}
	path, result := valuesPath(raw), -1
	for i := 0; i < len(attributePath); i++ {
		otherPath += "." + gjson.Escape(attributePath[i])
		path += "." + gjson.Escape(attributePath[i])
		otherElements, elements := gjson.Get(other, otherPath).Array(), gjson.Get(raw, path).Array()
		if plannedElements := gjson.Get(raw, path); givenIndex(&plannedElements, attributePath, i) >= 0 {
			// The search key gives the element by its index in the planned values, which the line in
			// other values need not follow: it tells nothing below.
			return result
		}
		if len(otherElements) < 2 && len(elements) < 2 {
			if len(elements) == 1 {
				otherPath, path = otherPath+firstElementPath, path+firstElementPath
			}
			continue
		}
		at := enclosingElement(otherElements, offset)
		if at < 0 {
			return result
		}
		match := equalElement(elements, &otherElements[at])
		if match == unmatched {
			return unmatched
		}
		otherPath, path = otherPath+"."+strconv.Itoa(at), path+"."+strconv.Itoa(match)
		result = elements[match].Index
	}
	return result
}

// compactJSON returns raw without its insignificant space.
func compactJSON(raw string) string {
	var out bytes.Buffer
	if err := json.Compact(&out, []byte(raw)); err != nil {
		return raw
	}
	return out.String()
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

// spanOf returns the object holding the planned values of the resource instance at address (see
// PlanResourceIndex.addresses).
func (index *PlanResourceIndex) spanOf(address string) (planResourceSpan, bool) {
	i, ok := index.addresses[address]
	if !ok {
		return planResourceSpan{}, false
	}
	return index.spans[i], true
}

// plannedValues returns the values the plan document gives the resource instance at address, read
// from the object holding its planned values (see PlanResourceIndex.addresses): those of its
// planned_values object, else its current change's planned ones, none for an object the plan
// deletes, else its prior_state ones, for a data source read during the plan.
func (index *PlanResourceIndex) plannedValues(address string) map[string]interface{} {
	span, ok := index.spanOf(address)
	if !ok {
		return nil
	}
	raw := index.content[span.start:span.end]
	var values map[string]interface{}
	if value := gjson.Get(raw, valuesPath(raw)); value.IsObject() && json.Unmarshal([]byte(value.Raw), &values) == nil {
		return values
	}
	return nil
}

// elementIndices is listIndices inside raw, one resource object of the plan, for the line
// starting at offset in it (negative for no line).
func elementIndices(raw string, offset int, attributePath []string) (indexed []string, found bool) {
	path := valuesPath(raw)
	for i := 0; i < len(attributePath); i++ {
		segment := attributePath[i]
		path += "." + gjson.Escape(segment)
		indexed = append(indexed, segment)
		elements := gjson.Get(raw, path)
		given := givenIndex(&elements, attributePath, i)
		if given >= 0 {
			// An index the search key gives names the element, as the rule read the plan's list:
			// it is consumed.
			i++
		}
		count := len(elements.Array())
		if !elements.IsArray() || count < 2 {
			// A single nested block is a one-element list: its blocks are under its element.
			if elements.IsArray() && count == 1 {
				path += firstElementPath
			}
			continue
		}
		at := given
		if at < 0 {
			at = elementAt(raw, path, count, offset)
		}
		if at < 0 || at >= count {
			// With no line in the object telling the element a path continuing below the list goes
			// through, the key does not name the list, and no block is known.
			return nil, given < 0 && offset < 0 && i+1 < len(attributePath)
		}
		indexed[len(indexed)-1] += "[" + strconv.Itoa(at) + "]"
		path += "." + strconv.Itoa(at)
		found = true
	}
	return indexed, found
}

// givenIndex returns the index a search key's path gives the list elements at position i of
// attributePath, the segment following it, -1 when it gives none.
func givenIndex(elements *gjson.Result, attributePath []string, i int) int {
	if !elements.IsArray() || i+1 >= len(attributePath) {
		return -1
	}
	given, err := strconv.Atoi(attributePath[i+1])
	if err != nil {
		return -1
	}
	return given
}

// enclosingElement returns the index of the element of elements, read from one object, enclosing
// offset in that object, -1 when none does.
func enclosingElement(elements []gjson.Result, offset int) int {
	for e := range elements {
		if within(&elements[e], offset) {
			return e
		}
	}
	return -1
}

// equalElement returns the index of the one element of elements equal to element, unmatched when
// none or several are.
func equalElement(elements []gjson.Result, element *gjson.Result) int {
	match, want := unmatched, compactJSON(element.Raw)
	for e := range elements {
		if compactJSON(elements[e].Raw) == want {
			if match != unmatched {
				return unmatched
			}
			match = e
		}
	}
	return match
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
// attribute path below the resource object's values. prior is set for a path below a change
// object's prior values (change.before). ok is false for any other search key.
func planNativeAttributePath(comps []string) (attributePath []string, prior, ok bool) {
	if len(comps) == 0 {
		return nil, false, false
	}
	switch comps[0] {
	case resourceChangesKey:
		for i := 1; i+1 < len(comps); i++ {
			if comps[i] == changeField && (comps[i+1] == "after" || comps[i+1] == priorChangeField) {
				return comps[i+2:], comps[i+1] == priorChangeField, true
			}
		}
	case "planned_values", "prior_state":
		for i := 1; i < len(comps); i++ {
			if comps[i] == planValuesKey && i > 1 && comps[i-2] == "resources" {
				return comps[i+1:], false, true
			}
		}
	}
	return nil, false, false
}

// changeObject identifies a resource_changes object as Terraform does: the address of its resource
// and its deposed key, "" for the resource's current object (see jsonParser.DeposedKey).
type changeObject struct {
	address, deposed string
}

// planChanges holds the change objects of a plan and their changes. Build it once per plan with
// newPlanChanges.
type planChanges struct {
	// objects are the change objects in resource_changes order.
	objects []changeObject
	// changes are the changes by change object; of an object listed twice, the last one with a known
	// action, as the plan metadata keeps it.
	changes map[changeObject]objectChange
	// deposedAt holds the addresses of the resources with a deposed object.
	deposedAt map[string]struct{}
}

// objectChange is the change of a change object: its normalized action, "" when unknown, and
// whether it also imports the object into the state.
type objectChange struct {
	action    string
	importing bool
}

// newPlanChanges reads the change objects of the plan JSON content, without their values.
func newPlanChanges(content []byte) *planChanges {
	changes, _ := jsonParser.ReadPlanChanges(content)
	c := &planChanges{
		objects: make([]changeObject, len(changes)), changes: make(map[changeObject]objectChange, len(changes)),
		deposedAt: map[string]struct{}{},
	}
	for i, change := range changes {
		object := changeObject{address: change.Address, deposed: change.Deposed}
		c.objects[i] = object
		if change.Deposed != "" {
			c.deposedAt[change.Address] = struct{}{}
		}
		if _, listed := c.changes[object]; !listed || change.Action != "" {
			c.changes[object] = objectChange{action: change.Action, importing: change.Importing}
		}
	}
	return c
}

// change returns the change of the change object of the resource instance at address with the
// deposed key deposed, zero when the plan does not say.
func (c *planChanges) change(address, deposed string) objectChange {
	return c.changes[changeObject{address: address, deposed: deposed}]
}

// hasDeposed reports whether the resource at address has a deposed object.
func (c *planChanges) hasDeposed(address string) bool {
	_, deposed := c.deposedAt[address]
	return deposed
}

// at returns the change object at position i of resource_changes.
func (c *planChanges) at(i int) (changeObject, bool) {
	if i < 0 || i >= len(c.objects) {
		return changeObject{}, false
	}
	return c.objects[i], true
}

// planResourceOfChange returns the plan resource of the change object at position i of
// resource_changes, which comps, the components of a search key written against the plan's change
// list, are on: its type is the one index gives the object, built only when the plan has one. ok is
// false when the plan has no such object.
func planResourceOfChange(changes *planChanges, index func() *PlanResourceIndex, i int, comps []string) (PlanResource, bool) {
	object, ok := changes.at(i)
	if !ok {
		return PlanResource{}, false
	}
	plan := index()
	if plan == nil {
		return PlanResource{}, false
	}
	at, ok := plan.objects[object]
	if !ok {
		return PlanResource{}, false
	}
	attributePath, prior, _ := planNativeAttributePath(comps)
	return PlanResource{
		Address: object.address, Type: plan.spans[at].typ, AttributePath: attributePath, Deposed: object.deposed, Prior: prior,
	}, true
}

// resourceChangesPosition returns the position in resource_changes of the object search key
// components written against the plan's change list (resource_changes[1].change.before.acl) are
// on. ok is false for any other search key.
func resourceChangesPosition(comps []string) (int, bool) {
	if len(comps) < 2 || comps[0] != resourceChangesKey {
		return 0, false
	}
	i, err := strconv.Atoi(comps[1])
	return i, err == nil
}

// planLineDetection returns a function detecting, once, the line of the finding with search key
// searchKey in the plan file.
func planLineDetection(
	ctx context.Context, file *model.FileMetadata, searchKey string, d *detector.DetectLine,
) func() model.VulnerabilityLines {
	var lines *model.VulnerabilityLines
	return func() model.VulnerabilityLines {
		if lines == nil {
			detected := d.DetectLine(ctx, file, searchKey)
			lines = &detected
		}
		return *lines
	}
}

// reportedResource is the resource a rule reports a finding on: its type and name.
type reportedResource struct {
	typ, name string
}

// anchoredChangeObject returns the plan resource of the change object a search key anchored on a
// field, field={{value}}, selects: the one object of resource_changes holding value at the field.
// A key continuing into the object's change (deposed={{00000001}}.change.before.acl) anchors on a
// top-level field of the object; any other key (acl={{public-read-write}}) on a field of its prior
// or planned values, so an anchor on an ordinary attribute (address={{...}}.acl) never selects the
// object whose own address is the value. The one object holding the value is selected when it is of
// the reported type and mode, and with no change when it is a data source of the bare type and name
// reported. Of several objects holding the value, the one of the resource reported is, when it is
// the only one: ambiguous is set when none or several are, so the finding's change is not known.
// The line is never detected: the text matcher, which reads the plan from its start, can land in
// another object (a copy in the prior state, or past the object in a plan with sorted keys). line is
// the plan line to report the finding at instead, the line of the key's path in the object, else the
// object's first line. The attribute path is the one the key gives below the object's change, or,
// below the values holding the anchored field, the key's path after the anchor, else that field. ok
// is false for any other key, located otherwise.
func anchoredChangeObject(searchKey string, reported reportedResource, index func() *PlanResourceIndex) (
	res PlanResource, line int, ok, ambiguous bool,
) {
	field, value, rest, ok := planSearchKeyAnchor(searchKey)
	if !ok {
		return PlanResource{}, 0, false, false
	}
	plan := index()
	onChange := len(rest) > 0 && rest[0] == changeField
	holders := plan.anchorHolders(anchorField{name: field, nested: !onChange}, value)
	several := len(holders) > 1
	if several {
		// The reported resource tells the holder, of its type and mode; never an object that does not hold
		// the value.
		holders = slices.DeleteFunc(slices.Clone(holders), func(i int) bool {
			return !plan.spans[i].reports(reported) || !plan.spans[i].ofReportedType(reported)
		})
	}
	if len(holders) != 1 {
		return PlanResource{}, 0, false, several
	}
	span := &plan.spans[holders[0]]
	bareData := !several && span.dataOfBareType(reported)
	if !several && !span.ofReportedType(reported) && !bareData {
		// The only holder is of another type, or a managed resource where the rule reports a data
		// source, or a data source of another name where it reports a managed resource: the finding
		// is on the resource reported.
		return PlanResource{}, 0, false, false
	}
	res = plan.holderResource(span, field, value, rest)
	// The only holder is a data source named like the managed resource the rule reports: the rule may
	// report the data source under its bare type, as it names managed resources. Neither the holder nor
	// the managed resource of the name is known to be the finding's object: the finding stays on the
	// holder, its line, with no change.
	res.unknownChange = bareData
	path := rest
	if !onChange {
		side := plannedChangePath
		if res.Prior {
			side = priorValuesPath
		}
		path = append(strings.Split(side, "."), res.AttributePath...)
	}
	return res, plan.pathLine(span, path), true, false
}

// reports reports whether span, a change object, is of the resource reported: of its type, data
// sources' included, and named by it (see PlanResourceIndex.addNamed).
func (span *planResourceSpan) reports(reported reportedResource) bool {
	return span.typ == strings.TrimPrefix(reported.typ, tfaddress.DataPrefix) &&
		(span.name == reported.name || PlanDocumentKey(span.address) == reported.name)
}

// ofReportedType reports whether span, a change object, can be of the resource reported, by type and
// mode alone: names can be values, types cannot. A reported type without a data. prefix is a
// managed resource's. A rule reporting no type tells nothing.
func (span *planResourceSpan) ofReportedType(reported reportedResource) bool {
	if reported.typ == "" {
		return true
	}
	section, _, _ := addressType(span.address)
	data := section == tfaddress.DataPrefix+span.typ
	reportsData := strings.HasPrefix(reported.typ, tfaddress.DataPrefix)
	return data == reportsData && span.typ == strings.TrimPrefix(reported.typ, tfaddress.DataPrefix)
}

// dataOfBareType reports whether span, a change object, is a data source of the type and name of the
// resource reported, its type reported without a data. prefix, as a managed resource's is: the
// managed resource and the data source of that type and name are both the resource reported.
func (span *planResourceSpan) dataOfBareType(reported reportedResource) bool {
	section, _, _ := addressType(span.address)
	return reported.typ == span.typ && section == tfaddress.DataPrefix+span.typ && span.reports(reported)
}

// holderResource returns the plan resource of a finding on span, a change object holding value at
// the field a search key anchors on, rest the key's path after the anchor.
func (index *PlanResourceIndex) holderResource(span *planResourceSpan, field, value string, rest []string) PlanResource {
	res := PlanResource{Address: span.address, Type: span.typ, Deposed: span.deposed}
	if len(rest) > 0 && rest[0] == changeField {
		res.AttributePath, res.Prior, _ = planNativeAttributePath(append([]string{resourceChangesKey}, rest...))
		return res
	}
	// The anchor selects the object; the key's path after it names the attribute reported, below the
	// values holding the field (bucket={{logs}}.tags.Name is on tags.Name), else the anchored field
	// itself. The values are the object's planned ones when they hold the value.
	res.AttributePath = rest
	if len(rest) == 0 {
		res.AttributePath = []string{field}
	}
	res.Prior = gjson.Get(index.content[span.start:span.end], plannedChangePath+"."+gjson.Escape(field)).String() != value
	return res
}

// attributeLineOf returns the plan line to report a finding on res at, so that it does not depend
// on where the text matcher lands, which can be another object sharing the attribute the key
// names, or another attribute of the object: the line of res's attribute in the object holding its
// values (its planned values, else its change's planned then prior values; its change first for a
// key reading it, and its prior values first for a finding on them). ok is false when res names
// no attribute, or no object holds it.
func (index *PlanResourceIndex) attributeLineOf(res *PlanResource) (int, bool) {
	if index == nil {
		return 0, false
	}
	return index.valuesLine(index.objectSpans(res), res)
}

// objectLine returns the plan line to report a finding on res at, detected at line, when
// attributeLineOf gives none: line when it is in an object of the change object res is on (at its
// address, with its deposed key), else that object's first line. A line not detected (-1) stays one.
func (index *PlanResourceIndex) objectLine(line int, res *PlanResource) int {
	if index == nil || line < 1 || line > len(index.lineStarts) {
		return line
	}
	if span, ok := index.spanAt(index.lineOffset(line)); ok && span.address == res.Address && span.deposed == res.Deposed {
		return line
	}
	if spans := index.objectSpans(res); len(spans) > 0 {
		return index.lineOf(spans[0].start)
	}
	return line
}

// objectSpans returns the objects of the change object res is on holding its values, in the order
// attributeLineOf reads them: its planned values, then its change, first for a key reading it, then
// its prior_state object, for a finding on its prior values the plan has no other object for.
func (index *PlanResourceIndex) objectSpans(res *PlanResource) []planResourceSpan {
	var spans []planResourceSpan
	planned, ok := index.spanOf(res.Address)
	if ok && res.Deposed == "" && !res.Prior {
		spans = append(spans, planned)
	}
	if at, listed := index.objects[changeObject{address: res.Address, deposed: res.Deposed}]; listed {
		if res.readsChange {
			return append([]planResourceSpan{index.spans[at]}, spans...)
		}
		spans = append(spans, index.spans[at])
	}
	if ok && res.Deposed == "" && res.Prior && !planned.planned && !planned.change {
		// Only prior_state holds the object, as it does a data source read during the plan: its
		// values are the prior ones.
		spans = append(spans, planned)
	}
	return spans
}

// valuesLine returns the plan line of res's attribute in the first of spans holding it, among its
// planned values, then its prior ones, the other way for a finding on its prior values.
func (index *PlanResourceIndex) valuesLine(spans []planResourceSpan, res *PlanResource) (int, bool) {
	if len(res.AttributePath) == 0 {
		return 0, false
	}
	for _, span := range spans {
		bases := []string{valuesPath(index.content[span.start:span.end]), priorValuesPath}
		if res.Prior {
			bases[0], bases[1] = bases[1], bases[0]
		}
		for _, base := range bases {
			if line, ok := index.attributeLine(&span, append(strings.Split(base, "."), res.AttributePath...)); ok {
				return line, true
			}
		}
	}
	return 0, false
}

// attributeLine returns the plan line of the value the components path lead to in the resource
// object span. ok is false when the object holds no such value.
func (index *PlanResourceIndex) attributeLine(span *planResourceSpan, path []string) (line int, ok bool) {
	escaped := make([]string, len(path))
	for i, component := range path {
		escaped[i] = gjson.Escape(component)
	}
	value := gjson.Get(index.content[span.start:span.end], strings.Join(escaped, "."))
	if len(path) == 0 || value.Index <= 0 {
		return 0, false
	}
	return index.lineOf(span.start + value.Index), true
}

// pathLine returns the plan line of the value the components path lead to in the resource object
// span, its first line when the object holds no such value.
func (index *PlanResourceIndex) pathLine(span *planResourceSpan, path []string) int {
	if line, ok := index.attributeLine(span, path); ok {
		return line
	}
	return index.lineOf(span.start)
}

// lineOf returns the plan line holding offset.
func (index *PlanResourceIndex) lineOf(offset int) int {
	return sort.Search(len(index.lineStarts), func(i int) bool { return index.lineStarts[i] > offset })
}

// lineOffset returns the offset of the first character of line other than its indentation, so the
// first line of an object, indented, is in the object.
func (index *PlanResourceIndex) lineOffset(line int) int {
	offset := index.lineStarts[line-1]
	for offset < len(index.content) && (index.content[offset] == ' ' || index.content[offset] == '\t') {
		offset++
	}
	return offset
}

// planSearchKeyAnchor splits a search key starting with a value anchor, field={{value}}, as the plan
// line detector reads it (see detector.LineInfoSections), into the anchor's field and value and the
// components of the path following it. ok is false for a key without one.
func planSearchKeyAnchor(searchKey string) (field, value string, rest []string, ok bool) {
	protected, templates := protectTemplates(searchKey)
	segs := detector.SplitSearchKeyDots(protected)
	if len(segs) == 0 {
		return "", "", nil, false
	}
	eq := strings.Index(segs[0], "=")
	if eq <= 0 || !strings.Contains(segs[0][eq+1:], "\x00") {
		return "", "", nil, false
	}
	value = restoreTemplates([]string{segs[0][eq+1:]}, templates)[0]
	if value == "" {
		return "", "", nil, false
	}
	rest = restoreTemplates(detector.SearchKeyPath(strings.Join(segs[1:], ".")), templates)
	return segs[0][:eq], value, rest, true
}

// anchoredObject returns the plan resource of the change object a search key anchored on a field
// selects. An address anchor continuing into the object's change
// (address={{module.logs.aws_s3_bucket.this}}.change.after.acl) is on the current object at the
// address whenever the plan has one (see anchoredCurrentObject): a deposed object shares its
// address, and is selected by its deposed key or its position. Otherwise the one change object
// holding the anchor's value is (see anchoredChangeObject); for an address anchor, only at an
// address with a deposed object: the plan is not indexed for another. ok is false for any other
// key. line is the plan line to report a finding on a change object an anchor selects at, 0 for
// the current object of an address (see anchoredChangeObject).
func anchoredObject(
	doc map[string]interface{}, searchKey string, reported reportedResource, index func() *PlanResourceIndex,
	changes func() *planChanges,
) (res PlanResource, line int, ok, ambiguous bool) {
	field, value, rest, anchored := planSearchKeyAnchor(searchKey)
	if !anchored {
		return PlanResource{}, 0, false, false
	}
	if field == addressField && len(rest) > 0 && rest[0] == changeField {
		if res, ok := anchoredCurrentObject(doc, changes, value, rest); ok {
			return res, 0, true, false
		}
		if !changes().hasDeposed(value) {
			return PlanResource{}, 0, false, false
		}
	}
	return anchoredChangeObject(searchKey, reported, index)
}

// anchoredCurrentObject returns the plan resource of the current object at address, the value of a
// search key's address anchor, with rest the components of the key following the anchor, into the
// object's change. The plan has a current object at address when its metadata or its change
// objects list one there. Its attribute path is the one the key gives below the object's change.
// ok is false for an address the plan has no current object at.
func anchoredCurrentObject(doc map[string]interface{}, changes func() *planChanges, address string, rest []string) (PlanResource, bool) {
	section, typ, ok := addressType(address)
	if !ok {
		return PlanResource{}, false
	}
	if planMetaAddress(doc, section, PlanDocumentKey(address)) != address {
		if _, listed := changes().changes[changeObject{address: address}]; !listed {
			return PlanResource{}, false
		}
	}
	attributePath, prior, _ := planNativeAttributePath(append([]string{resourceChangesKey}, rest...))
	return PlanResource{Address: address, Type: typ, AttributePath: attributePath, Prior: prior}, true
}

// addressType returns the resource type of the resource instance at address and its metadata
// section: the type, prefixed with "data." for a data source. ok is false for a string that is not
// a resource instance address.
func addressType(address string) (section, typ string, ok bool) {
	segs := detector.SplitSearchKeyDots(address)
	modules := 0
	for modules+2 < len(segs) && segs[modules] == moduleKeyword {
		modules += 2
	}
	switch segs = segs[modules:]; {
	case len(segs) == 2 && segs[0] != dataKeyword && segs[0] != moduleKeyword:
		return segs[0], segs[0], true
	case len(segs) == 3 && segs[0] == dataKeyword:
		return tfaddress.DataPrefix + segs[1], segs[1], true
	}
	return "", "", false
}

// planContent returns the plan JSON of file.
func planContent(file *model.FileMetadata) string {
	if file.OriginalData != "" {
		return file.OriginalData
	}
	return strings.Join(file.Lines(), "\n")
}

// planLineAt returns the lines of a finding with search key searchKey in the plan file reported at
// line, a line of the object the finding is on, without detecting them.
func planLineAt(file *model.FileMetadata, line, outputLines int, searchKey string) func() model.VulnerabilityLines {
	return func() model.VulnerabilityLines {
		lines := model.VulnerabilityLines{ResolvedFile: file.FilePath}
		relocate(file, &lines, line, outputLines, searchKey)
		return lines
	}
}

// relocate reports lines, the lines in the plan file of a finding with search key searchKey, at line
// instead, with the columns line detection gives the key on that line (see detector.DetectedColumns).
func relocate(file *model.FileMetadata, lines *model.VulnerabilityLines, line, outputLines int, searchKey string) {
	lines.Line = line
	lines.VulnLines = detector.GetAdjacentVulnLines(line-1, outputLines, file.Lines())
	start, end := detector.DetectedColumns(file, searchKey, line)
	lines.VulnerablilityLocation = model.ResourceLocation{
		Start: model.ResourceLine{Line: line, Col: start}, End: model.ResourceLine{Line: line, Col: end},
	}
}

// priorList reports whether attributePath goes through a list of several elements of the prior
// values (change.before) of the change object object.
func (index *PlanResourceIndex) priorList(object changeObject, attributePath []string) bool {
	if index == nil {
		return false
	}
	at, ok := index.objects[object]
	if !ok {
		return false
	}
	raw := index.content[index.spans[at].start:index.spans[at].end]
	path := priorValuesPath
	for _, segment := range attributePath {
		path += "." + gjson.Escape(segment)
		elements := gjson.Get(raw, path)
		if !elements.IsArray() {
			continue
		}
		count := len(elements.Array())
		if count > 1 {
			return true
		}
		if count == 1 {
			// A single nested block is a one-element list: its blocks are under its element.
			path += firstElementPath
		}
	}
	return false
}

// readsChange reports whether a search key reads a change object's change: one written against
// the plan's change list, or anchored on a change object with its path into the change.
func readsChange(searchKey string) bool {
	if _, _, native := planNativeAttributePath(planSearchKeyComponents(searchKey)); native {
		return planSearchKeyComponents(searchKey)[0] == resourceChangesKey
	}
	_, _, rest, anchored := planSearchKeyAnchor(searchKey)
	return anchored && len(rest) > 0 && rest[0] == changeField
}
