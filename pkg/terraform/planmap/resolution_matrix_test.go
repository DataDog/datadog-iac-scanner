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
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/detector"
	"github.com/DataDog/datadog-iac-scanner/pkg/detector/terraform"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	jsonParser "github.com/DataDog/datadog-iac-scanner/pkg/parser/json"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
	"github.com/stretchr/testify/require"
)

// orderedObject is a JSON object keeping the order of its fields, so a plan can be reordered and
// written back without sorting its keys.
type orderedObject []orderedField

type orderedField struct {
	key   string
	value any
}

func (o orderedObject) get(key string) any {
	for _, f := range o {
		if f.key == key {
			return f.value
		}
	}
	return nil
}

func (o orderedObject) set(key string, value any) {
	for i := range o {
		if o[i].key == key {
			o[i].value = value
		}
	}
}

// decodeOrdered decodes JSON into orderedObject, []any and scalar tokens.
func decodeOrdered(t testing.TB, data []byte) any {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var read func() any
	read = func() any {
		tok, err := dec.Token()
		require.NoError(t, err)
		switch tok {
		case json.Delim('{'):
			obj := orderedObject{}
			for dec.More() {
				key, err := dec.Token()
				require.NoError(t, err)
				obj = append(obj, orderedField{key: key.(string), value: read()})
			}
			_, err = dec.Token()
			require.NoError(t, err)
			return obj
		case json.Delim('['):
			arr := []any{}
			for dec.More() {
				arr = append(arr, read())
			}
			_, err = dec.Token()
			require.NoError(t, err)
			return arr
		}
		return tok
	}
	return read()
}

// encodeOrdered writes v compact, its keys sorted when sortKeys is set.
func encodeOrdered(buf *bytes.Buffer, v any, sortKeys bool) {
	switch node := v.(type) {
	case orderedObject:
		if sortKeys {
			node = slices.Clone(node)
			slices.SortStableFunc(node, func(a, b orderedField) int { return strings.Compare(a.key, b.key) })
		}
		buf.WriteByte('{')
		for i, f := range node {
			if i > 0 {
				buf.WriteByte(',')
			}
			key, _ := json.Marshal(f.key)
			buf.Write(key)
			buf.WriteByte(':')
			encodeOrdered(buf, f.value, sortKeys)
		}
		buf.WriteByte('}')
	case []any:
		buf.WriteByte('[')
		for i, e := range node {
			if i > 0 {
				buf.WriteByte(',')
			}
			encodeOrdered(buf, e, sortKeys)
		}
		buf.WriteByte(']')
	default:
		scalar, _ := json.Marshal(node)
		buf.Write(scalar)
	}
}

// changeObjectOf returns the change object a resource_changes entry is.
func changeObjectOf(entry any) changeObject {
	obj, _ := entry.(orderedObject)
	address, _ := obj.get(addressField).(string)
	deposed, _ := obj.get(deposedField).(string)
	return changeObject{address: address, deposed: deposed}
}

// sortChanges stably sorts the plan's resource_changes by rank.
func sortChanges(plan orderedObject, rank func(changeObject) int) {
	changes, _ := plan.get(resourceChangesKey).([]any)
	slices.SortStableFunc(changes, func(a, b any) int { return rank(changeObjectOf(a)) - rank(changeObjectOf(b)) })
}

// deposedOrder moves each deposed object before (first) or after the current object at its address.
func deposedOrder(first bool) func(orderedObject) {
	return func(plan orderedObject) {
		changes, _ := plan.get(resourceChangesKey).([]any)
		group := map[string]int{}
		for i, c := range changes {
			if _, seen := group[changeObjectOf(c).address]; !seen {
				group[changeObjectOf(c).address] = i
			}
		}
		sortChanges(plan, func(c changeObject) int {
			if (c.deposed != "") == first {
				return 2 * group[c.address]
			}
			return 2*group[c.address] + 1
		})
	}
}

// planReorders reorder a plan as another serializer, or another Terraform run, may: none of them
// changes what the plan says.
var planReorders = []struct {
	name  string
	apply func(orderedObject)
	// priorState is set to give a plan without prior_state one first (see withPriorState).
	priorState bool
}{
	{"as written", func(orderedObject) {}, false},
	{"deposed first", deposedOrder(true), false},
	{"deposed last", deposedOrder(false), false},
	{"modules first", func(plan orderedObject) {
		sortChanges(plan, func(c changeObject) int {
			if strings.HasPrefix(c.address, moduleKeyword+".") {
				return 0
			}
			return 1
		})
	}, false},
	{"with prior_state", func(orderedObject) {}, true},
	{"prior_state first", priorStateFirst, true},
	{"prior lists reversed", func(plan orderedObject) {
		reverse := func(values any) {
			for _, f := range orderedValues(values) {
				if list, ok := f.value.([]any); ok {
					slices.Reverse(list)
				}
			}
		}
		for _, c := range plan.get(resourceChangesKey).([]any) {
			reverse(orderedValues(c.(orderedObject).get(changeField)).get(priorChangeField))
		}
		if state := orderedValues(orderedValues(orderedValues(plan.get("prior_state")).get(planValuesKey)).get("root_module")); state != nil {
			for _, r := range state.get("resources").([]any) {
				reverse(r.(orderedObject).get(planValuesKey))
			}
		}
	}, true},
}

func orderedValues(v any) orderedObject {
	obj, _ := v.(orderedObject)
	return obj
}

// planSerializations write a plan as a scan may read it; the scan pretty-prints it before line
// detection (see scanPlanFile).
var planSerializations = []struct {
	name     string
	sortKeys bool
}{{"compact", false}, {"indented", false}, {"sorted keys", true}}

// planVariant is a plan fixture reordered and serialized.
type planVariant struct {
	name string
	raw  []byte
	// changes are the plan's change objects, in resource_changes order.
	changes []changeObject
}

// position returns the position of object in the variant's resource_changes.
func (v *planVariant) position(object changeObject) int {
	return slices.Index(v.changes, object)
}

// planVariants returns the variants of plan, mutate applied to each first, if set.
func planVariants(t *testing.T, plan string, mutate func(orderedObject)) []planVariant {
	t.Helper()
	var variants []planVariant
	for _, reorder := range planReorders {
		root := decodeOrdered(t, []byte(plan)).(orderedObject)
		if mutate != nil {
			mutate(root)
		}
		if reorder.priorState {
			root = withPriorState(root)
		}
		reorder.apply(root)
		var changes []changeObject
		for _, c := range root.get(resourceChangesKey).([]any) {
			changes = append(changes, changeObjectOf(c))
		}
		for _, serialization := range planSerializations {
			var buf bytes.Buffer
			encodeOrdered(&buf, root, serialization.sortKeys)
			if serialization.name == "indented" {
				var indented bytes.Buffer
				require.NoError(t, json.Indent(&indented, buf.Bytes(), "", "  "))
				buf = indented
			}
			variants = append(variants, planVariant{name: reorder.name + ", " + serialization.name, raw: buf.Bytes(), changes: changes})
		}
	}
	return variants
}

// scanPlanFile returns the plan file the scan reads from raw: its content pretty-printed, its
// line info loaded lazily from that content, by section.
func scanPlanFile(t testing.TB, path string, raw []byte) *model.FileMetadata {
	t.Helper()
	p := &jsonParser.Parser{}
	content, err := p.StringifyContent(raw)
	require.NoError(t, err)
	file := &model.FileMetadata{FilePath: path, Kind: model.KindTerraformPlan, OriginalData: content}
	file.SetLineInfoLoader(func(context.Context, *model.FileMetadata) (map[string]interface{}, error) {
		docs, ok := p.ParseLineInfo([]byte(content), path)
		require.True(t, ok)
		return docs[0], nil
	})
	file.SetLineInfoSectionLoader(func(_ context.Context, f *model.FileMetadata, name string) (interface{}, bool) {
		return p.ParseLineInfoSection([]byte(f.OriginalData), path, name)
	})
	return file
}

// matrixObject is a change object of a fixture: its address and deposed key, the name a rule
// reports it by, and its action.
type matrixObject struct {
	address, deposed, name, action string
}

// matrixCase is a finding of one key shape on a fixture. key holds %d for the position of the
// change object at, when set. want is the change object the finding is on; line is its HCL line,
// 0 for a finding detected in the plan file, in the fixture's HCL file unless file names another;
// ignored whether it is under its own block's ignore comment. planLine, when set, is the plan line
// of a finding detected in the plan file, as planLocation describes it. typ is the resource type the
// rule reports, aws_s3_bucket when unset.
type matrixCase struct {
	shape, key, name, typ, planLine, file string
	at                                    *changeObject
	mutate                                func(orderedObject)
	want                                  matrixObject
	line                                  int
	ignored                               bool
}

// matrixResult is what a finding of a variant reports, its plan line as the object enclosing it and
// the line's text, which do not depend on the serialization.
type matrixResult struct {
	address, deposed, action string
	importing                bool
	file, line               string
	suppressed               bool
}

// planLocation describes a line of a plan file by the resource object enclosing it and its text.
func planLocation(file *model.FileMetadata, line int) (location string, object changeObject, inObject bool) {
	lines := file.Lines()
	if line < 1 || line > len(lines) {
		return fmt.Sprint("line ", line), changeObject{}, line == -1
	}
	index := NewPlanResourceIndex(lines)
	text := strings.TrimSuffix(strings.TrimSpace(lines[line-1]), ",")
	span, ok := index.spanAt(index.lineOffset(line))
	if !ok {
		return "outside: " + text, changeObject{}, false
	}
	return fmt.Sprintf("%s %q change=%v: %s", span.address, span.deposed, span.change, text),
		changeObject{address: span.address, deposed: span.deposed}, true
}

// matrixFixture is a plan fixture and the HCL it is mapped to, if any: hcl at hclPath, the file its
// findings are mapped to unless a case says otherwise, and the files of otherHCL by path.
type matrixFixture struct {
	plan, hclPath, hcl string
	otherHCL           map[string]string
	cases              []matrixCase
}

// runMatrix checks the invariants of each case of fixture over the variants of its plan:
// (a) the finding is on the change object want, with its action; (b) a finding mapped to HCL is
// under an ignore comment only when it is its own block's, and on its own line; (c) every variant
// reports what the plan as written, indented, reports; and a finding reported in the plan file is
// reported on a line of the object it is on.
func runMatrix(t *testing.T, fixture *matrixFixture) {
	t.Parallel()
	ctx := context.Background()
	planPath := filepath.FromSlash("/repo/plan.json")
	defaultVariants := planVariants(t, fixture.plan, nil)
	for _, tc := range fixture.cases {
		t.Run(tc.shape+": "+strings.ReplaceAll(tc.key, "%d", "i")+" ("+tc.want.address+" "+tc.want.deposed+")", func(t *testing.T) {
			t.Parallel()
			d := detector.NewDetectLine(3).Add(&terraform.DetectKindLine{}, model.KindTerraform)
			variants := defaultVariants
			if tc.mutate != nil {
				variants = planVariants(t, fixture.plan, tc.mutate)
			}
			var base *matrixResult
			for _, variant := range variants {
				key := tc.key
				if tc.at != nil {
					key = fmt.Sprintf(tc.key, variant.position(*tc.at))
				}
				reg := newTestRegistry()
				var fsys vfs.FS
				if fixture.hcl != "" {
					_, _, _, _, err := parserFor(reg).Parse(ctx, []byte(fixture.hcl), fixture.hclPath, 1)
					require.NoError(t, err)
					files := map[string][]byte{fixture.hclPath: []byte(fixture.hcl)}
					for path, content := range fixture.otherHCL {
						_, _, _, _, err := parserFor(reg).Parse(ctx, []byte(content), path, 1)
						require.NoError(t, err)
						files[path] = []byte(content)
					}
					fsys = vfs.NewMemFS(files)
				}
				mapper := reg.mapping(fsys, d).mapper
				file := scanPlanFile(t, planPath, variant.raw)
				sections := append(detector.LineInfoSections(file.Kind, key), mapper.LineInfoSections(file)...)
				var res PlanResource
				var lines model.VulnerabilityLines
				require.NoError(t, file.UseLineInfoDocumentSections(ctx, sections, func(map[string]interface{}) error {
					var located, ok bool
					typ := tc.typ
					switch {
					case strings.HasPrefix(tc.want.address, "aws_security_group"):
						typ = "aws_security_group"
					case typ == "":
						typ = "aws_s3_bucket"
					}
					res, _, located = locatePlanResource(file, key, typ, tc.name, planLineDetection(ctx, file, key, d), nil, nil)
					lines, ok = mapper.Locate(ctx, file, "terraform", key, typ, tc.name, d)
					require.True(t, located && ok, "%s: %s is located", variant.name, key)
					return nil
				}))
				require.NotNil(t, lines.TFPlanResource, variant.name)
				got := matrixResult{
					address: res.Address, deposed: res.Deposed,
					action: lines.TFPlanResource.PlanAction, importing: lines.TFPlanResource.PlanImporting,
					file: lines.ResolvedFile, suppressed: lines.ReportedComments != nil && slices.Contains(lines.ReportedComments.IgnoreLines, lines.Line),
				}
				// (a)
				require.Equal(t, tc.want.address, lines.TFPlanResource.Address, "%s: %s", variant.name, key)
				require.Equal(t, [3]string{tc.want.address, tc.want.deposed, tc.want.action}, [3]string{got.address, got.deposed, got.action},
					"%s: %s", variant.name, key)
				if lines.ResolvedFile == planPath {
					location, object, inObject := planLocation(file, lines.Line)
					got.line = location
					// -1: the plan holds no line for the key, as for an attribute its object lacks.
					require.True(t, inObject && (lines.Line == -1 || object == changeObject{address: res.Address, deposed: res.Deposed}),
						"%s: %s is reported on a line of its object, not %s", variant.name, key, location)
					if tc.planLine != "" {
						require.Equal(t, tc.planLine, location, "%s: %s", variant.name, key)
					}
				} else {
					// (b)
					got.line = fmt.Sprint(lines.Line)
					wantFile := fixture.hclPath
					if tc.file != "" {
						wantFile = tc.file
					}
					require.Equal(t, wantFile, lines.ResolvedFile, "%s: %s", variant.name, key)
					require.Equal(t, tc.line, lines.Line, "%s: %s", variant.name, key)
					require.Equal(t, tc.ignored, got.suppressed, "%s: %s", variant.name, key)
				}
				// (c)
				if base == nil {
					base = &got
					continue
				}
				require.Equal(t, *base, got, "%s: %s reports what the plan as written does", variant.name, key)
			}
		})
	}
}

// changeObjectsObjects are the change objects of changeObjectsPlan.
var changeObjectsObjects = []matrixObject{
	{"aws_s3_bucket.kept", "", "kept", "update"},
	{"aws_s3_bucket.kept", "00000002", "kept", "delete"},
	{"aws_s3_bucket.gone", "00000001", "gone", "update"},
	{"aws_s3_bucket.gone", "", "gone", "delete"},
	{"aws_s3_bucket.forgotten", "", "forgotten", "forget"},
	{"aws_s3_bucket.this", "", "this", "no_op"},
	{"module.logs.aws_s3_bucket.this", "00000003", "this", "update"},
	{"module.logs.aws_s3_bucket.this", "", "this", "delete"},
	{"module.audit.aws_s3_bucket.this", "", "this", "update"},
}

// planDocumentKeys are the keys of the objects with planned values in the plan document.
var planDocumentKeys = map[string]string{
	"aws_s3_bucket.kept": "kept", "aws_s3_bucket.this": "this", "module.audit.aws_s3_bucket.this": "module.audit.this",
}

// setPriorValue gives the change object object the prior value value at field.
func setPriorValue(object changeObject, side, field, value string) func(orderedObject) {
	return func(plan orderedObject) {
		for _, c := range plan.get(resourceChangesKey).([]any) {
			if changeObjectOf(c) == object {
				orderedValues(orderedValues(c.(orderedObject).get(changeField)).get(side)).set(field, value)
			}
		}
	}
}

// changeObjectsCases are the findings of each key shape on each change object of
// changeObjectsPlan, detected in the plan file.
func changeObjectsCases() []matrixCase {
	var cases []matrixCase
	kept := changeObjectsObjects[0]
	for _, o := range changeObjectsObjects {
		object := &changeObject{address: o.address, deposed: o.deposed}
		cases = append(cases,
			matrixCase{shape: "position, before", key: "resource_changes[%d].change.before.acl", name: o.name, at: object, want: o},
			matrixCase{shape: "position, after", key: "resource_changes[%d].change.after.acl", name: o.name, at: object, want: o})
		if o.deposed != "" {
			cases = append(cases,
				matrixCase{shape: "deposed anchor", key: "deposed={{" + o.deposed + "}}.change.before.acl", name: o.name, want: o})
		} else {
			cases = append(cases,
				matrixCase{shape: "address anchor, before", key: "address={{" + o.address + "}}.change.before.acl", name: o.name, want: o},
				matrixCase{shape: "address anchor, after", key: "address={{" + o.address + "}}.change.after.acl", name: o.name, want: o},
				// An anchor on an attribute named address, not continuing into the change, is on no
				// change object: the finding is on the resource reported.
				matrixCase{shape: "attribute anchor named address", key: "address={{" + o.address + "}}.acl", name: kept.name, want: kept})
		}
		if key, ok := planDocumentKeys[o.address]; ok && o.deposed == "" {
			cases = append(cases, matrixCase{shape: "document walk", key: "aws_s3_bucket[" + key + "].acl", name: key, want: o})
		}
		if !strings.HasPrefix(o.address, moduleKeyword) && o.deposed == "" {
			cases = append(cases, matrixCase{shape: "text key", key: "aws_s3_bucket." + o.name + ".acl", name: o.name, want: o})
		}
		// A value only this object's change holds selects it, under whatever name the rule reports.
		for _, side := range []string{priorChangeField, "after"} {
			if !hasValues(changeObjectsPlan, *object, side) {
				continue
			}
			cases = append(cases, matrixCase{
				shape: "nested value anchor, " + side, key: "acl={{held-by-one}}", name: o.name,
				mutate: setPriorValue(*object, side, "acl", "held-by-one"), want: o,
			})
		}
	}
	// A value several objects hold selects the one of the resource reported, when it is the only one;
	// else the finding is on the resource reported, with no change: here kept's current and deposed
	// objects both hold it.
	unknown := func(o matrixObject) matrixObject { o.action = ""; return o }
	this := changeObjectsObjects[5]
	withoutKeptDeposed := func(plan orderedObject) {
		changes := plan.get(resourceChangesKey).([]any)
		plan.set(resourceChangesKey, slices.DeleteFunc(changes, func(c any) bool {
			return changeObjectOf(c) == changeObject{address: kept.address, deposed: changeObjectsObjects[1].deposed}
		}))
	}
	return append(cases,
		matrixCase{shape: "nested value anchor, held by several", key: "acl={{public-read}}", name: kept.name, want: unknown(kept)},
		matrixCase{
			shape: "nested value anchor, held by several, one reported", key: "acl={{public-read}}", name: kept.name,
			mutate: withoutKeptDeposed, want: kept,
		},
		// The root bucket does not hold the value: the change of no holder is reported.
		matrixCase{
			shape: "nested value anchor, held by several, none reported", key: "acl={{public-read}}", name: this.name,
			mutate: withoutKeptDeposed, want: unknown(this),
		})
}

func TestResolutionMatrix_ChangeObjects(t *testing.T) {
	runMatrix(t, &matrixFixture{plan: changeObjectsPlan, cases: changeObjectsCases()})
}

// priorValuesCases are the findings of each key shape on each change object of priorValuesPlan,
// mapped to priorValuesHCL: on its resource block's line (from priorValuesHeader), or on the ingress
// block of the planned values they are in, the first one under an ignore comment.
func priorValuesCases() []matrixCase {
	const firstBlock, secondBlock = 3, 8
	objects := []struct {
		matrixObject
		header  int
		planned bool
	}{
		{matrixObject{"aws_security_group.live", "", "live", "update"}, 1, true},
		{matrixObject{"aws_security_group.live", "00000001", "live", "delete"}, 1, false},
		{matrixObject{"aws_security_group.gone", "", "gone", "delete"}, 14, false},
		{matrixObject{"aws_security_group.moved", "", "moved", "update"}, 27, true},
	}
	var cases []matrixCase
	for _, o := range objects {
		object := &changeObject{address: o.address, deposed: o.deposed}
		for _, element := range []string{"ingress[0]", "ingress[1]", "ingress"} {
			// The prior values of any object: the resource block's line.
			cases = append(cases, matrixCase{
				shape: "position, before", key: "resource_changes[%d].change.before." + element + ".from_port", name: o.name, at: object,
				want: o.matrixObject, line: o.header,
			})
			if o.deposed != "" {
				cases = append(cases, matrixCase{
					shape: "deposed anchor", key: "deposed={{" + o.deposed + "}}.change.before." + element + ".from_port", name: o.name,
					want: o.matrixObject, line: o.header,
				})
			} else {
				cases = append(cases, matrixCase{
					shape: "address anchor, before", key: "address={{" + o.address + "}}.change.before." + element + ".from_port", name: o.name,
					want: o.matrixObject, line: o.header,
				})
			}
		}
		if !o.planned {
			continue
		}
		// The planned values list port 22 first, as the HCL does.
		for i, block := range []struct {
			line    int
			ignored bool
			port    string
		}{{o.header + firstBlock, true, "22"}, {o.header + secondBlock, false, "8080"}} {
			element := fmt.Sprintf("ingress[%d]", i)
			cases = append(cases,
				matrixCase{
					shape: "position, after", key: "resource_changes[%d].change.after." + element + ".from_port", name: o.name, at: object,
					want: o.matrixObject, line: block.line, ignored: block.ignored,
				},
				matrixCase{
					shape: "address anchor, after", key: "address={{" + o.address + "}}.change.after." + element + ".from_port", name: o.name,
					want: o.matrixObject, line: block.line, ignored: block.ignored,
				},
				matrixCase{
					shape: "document walk", key: "aws_security_group[" + o.name + "]." + element + ".from_port", name: o.name,
					want: o.matrixObject, line: block.line, ignored: block.ignored,
				},
				matrixCase{
					shape: "document walk, value anchor", key: "aws_security_group[" + o.name + "].ingress.from_port={{" + block.port + "}}", name: o.name,
					want: o.matrixObject, line: block.line, ignored: block.ignored,
				})
		}
	}
	return cases
}

func TestResolutionMatrix_PriorValues(t *testing.T) {
	runMatrix(t, &matrixFixture{plan: priorValuesPlan, hclPath: filepath.FromSlash("/repo/main.tf"), hcl: priorValuesHCL, cases: priorValuesCases()})
}

// countedPlan holds two instances of a counted bucket, both named counted: the plan leaves the
// first unchanged and updates the second.
const countedPlan = `{
  "format_version": "1.2",
  "planned_values": {"root_module": {"resources": [
    {"address": "aws_s3_bucket.counted[0]", "mode": "managed", "type": "aws_s3_bucket", "name": "counted", "index": 0, "values": {"acl": "private"}},
    {"address": "aws_s3_bucket.counted[1]", "mode": "managed", "type": "aws_s3_bucket", "name": "counted", "index": 1, "values": {"acl": "private"}}
  ]}},
  "resource_changes": [
    {"address": "aws_s3_bucket.counted[0]", "mode": "managed", "type": "aws_s3_bucket", "name": "counted", "index": 0,
     "change": {"actions": ["no-op"], "before": {"acl": "private"}, "after": {"acl": "private"}}},
    {"address": "aws_s3_bucket.counted[1]", "mode": "managed", "type": "aws_s3_bucket", "name": "counted", "index": 1,
     "change": {"actions": ["update"], "before": {"acl": "public-read"}, "after": {"acl": "private"}}}
  ]
}`

// A name several instances share tells none of them: the finding is on the object its line is in,
// with no change. A key naming the instance is on it, with its change.
func TestResolutionMatrix_CountedInstances(t *testing.T) {
	runMatrix(t, &matrixFixture{plan: countedPlan, cases: []matrixCase{
		{shape: "bare name", key: "aws_s3_bucket[counted].acl", name: "counted", want: matrixObject{"aws_s3_bucket.counted[0]", "", "counted", ""}},
		{shape: "instance key", key: "aws_s3_bucket.counted[1].acl", name: "counted", want: matrixObject{"aws_s3_bucket.counted[1]", "", "counted", "update"}},
		{shape: "instance name", key: "aws_s3_bucket.counted[1].acl", name: "counted[1]", want: matrixObject{"aws_s3_bucket.counted[1]", "", "counted", "update"}},
	}})
}

// dataSourcePlan holds a data source read during the plan, only in prior_state, sharing its bucket
// with a bucket the plan deletes; and a data source read at apply, its bucket the only value of
// another bucket the plan creates.
const dataSourcePlan = `{
  "format_version": "1.2",
  "planned_values": {"root_module": {"resources": [
    {"address": "aws_s3_bucket.dst", "mode": "managed", "type": "aws_s3_bucket", "name": "dst", "values": {"bucket": "dst"}},
    {"address": "data.aws_s3_bucket.lookup", "mode": "data", "type": "aws_s3_bucket", "name": "lookup", "values": {"bucket": "lookup-only"}}
  ]}},
  "resource_changes": [
    {"address": "aws_s3_bucket.old", "mode": "managed", "type": "aws_s3_bucket", "name": "old",
     "change": {"actions": ["delete"], "before": {"bucket": "shared"}, "after": null}},
    {"address": "aws_s3_bucket.dst", "mode": "managed", "type": "aws_s3_bucket", "name": "dst",
     "change": {"actions": ["create"], "before": null, "after": {"bucket": "dst"}}},
    {"address": "data.aws_s3_bucket.lookup", "mode": "data", "type": "aws_s3_bucket", "name": "lookup",
     "change": {"actions": ["read"], "before": null, "after": {"bucket": "lookup-only"}}}
  ],
  "prior_state": {"format_version": "1.0", "values": {"root_module": {"resources": [
    {"address": "aws_s3_bucket.old", "mode": "managed", "type": "aws_s3_bucket", "name": "old", "values": {"bucket": "shared"}},
    {"address": "data.aws_s3_bucket.src", "mode": "data", "type": "aws_s3_bucket", "name": "src", "values": {"bucket": "shared"}}
  ]}}}
}`

// deferSrcRead gives the data source src of dataSourcePlan a read at apply, its bucket unknown.
func deferSrcRead(plan orderedObject) {
	read := decodeOrdered(nil, []byte(`{"address": "data.aws_s3_bucket.src", "mode": "data", "type": "aws_s3_bucket", "name": "src",
 "change": {"actions": ["read"], "before": null, "after": {}, "after_unknown": {"bucket": true}}}`))
	plan.set(resourceChangesKey, append(plan.get(resourceChangesKey).([]any), read))
}

// deleteManagedSrc gives dataSourcePlan a managed bucket src, named like the data source src and
// holding its bucket, which the plan deletes.
func deleteManagedSrc(plan orderedObject) {
	deleted := decodeOrdered(nil, []byte(`{"address": "aws_s3_bucket.src", "mode": "managed", "type": "aws_s3_bucket", "name": "src",
 "change": {"actions": ["delete"], "before": {"bucket": "shared"}, "after": null}}`))
	plan.set(resourceChangesKey, append(plan.get(resourceChangesKey).([]any), deleted))
	root := plan.get("prior_state").(orderedObject).get("values").(orderedObject).get("root_module").(orderedObject)
	prior := decodeOrdered(nil, []byte(`{"address": "aws_s3_bucket.src", "mode": "managed", "type": "aws_s3_bucket", "name": "src",
 "values": {"bucket": "shared"}}`))
	root.set("resources", append(root.get("resources").([]any), prior))
}

// The one change object holding an anchor's value is not the finding's when its type or mode is not
// the reported resource's: the finding is on the resource reported, with its own change.
func TestResolutionMatrix_AnchorHolderOfAnotherMode(t *testing.T) {
	runMatrix(t, &matrixFixture{plan: dataSourcePlan, cases: []matrixCase{
		{
			shape: "data source read during the plan", key: "bucket={{shared}}", name: "src", typ: "data.aws_s3_bucket",
			want: matrixObject{"data.aws_s3_bucket.src", "", "src", ""},
		},
		{
			shape: "data source read at apply", key: "bucket={{shared}}", name: "src", typ: "data.aws_s3_bucket", mutate: deferSrcRead,
			want: matrixObject{"data.aws_s3_bucket.src", "", "src", "read"},
		},
		{
			shape: "managed resource, data source holder", key: "bucket={{lookup-only}}", name: "dst",
			want: matrixObject{"aws_s3_bucket.dst", "", "dst", "create"},
		},
		// Of several holders, a managed resource named like the data source reported is not its object.
		{
			shape: "data source reported, managed holders, one named like it", key: "bucket={{shared}}", name: "src", typ: "data.aws_s3_bucket",
			mutate: deleteManagedSrc, want: matrixObject{"data.aws_s3_bucket.src", "", "src", ""},
		},
		// The holder is of the reported type and mode, under another name: names can be values.
		{
			shape: "managed holder under another name", key: "bucket={{shared}}", name: "dst",
			want: matrixObject{"aws_s3_bucket.old", "", "old", "delete"},
		},
	}})
}

// hasValues reports whether the change object object of plan has values at side, before or after.
func hasValues(plan string, object changeObject, side string) bool {
	var doc struct {
		ResourceChanges []struct {
			Address, Deposed string
			Change           map[string]any
		} `json:"resource_changes"`
	}
	if json.Unmarshal([]byte(plan), &doc) != nil {
		return false
	}
	for _, c := range doc.ResourceChanges {
		if (changeObject{address: c.Address, deposed: c.Deposed}) == object {
			_, ok := c.Change[side].(map[string]any)
			return ok
		}
	}
	return false
}

// keyShapePlan returns changeOnlyPlan(n, n) with a deposed object after each kept bucket's current
// one, holding a prior acl no other object holds.
func keyShapePlan(b *testing.B, n int) string {
	root := decodeOrdered(b, []byte(changeOnlyPlan(n, n))).(orderedObject)
	changes := root.get(resourceChangesKey).([]any)
	withDeposed := make([]any, 0, len(changes)+n)
	for i, c := range changes {
		withDeposed = append(withDeposed, c)
		if i < n {
			deposed := decodeOrdered(b, fmt.Appendf(nil, `{"address": "aws_s3_bucket.kept%d", "mode": "managed", "type": "aws_s3_bucket",
 "name": "kept%d", "deposed": "%08d", "change": {"actions": ["delete"], "before": {"acl": "deposed-%d"}, "after": null}}`, i, i, i, i))
			withDeposed = append(withDeposed, deposed)
		}
	}
	root.set(resourceChangesKey, withDeposed)
	var compact, indented bytes.Buffer
	encodeOrdered(&compact, root, false)
	require.NoError(b, json.Indent(&indented, compact.Bytes(), "", "  "))
	return indented.String()
}

// BenchmarkTFPlanLocateKeyShapes locates, in a new plan scope, findings of a key shape on buckets
// spread over keyShapePlan, as the scan does: a time per finding that grows with the plan makes the
// scan of a plan with a finding per resource super-linear.
func BenchmarkTFPlanLocateKeyShapes(b *testing.B) {
	shapes := []struct {
		name, key, reported string
		// deposed is set for a shape locating the bucket's deposed object.
		deposed bool
	}{
		{"position", "resource_changes[%[2]d].change.before.acl", "kept%[1]d", true},
		{"deposed anchor", "deposed={{%08[1]d}}.change.before.acl", "kept%[1]d", true},
		{"address anchor", "address={{aws_s3_bucket.kept%[1]d}}.change.after.acl", "kept%[1]d", false},
		{"nested value anchor", "acl={{deposed-%[1]d}}", "kept%[1]d", true},
		{"attribute anchor named address", "address={{aws_s3_bucket.kept%[1]d}}.acl", "kept%[1]d", false},
		{"document walk", "aws_s3_bucket[kept%[1]d].acl", "kept%[1]d", false},
		{"resource level", "aws_s3_bucket[kept%[1]d]", "kept%[1]d", false},
		{"text key", "aws_s3_bucket.gone%[1]d.acl", "gone%[1]d", false},
	}
	const findings = 1000
	for _, n := range []int{16000, 32000, 64000} {
		plan := keyShapePlan(b, n)
		for _, shape := range shapes {
			b.Run(fmt.Sprintf("%s/resources=%d", shape.name, n), func(b *testing.B) {
				keys, names := make([]string, findings), make([]string, findings)
				for k := range findings {
					i := k * n / findings
					keys[k], names[k] = fmt.Sprintf(shape.key, i, 2*i+1), fmt.Sprintf(shape.reported, i)
				}
				d := detector.NewDetectLine(0)
				// firstAlloc and firstRetained are what the first finding allocates, and keeps once collected:
				// the plan's line-info sections, and its index for a shape needing it.
				var firstAlloc, firstRetained int64
				b.ReportAllocs()
				b.ResetTimer()
				for range b.N {
					// What a plan costs once (its line-info sections, its index) is not per finding: the
					// first finding pays it, untimed.
					b.StopTimer()
					file := scanPlanFile(b, "/repo/plan.json", []byte(plan))
					mapper := newTestRegistry().mapping(nil, d).mapper
					for i := range keys {
						if i == 1 {
							b.StartTimer()
						}
						var before runtime.MemStats
						if i == 0 {
							runtime.GC()
							runtime.ReadMemStats(&before)
						}
						var lines model.VulnerabilityLines
						var ok bool
						sections := append(detector.LineInfoSections(file.Kind, keys[i]), mapper.LineInfoSections(file)...)
						require.NoError(b, file.UseLineInfoDocumentSections(context.Background(), sections, func(map[string]interface{}) error {
							lines, ok = mapper.Locate(context.Background(), file, "terraform", keys[i], "aws_s3_bucket", names[i], d)
							return nil
						}))
						if !ok || lines.TFPlanResource == nil || (lines.TFPlanResource.PlanAction == "delete") != (shape.deposed || shape.name == "text key") {
							b.Fatalf("%s: %+v", keys[i], lines.TFPlanResource)
						}
						if i == 0 {
							var after runtime.MemStats
							runtime.ReadMemStats(&after)
							firstAlloc += int64(after.TotalAlloc - before.TotalAlloc)
							runtime.GC()
							runtime.ReadMemStats(&after)
							firstRetained += int64(after.HeapAlloc) - int64(before.HeapAlloc)
						}
					}
				}
				b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N*(findings-1)), "ns/finding")
				b.ReportMetric(float64(firstAlloc)/float64(b.N), "B/first-finding")
				b.ReportMetric(float64(firstRetained)/float64(b.N), "B-retained/first-finding")
			})
		}
	}
}

// withPriorState gives a plan without prior_state one, as Terraform writes it: each change object's
// prior values, a deposed object's with its deposed_key.
func withPriorState(plan orderedObject) orderedObject {
	if plan.get("prior_state") != nil {
		return plan
	}
	var resources []any
	for _, c := range plan.get(resourceChangesKey).([]any) {
		change := c.(orderedObject)
		before, ok := orderedValues(change.get(changeField)).get(priorChangeField).(orderedObject)
		if !ok {
			continue
		}
		resource := orderedObject{}
		for _, key := range []string{addressField, "mode", "type", "name"} {
			resource = append(resource, orderedField{key: key, value: change.get(key)})
		}
		if deposed := change.get(deposedField); deposed != nil {
			resource = append(resource, orderedField{key: "deposed_key", value: deposed})
		}
		resources = append(resources, append(resource, orderedField{key: planValuesKey, value: before}))
	}
	return append(plan, orderedField{key: "prior_state", value: orderedObject{
		{key: "format_version", value: "1.0"},
		{key: planValuesKey, value: orderedObject{{key: "root_module", value: orderedObject{{key: "resources", value: resources}}}}},
	}})
}

// priorStateFirst moves the plan's prior_state before its other sections.
func priorStateFirst(plan orderedObject) {
	for i, f := range plan {
		if f.key == "prior_state" {
			copy(plan[1:i+1], plan[:i])
			plan[0] = f
		}
	}
}

// sameNamePlan holds a bucket the plan creates and a data source of its type and name the plan
// reads again at apply: planned_values lists the data source after the bucket, as Terraform sorts
// them by address, and prior_state its earlier read.
const sameNamePlan = `{
  "format_version": "1.2",
  "planned_values": {"root_module": {"resources": [
    {"address": "aws_s3_bucket.logs", "mode": "managed", "type": "aws_s3_bucket", "name": "logs",
     "values": {"acl": "public-read-write", "bucket": "logs"}},
    {"address": "data.aws_s3_bucket.logs", "mode": "data", "type": "aws_s3_bucket", "name": "logs", "values": {"bucket": "logs-lookup"}}
  ]}},
  "resource_changes": [
    {"address": "aws_s3_bucket.logs", "mode": "managed", "type": "aws_s3_bucket", "name": "logs",
     "change": {"actions": ["create"], "before": null, "after": {"acl": "public-read-write", "bucket": "logs"}}},
    {"address": "data.aws_s3_bucket.logs", "mode": "data", "type": "aws_s3_bucket", "name": "logs",
     "action_reason": "read_because_dependency_pending",
     "change": {"actions": ["read"], "before": null, "after": {"bucket": "logs-lookup"}}}
  ],
  "prior_state": {"format_version": "1.0", "values": {"root_module": {"resources": [
    {"address": "data.aws_s3_bucket.logs", "mode": "data", "type": "aws_s3_bucket", "name": "logs", "values": {"bucket": "logs-earlier"}}
  ]}}}
}`

// readLogsDuringPlan has the plan of sameNamePlan read its data source during the plan: only
// prior_state lists it.
func readLogsDuringPlan(plan orderedObject) {
	isData := func(r any) bool { return changeObjectOf(r).address == "data.aws_s3_bucket.logs" }
	root := plan.get("planned_values").(orderedObject).get("root_module").(orderedObject)
	root.set("resources", slices.DeleteFunc(root.get("resources").([]any), isData))
	plan.set(resourceChangesKey, slices.DeleteFunc(plan.get(resourceChangesKey).([]any), isData))
}

// A data source named like a managed resource is not that resource: each is its own object, with
// its own values, change and line, whether the plan reads the data source at apply or during the
// plan.
func TestResolutionMatrix_DataSourceNamedLikeAResource(t *testing.T) {
	logs := matrixObject{"aws_s3_bucket.logs", "", "logs", "create"}
	read := matrixObject{"data.aws_s3_bucket.logs", "", "logs", "read"}
	unknownRead := matrixObject{"data.aws_s3_bucket.logs", "", "logs", ""}
	refreshed := matrixObject{"data.aws_s3_bucket.logs", "", "logs", ""}
	runMatrix(t, &matrixFixture{plan: sameNamePlan, cases: []matrixCase{
		{shape: "managed resource, document walk", key: "aws_s3_bucket[logs].acl", name: "logs", want: logs},
		{shape: "managed resource, attribute both hold", key: "aws_s3_bucket[logs].bucket", name: "logs", want: logs},
		{shape: "data source read at apply", key: "data.aws_s3_bucket[logs].bucket", name: "logs", typ: "data.aws_s3_bucket", want: read},
		{shape: "data source read at apply, value anchor", key: "bucket={{logs-lookup}}", name: "logs", typ: "data.aws_s3_bucket", want: read},
		// A rule reporting the data source under its bare type reports the managed resource's: the holder
		// is not known to be the finding's object, nor is the managed resource, which does not hold the
		// value. The finding stays on the holder, with no change.
		{shape: "bare type reported, data source holder", key: "bucket={{logs-lookup}}", name: "logs", want: unknownRead},
		{
			shape: "data source read during the plan", key: "data.aws_s3_bucket[logs].bucket", name: "logs", typ: "data.aws_s3_bucket",
			mutate: readLogsDuringPlan, want: refreshed,
		},
		{
			shape: "data source read during the plan, value anchor", key: "bucket={{logs-earlier}}", name: "logs",
			typ: "data.aws_s3_bucket", mutate: readLogsDuringPlan, want: refreshed,
		},
	}})
}

// anchorSuffixPlan holds a module bucket the plan updates, its bucket and tags changed, so each
// value is held by one side of its change only. The module call sets its bucket; the module
// hardcodes its tags.
const anchorSuffixPlan = `{
  "format_version": "1.2",
  "planned_values": {"root_module": {"child_modules": [{"address": "module.s3", "resources": [
    {"address": "module.s3.aws_s3_bucket.this", "mode": "managed", "type": "aws_s3_bucket", "name": "this",
     "values": {"bucket": "logs-new", "tags": {"Name": "new-name"}}}
  ]}]}},
  "resource_changes": [
    {"address": "module.s3.aws_s3_bucket.this", "module_address": "module.s3", "mode": "managed", "type": "aws_s3_bucket",
     "name": "this", "change": {"actions": ["update"], "before": {"bucket": "logs-old", "tags": {"Name": "old-name"}},
     "after": {"bucket": "logs-new", "tags": {"Name": "new-name"}}}}
  ],
  "configuration": {"root_module": {"module_calls": {"s3": {
    "source": "./mods/s3",
    "expressions": {"bucket": {"constant_value": "logs-new"}},
    "module": {"resources": [{"address": "aws_s3_bucket.this", "mode": "managed", "type": "aws_s3_bucket", "name": "this",
      "expressions": {"bucket": {"references": ["var.bucket"]}, "tags": {"constant_value": {"Name": "new-name"}}}}],
      "variables": {"bucket": {}}}}}}}
}`

// anchorSuffixModule and anchorSuffixRoot are the configuration of anchorSuffixPlan: the module,
// its bucket and tags on lines of their own, and its call.
const (
	anchorSuffixModule = `variable "bucket" {}
resource "aws_s3_bucket" "this" {
  bucket = var.bucket
  tags = {
    Name = "new-name"
  }
}
`
	anchorSuffixRoot = `module "s3" {
  source = "./mods/s3"
  bucket = "logs-new"
}
`
)

// anchorSuffixCases are the findings of an anchor selecting the bucket of anchorSuffixPlan with the
// path of the attribute reported after it, which is the bucket's, not the anchored field's: a
// finding on tags.Name is on tags, wherever its anchor is, never where the bucket is set. planned and
// prior describe the plan lines of the bucket's planned and prior values; tags is the HCL line of
// its tags, call the module call's line setting its bucket.
func anchorSuffixCases(mapped bool) []matrixCase {
	const tags, call = 5, 3
	root := filepath.FromSlash("/repo/main.tf")
	bucket := matrixObject{"module.s3.aws_s3_bucket.this", "", "this", "update"}
	planned := `module.s3.aws_s3_bucket.this "" change=false: `
	prior := `module.s3.aws_s3_bucket.this "" change=true: `
	cases := []matrixCase{
		{shape: "top-level anchor, suffix", key: "name={{this}}.change.after.tags.Name", planLine: prior + `"Name": "new-name"`, line: tags},
		{shape: "nested value anchor, after, suffix", key: "bucket={{logs-new}}.tags.Name", planLine: planned + `"Name": "new-name"`, line: tags},
		{shape: "nested value anchor, before, suffix", key: "bucket={{logs-old}}.tags.Name", planLine: prior + `"Name": "old-name"`, line: tags},
		{
			shape: "nested value anchor, after, no suffix", key: "bucket={{logs-new}}", planLine: planned + `"bucket": "logs-new"`,
			line: call, file: root,
		},
		{
			shape: "nested value anchor, before, no suffix", key: "bucket={{logs-old}}", planLine: prior + `"bucket": "logs-old"`,
			line: call, file: root,
		},
	}
	for i := range cases {
		cases[i].name, cases[i].want = bucket.name, bucket
		if mapped {
			cases[i].planLine = ""
		} else {
			cases[i].line, cases[i].file = 0, ""
		}
	}
	return cases
}

// The path after an anchor names the attribute reported, below the object holding the anchored
// field: a finding reported in the plan is on that attribute's line, and one mapped to HCL where
// that attribute is set, never where the anchored field is.
func TestResolutionMatrix_AnchorSuffix(t *testing.T) {
	t.Run("plan", func(t *testing.T) {
		runMatrix(t, &matrixFixture{plan: anchorSuffixPlan, cases: anchorSuffixCases(false)})
	})
	t.Run("HCL", func(t *testing.T) {
		runMatrix(t, &matrixFixture{
			plan: anchorSuffixPlan, hclPath: filepath.FromSlash("/repo/mods/s3/main.tf"), hcl: anchorSuffixModule,
			otherHCL: map[string]string{filepath.FromSlash("/repo/main.tf"): anchorSuffixRoot}, cases: anchorSuffixCases(true),
		})
	})
}
