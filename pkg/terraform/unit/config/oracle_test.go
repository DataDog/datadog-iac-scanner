/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package config

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/zclconf/go-cty/cty"
	"github.com/zclconf/go-cty/cty/convert"
	ctyjson "github.com/zclconf/go-cty/cty/json"

	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/project"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/schema"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/unit"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/unit/plan"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
	"github.com/DataDog/datadog-iac-scanner/test"
)

// conformanceDir holds the cases of testdata/conformance, written by generate.sh.
const conformanceDir = "../../../../testdata/conformance"

// oracleGroups are the normalization groups whose cases O1 checks on the
// configuration. The other groups join with the decoding they need.
var oracleGroups = []string{"1", "2", "3", "4", "5", "11", "13"}

// oracleCases are cases of other groups that O1 also checks: write-only
// attributes, of the instance and of a list block, which a plan has null, and
// the provider facts of group 6 but for 6/P6_lock_file, which plans aws 5:
// the embedded schema is aws 6's, so O3 reads that plan at its rows only; the
// CloudWatch alarms and filters, which omit the attributes of their rows; and
// a root module a plan is made from with variables no file of it sets, whose
// known values must be the plan's, as plan.Merge takes them; and the reads
// of group 6's R1 cases, of files from a module and of Computed attributes
// no static read names.
var oracleCases = []string{
	"12/PL4_write_only", "12/PL4_write_only_list",
	"6/P1_defaults", "6/P4_conditional_defaults", "6/P6_major_6", "6/P8_nested_defaults",
	"6/C3_cloudwatch_join_query", "6/P15_aws_omitted_1",
	"12/PL_merge_plan_variables",
	"6/R1_module_files", "6/R1_data_computed", "6/R1_dynamic_reads",
}

// Kinds of disagreement between the configuration's unit and Terraform's plan.
const (
	// unsound is a value the unit knows that the plan does not have.
	unsound = "unsound"
	// imprecise is a value the plan knows and the unit leaves unknown.
	imprecise = "imprecise"
	// sensitivity is a path that one of the unit and the plan marks
	// sensitive and the other does not.
	sensitivity = "sensitivity"
)

// oracleException is a disagreement O1 accepts, on every instance of Type at
// Path (attribute names, without indexes), with its reason. Configuration and
// Plan spell the leaves that disagree, as show does. An unsound entry accepts
// only the leaves it names, so a wrong value at its path still fails; an
// imprecise entry accepts any value the plan knows at its path.
type oracleException struct {
	Type          string `json:"type"`
	Path          string `json:"path"`
	Kind          string `json:"kind"`
	Configuration string `json:"configuration,omitempty"`
	Plan          string `json:"plan,omitempty"`
	Reason        string `json:"reason"`
}

func (x oracleException) key() string {
	k := x.Type + " " + x.Path + " " + x.Kind
	if x.Kind != imprecise {
		k += " " + x.Configuration + " " + x.Plan
	}
	return k
}

// TestConfigurationMatchesPlan is O1 on configurations: the unit of each case's
// root module, and of its JSON twin, must have the plan's addresses, but for
// its representatives, its declarations of variables, outputs and module
// calls included, and on every leaf the value of the plan Terraform wrote
// from it, read by the plan decoder, which its own round trip checks against
// the plan's JSON. A known value of the unit that
// the plan lacks is unsound and a value the plan knows that the unit leaves
// unknown is imprecise; both fail, except the disagreements listed in
// oracle_exceptions.json. A listed exception that no case shows fails too, so
// the list only shrinks. The derived keys of each instance's payload are
// compared the same way, and are all that is compared for the cases of the
// derived keys.
func TestConfigurationMatchesPlan(t *testing.T) {
	test.RequireConformancePlans(t)
	exceptions := readExceptions(t)
	used := map[string]bool{}
	cases := planFiles(t, oracleGroups, oracleCases)
	// The cases of the derived keys, whose values O1 does not check.
	derivedOnly := map[string]bool{}
	for _, f := range planFiles(t, derivedGroups, derivedCases) {
		cases, derivedOnly[f] = append(cases, f), true
	}
	if len(cases) == 0 {
		t.Fatal("no conformance cases")
	}
	check := func(t *testing.T, dir string, values bool) {
		for _, d := range disagreements(t, dir, values) {
			if _, ok := exceptions[d.key()]; ok {
				used[d.key()] = true
				continue
			}
			t.Errorf("%s %s: %s", d.Kind, d.Type, d.Reason)
		}
	}
	for _, planFile := range cases {
		dir := filepath.Dir(planFile)
		name := strings.TrimPrefix(dir, conformanceDir+"/")
		values := !derivedOnly[planFile]
		t.Run(name, func(t *testing.T) { check(t, dir, values) })
		// The JSON twin of an HCL case, which Terraform plans the same.
		if _, err := os.Stat(filepath.Join(dir, twinFile)); err == nil {
			t.Run(name+"/json", func(t *testing.T) { check(t, stageTwin(t, dir), values) })
		}
	}
	for k := range exceptions {
		if !used[k] {
			t.Errorf("oracle_exceptions.json: %s no longer occurs; remove it", k)
		}
	}
}

// planFiles lists the plan.json of each case of groups, and of cases.
func planFiles(t *testing.T, groups, cases []string) []string {
	t.Helper()
	var out []string
	for _, g := range groups {
		files, err := filepath.Glob(filepath.Join(conformanceDir, g, "*", "plan.json"))
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, files...)
	}
	for _, c := range cases {
		out = append(out, filepath.Join(conformanceDir, c, "plan.json"))
	}
	return out
}

func readExceptions(t *testing.T) map[string]oracleException {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(conformanceDir, "oracle_exceptions.json"))
	if err != nil {
		t.Fatal(err)
	}
	var list []oracleException
	if err := json.Unmarshal(raw, &list); err != nil {
		t.Fatal(err)
	}
	out := map[string]oracleException{}
	for _, x := range list {
		out[x.key()] = x
	}
	return out
}

// disagreements decodes the root module of dir and its plan.json and lists
// where they differ. The Reason of each names the address and the leaf. A
// case planned with plan.tfvars.json, which the root does not load, is
// decoded with the plan's variables, as a root a plan is merged with. Unless
// values is set, it compares the derived keys alone.
func disagreements(t *testing.T, dir string, values bool) []oracleException {
	t.Helper()
	abs, err := filepath.Abs(dir)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "plan.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vars map[string]cty.Value
	if _, err := os.Stat(filepath.Join(dir, "plan.tfvars.json")); err == nil {
		_, root, err := plan.DecodeRoot(data)
		if err != nil || root == nil {
			t.Fatalf("the variables of the plan: %v", err)
		}
		vars = root.Variables
	}
	got, _, err := Decode(context.Background(), vfs.DiskFS{}, abs, vars, nil)
	if err != nil {
		t.Fatalf("decode the configuration: %v", err)
	}
	want, err := plan.Decode(data)
	if err != nil {
		t.Fatalf("decode the plan: %v", err)
	}
	for typ := range got.Gaps.Types {
		if _, ok := schema.LookupType(typ); ok || typ == "*" {
			t.Errorf("gap %s: the configuration has a gap the schema does not explain", typ)
		}
	}
	wantByAddr := map[string]*unit.Instance{}
	for _, inst := range want.Instances {
		wantByAddr[inst.Addr.String()] = inst
	}
	out := derivedDisagreements(t, got, want)
	for _, inst := range got.Instances {
		if inst.Addr.Maybe() {
			// A representative is no address of the plan; sigma checks it.
			continue
		}
		addr := inst.Addr.String()
		w, ok := wantByAddr[addr]
		if !ok {
			t.Errorf("addresses: %s is not in the plan", addr)
			continue
		}
		delete(wantByAddr, addr)
		typ := inst.Addr.Type
		if inst.Addr.Mode == unit.Data {
			typ = "data." + typ
		}
		if want.Gaps.Types["*"] || !values {
			// A plan that errored, such as one with an unknown count, has
			// the instances it lists with the values it had when it stopped.
			continue
		}
		res, _ := schema.LookupType(typ)
		compare(nil, inst.Value, w.Value, func(kind string, p cty.Path, g, w cty.Value) {
			if kind == unsound && !w.IsKnown() && omitted(g) && res != nil && isBlock(res.Block, p) {
				// Revision 3: the default of an omitted block is a rule
				// decision, so the unit has it as written, absent.
				return
			}
			out = append(out, oracleException{
				Type: typ, Path: pathKey(p), Kind: kind, Configuration: show(g), Plan: show(w),
				Reason: fmt.Sprintf("%s at %s: configuration %s, plan %s", addr, pathKey(p), show(g), show(w)),
			})
		})
		out = append(out, sensitivityDisagreements(typ, addr, inst.Sensitive, w.Sensitive)...)
	}
	for addr := range wantByAddr {
		t.Errorf("addresses: %s is missing from the configuration's unit", addr)
	}
	return out
}

// derivedDisagreements is O1 on the derived keys: the computed of each
// instance of the payload of got, the configuration's unit, must be what the
// payload of want, its plan's, has. Its Path is computed and the keys below
// it, without indexes.
func derivedDisagreements(t *testing.T, got, want *unit.Unit) []oracleException {
	t.Helper()
	g, w := payloadResources(t, got), payloadResources(t, want)
	var out []oracleException
	for typ, insts := range w {
		for addr, wi := range insts {
			gi, ok := g[typ][addr]
			if !ok {
				// The addresses are checked on the units.
				continue
			}
			derivedCompare("computed", "computed", wi["computed"], unknownsAt(wi, "computed"), gi["computed"], unknownsAt(gi, "computed"),
				func(kind, path, spelled string, g, w any) {
					out = append(out, oracleException{
						Type: typ, Path: path, Kind: kind, Configuration: fmt.Sprintf("%#v", g), Plan: fmt.Sprintf("%#v", w),
						Reason: fmt.Sprintf("%s at %s: configuration %#v, plan %#v", addr, spelled, g, w),
					})
				})
		}
	}
	return out
}

// payloadResources is the resources of the payload of u, by type and address.
func payloadResources(t *testing.T, u *unit.Unit) map[string]map[string]map[string]any {
	t.Helper()
	v, err := project.Value(u)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := ast.JSON(v)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]map[string]map[string]any{}
	byType, _ := doc.(map[string]any)["resources"].(map[string]any)
	for typ, insts := range byType {
		out[typ] = map[string]map[string]any{}
		for addr, inst := range insts.(map[string]any) {
			out[typ][addr] = inst.(map[string]any)
		}
	}
	return out
}

// unknownsAt is the mask of key of the document inst of an instance.
func unknownsAt(inst map[string]any, key string) any {
	m, _ := inst["_unknowns"].(map[string]any)
	return m[key]
}

// derivedCompare compares g, a derived value of a configuration, with its mask
// gm, with w, the plan's, with its mask wm, at path, spelled with its indexes:
// a value the configuration knows must be the plan's, unless the plan has it
// unknown, and one the plan knows must be known to the configuration.
func derivedCompare(path, spelled string, w, wm, g, gm any, report func(kind, path, spelled string, g, w any)) {
	switch {
	case wm == true:
		return
	case gm == true:
		report(imprecise, path, spelled, g, w)
		return
	}
	at := func(m any, k any) any {
		switch m := m.(type) {
		case map[string]any:
			s, _ := k.(string)
			return m[s]
		case []any:
			if i, ok := k.(int); ok && i < len(m) {
				return m[i]
			}
		}
		return nil
	}
	switch wv := w.(type) {
	case map[string]any:
		gv, ok := g.(map[string]any)
		if !ok {
			report(unsound, path, spelled, g, w)
			return
		}
		keys := map[string]bool{}
		for k := range wv {
			keys[k] = true
		}
		for k := range gv {
			keys[k] = true
		}
		for k := range keys {
			derivedCompare(path+"."+k, spelled+"."+k, wv[k], at(wm, k), gv[k], at(gm, k), report)
		}
	case []any:
		gv, ok := g.([]any)
		if !ok || len(gv) != len(wv) {
			report(unsound, path, spelled, g, w)
			return
		}
		for i := range wv {
			derivedCompare(path, fmt.Sprintf("%s[%d]", spelled, i), wv[i], at(wm, i), gv[i], at(gm, i), report)
		}
	default:
		if !reflect.DeepEqual(w, g) {
			report(unsound, path, spelled, g, w)
		}
	}
}

// sensitivityDisagreements lists each path that got, the unit's sensitive
// paths, or want, the plan's, has and the other lacks. Section 4's property 8
// needs them equal.
func sensitivityDisagreements(typ, addr string, got, want []cty.Path) []oracleException {
	in := func(paths []cty.Path) map[string]cty.Path {
		out := map[string]cty.Path{}
		for _, p := range paths {
			out[spellPath(p)] = p
		}
		return out
	}
	g, w := in(got), in(want)
	var out []oracleException
	for _, side := range []struct {
		paths, other map[string]cty.Path
		conf, plan   string
	}{{g, w, "sensitive", "not sensitive"}, {w, g, "not sensitive", "sensitive"}} {
		for spelled, p := range side.paths {
			if _, ok := side.other[spelled]; !ok {
				out = append(out, oracleException{
					Type: typ, Path: pathKey(p), Kind: sensitivity, Configuration: side.conf, Plan: side.plan,
					Reason: fmt.Sprintf("%s at %s: configuration %s, plan %s", addr, spelled, side.conf, side.plan),
				})
			}
		}
	}
	return out
}

// spellPath spells p with its indexes, as in a.b[0]["k"].
func spellPath(p cty.Path) string {
	var b strings.Builder
	for _, s := range p {
		switch s := s.(type) {
		case cty.GetAttrStep:
			b.WriteString("." + s.Name)
		case cty.IndexStep:
			b.WriteString("[" + show(s.Key) + "]")
		}
	}
	return b.String()
}

// reporter receives a disagreement at path p, with the leaves that disagree.
type reporter func(kind string, p cty.Path, got, want cty.Value)

// compare walks got, the configuration's value, and want, the plan's, and
// reports each leaf where they disagree, by kind.
func compare(p cty.Path, got, want cty.Value, report reporter) {
	switch {
	case !got.IsKnown():
		if want.IsWhollyKnown() {
			report(imprecise, p, got, want)
		}
		return
	case !want.IsKnown():
		// A plan cannot write a set with an unknown element: it writes the set
		// as unknown. The oracle cannot decide such a set.
		if !got.Type().IsSetType() || got.IsWhollyKnown() {
			report(unsound, p, got, want)
		}
		return
	case got.IsNull() || want.IsNull():
		if got.IsNull() != want.IsNull() {
			report(unsound, p, got, want)
		}
		return
	}
	if c, err := convert.Convert(got, want.Type()); err == nil {
		got = c
	}
	t := want.Type()
	switch {
	case t.IsObjectType():
		gt := got.Type()
		for name := range t.AttributeTypes() {
			g := cty.NullVal(t.AttributeType(name))
			if gt.IsObjectType() && gt.HasAttribute(name) {
				g = got.GetAttr(name)
			}
			compare(p.GetAttr(name), g, want.GetAttr(name), report)
		}
	case t.IsMapType():
		compareMaps(p, got, want, report)
	case t.IsSetType():
		compareSeqs(p, got, want, sorted(got), sorted(want), report)
	case t.IsListType() || t.IsTupleType():
		compareSeqs(p, got, want, got.AsValueSlice(), want.AsValueSlice(), report)
	default:
		if !got.Type().Equals(t) || got.Equals(want).False() {
			report(unsound, p, got, want)
		}
	}
}

func compareMaps(p cty.Path, got, want cty.Value, report reporter) {
	if !got.CanIterateElements() || got.LengthInt() != want.LengthInt() {
		report(unsound, p, got, want)
		return
	}
	g := got.AsValueMap()
	for k, w := range want.AsValueMap() {
		gv, ok := g[k]
		if !ok {
			report(unsound, p.Index(cty.StringVal(k)), cty.NullVal(w.Type()), w)
			continue
		}
		compare(p.Index(cty.StringVal(k)), gv, w, report)
	}
}

func compareSeqs(p cty.Path, got, want cty.Value, gotElems, wantElems []cty.Value, report reporter) {
	if len(gotElems) != len(wantElems) {
		report(unsound, p, got, want)
		return
	}
	for i := range wantElems {
		compare(p.Index(cty.NumberIntVal(int64(i))), gotElems[i], wantElems[i], report)
	}
}

// sorted lists the elements of a set in the order of their JSON, unknowns
// spelled as such, so that two sets of the same elements line up.
func sorted(v cty.Value) []cty.Value {
	if !v.CanIterateElements() {
		return nil
	}
	elems := v.AsValueSlice()
	sort.Slice(elems, func(i, j int) bool { return spell(elems[i]) < spell(elems[j]) })
	return elems
}

func spell(v cty.Value) string {
	if !v.IsWhollyKnown() {
		return "\xff" + v.GoString()
	}
	b, err := ctyjson.Marshal(v, v.Type())
	if err != nil {
		return v.GoString()
	}
	return string(b)
}

// pathKey spells a path with its attribute names only, as exceptions name it.
func pathKey(p cty.Path) string {
	var names []string
	for _, s := range p {
		if a, ok := s.(cty.GetAttrStep); ok {
			names = append(names, a.Name)
		}
	}
	return strings.Join(names, ".")
}

// show spells v as JSON, with each unknown in it spelled unknown.
func show(v cty.Value) string {
	t := v.Type()
	switch {
	case !v.IsKnown():
		return "unknown"
	case v.IsWhollyKnown() || v.IsNull():
		return spell(v)
	case t.IsObjectType() || t.IsMapType():
		var parts []string
		for it := v.ElementIterator(); it.Next(); {
			k, e := it.Element()
			parts = append(parts, strconv.Quote(k.AsString())+":"+show(e))
		}
		sort.Strings(parts)
		return "{" + strings.Join(parts, ",") + "}"
	default:
		var parts []string
		for it := v.ElementIterator(); it.Next(); {
			_, e := it.Element()
			parts = append(parts, show(e))
		}
		return "[" + strings.Join(parts, ",") + "]"
	}
}

// omitted reports a known value of a block the configuration does not write:
// null for a single block, empty for a collection of them.
func omitted(v cty.Value) bool {
	return v.IsKnown() && (v.IsNull() || v.CanIterateElements() && v.LengthInt() == 0)
}

// isBlock reports whether the attribute names of p lead to a nested block of b.
func isBlock(b *schema.Block, p cty.Path) bool {
	var nb *schema.NestedBlock
	for _, s := range p {
		a, ok := s.(cty.GetAttrStep)
		if !ok {
			continue
		}
		if nb != nil {
			b = nb.Block
		}
		if nb = b.Blocks[a.Name]; nb == nil {
			return false
		}
	}
	return nb != nil
}
