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
	"slices"
	"strings"
	"testing"

	"github.com/zclconf/go-cty/cty"

	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/modules/resolver"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/facts"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/unit"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/unit/plan"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
	"github.com/DataDog/datadog-iac-scanner/test"
)

// plantedFacts are wrong rows, each planted in facts.json, that O3 must
// reject with a problem that holds want.
var plantedFacts = []struct {
	name  string
	plant func(rows []map[string]any) []map[string]any
	want  string
}{
	{"a block the provider does not compute", func(rows []map[string]any) []map[string]any {
		return append(rows, map[string]any{"type": "azurerm_monitor_diagnostic_setting", "path": "enabled_log.retention_policy", "unknown": true, "majors": []int{4}})
	}, "azurerm_monitor_diagnostic_setting enabled_log.retention_policy: azurerm_monitor_diagnostic_setting.d: configuration unknown, plan []"},
	{"null for a Computed attribute the provider plans unknown", func(rows []map[string]any) []map[string]any {
		return append(rows, map[string]any{"type": "google_colab_runtime_template", "path": "labels", "value": nil, "majors": []int{6}})
	}, "google_colab_runtime_template labels: google_colab_runtime_template.t: configuration null, plan unknown"},
}

// TestFactsMatchTerraform is O3: each row of facts.json, for each major
// version it names, sets an omitted attribute in a conformance case, and in
// each case where it does, the unit has the plan's value at its path. A
// planted wrong row fails.
func TestFactsMatchTerraform(t *testing.T) {
	if problems := factProblems(t, facts.Default()); len(problems) > 0 {
		t.Errorf("facts.json:\n%s", strings.Join(problems, "\n"))
	}
	raw, err := json.Marshal(facts.Default())
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range plantedFacts {
		t.Run(row.name, func(t *testing.T) {
			var rows []map[string]any
			if err := json.Unmarshal(raw, &rows); err != nil {
				t.Fatal(err)
			}
			planted, err := facts.Parse(mustMarshal(json.Marshal(row.plant(rows))))
			if err != nil {
				t.Fatal(err)
			}
			if problems := factProblems(t, planted); !slices.ContainsFunc(problems, func(p string) bool { return strings.Contains(p, row.want) }) {
				t.Errorf("O3 accepts it: want a problem with %q, got %q", row.want, problems)
			}
		})
	}
}

// factProblems decodes each conformance case with the facts of table and
// lists the rows that disagree with its plan where they set a value, and the
// rows and majors no case proves.
func factProblems(t *testing.T, table facts.Table) []string {
	t.Helper()
	test.RequireConformancePlans(t)
	plans, err := filepath.Glob(filepath.Join(conformanceDir, "*", "*", "plan.json"))
	if err != nil || len(plans) == 0 {
		t.Fatalf("no conformance plans: %v", err)
	}
	var problems []string
	proven := map[[2]int]bool{}
	for _, planFile := range plans {
		dir, err := filepath.Abs(filepath.Dir(planFile))
		if err != nil {
			t.Fatal(err)
		}
		fired := map[[2]int]bool{}
		got, _, err := decodeWithFacts(context.Background(), vfs.DiskFS{}, dir, nil, nil, table, func(row, major int) { fired[[2]int{row, major}] = true },
			resolver.DefaultMaxInstances)
		data, readErr := os.ReadFile(planFile)
		if err != nil || readErr != nil {
			continue
		}
		want, err := plan.Decode(data)
		if err != nil || want.Gaps.Types["*"] {
			continue
		}
		for rm := range fired {
			r := table[rm[0]]
			for _, typ := range rowTypes(got, &r) {
				// A row of a provider fired for an instance that omits its
				// attribute, not for another of a type it covers.
				bad := disagreementsAt(got, want, typ, r.Path, false, r.Provider != "")
				for _, d := range bad {
					problems = append(problems, fmt.Sprintf("%s %s: %s", typ, r.Path, d))
				}
				// A row proves nothing where the unit does not have its
				// value, as at a write-only attribute the decoder leaves
				// unknown whatever the row: the plan has it unknown too, so
				// the two agree without the row being applied. A row that
				// makes an omitted block unknown has that unknown as its
				// value.
				proven[rm] = proven[rm] || len(bad) == 0 && (r.Unknown || knownAt(got, typ, r.Path))
			}
		}
		// Where no row set it, as for a major no row names or a condition
		// that is unknown or no row holds for, a value the unit knows at a
		// row's path must still be the plan's, where the configuration omits
		// it: a value it writes is O1's, as tags with an unknown value, whose
		// keys the unit knows and the provider plans unknown (7/T3_unknown_tag).
		for i := range table {
			r := &table[i]
			for _, typ := range rowTypes(got, r) {
				for _, d := range disagreementsAt(got, want, typ, r.Path, true, false) {
					problems = append(problems, fmt.Sprintf("%s %s: %s", typ, r.Path, d))
				}
			}
		}
	}
	for i, r := range table {
		for _, m := range r.Majors {
			if !proven[[2]int{i, m}] {
				problems = append(problems, fmt.Sprintf("%s %s: no case of major %d omits it, has its value from it and plans that value", r.Type+r.Provider, r.Path, m))
			}
		}
	}
	slices.Sort(problems)
	return slices.Compact(problems)
}

// rowTypes are the types of the instances of u that r is a row of: its type,
// or those of its provider it covers.
func rowTypes(u *unit.Unit, r *facts.Row) []string {
	if r.Type != "" {
		return []string{r.Type}
	}
	var types []string
	for _, inst := range u.Instances {
		if typ := inst.Addr.TypeKey(); !slices.Contains(types, typ) && r.Covers(typ) {
			types = append(types, typ)
		}
	}
	return types
}

// knownAt reports whether an instance of typ in u has a known value at the
// attribute names path, each element's where the path goes through a list of
// blocks: the value a row that fired there sets.
func knownAt(u *unit.Unit, typ, path string) bool {
	for _, inst := range u.Instances {
		name := inst.Addr.Type
		if inst.Addr.Mode == unit.Data {
			name = "data." + name
		}
		if name != typ {
			continue
		}
		if knownIn(inst.Value, strings.Split(path, ".")) {
			return true
		}
	}
	return false
}

// knownIn reports whether v has a known value at the attribute names path,
// through the elements of the lists and sets on its way: true when one of
// them has.
func knownIn(v cty.Value, names []string) bool {
	switch {
	case !v.IsKnown():
		return false
	case len(names) == 0:
		return true
	case v.IsNull():
		return false
	case v.Type().IsListType() || v.Type().IsSetType() || v.Type().IsTupleType():
		return slices.ContainsFunc(v.AsValueSlice(), func(e cty.Value) bool { return knownIn(e, names) })
	case v.Type().IsObjectType() && v.Type().HasAttribute(names[0]):
		return knownIn(v.GetAttr(names[0]), names[1:])
	}
	return false
}

// disagreementsAt compares the instances of typ in got and want, by address,
// at the attribute names path only, and lists only the values got knows that
// want lacks, out of representative blocks and of what the configuration
// writes, when unsoundOnly is set, and only where the configuration omits the
// path when omittedOnly is set.
func disagreementsAt(got, want *unit.Unit, typ, path string, unsoundOnly, omittedOnly bool) []string {
	byAddr := map[string]*unit.Instance{}
	for _, inst := range want.Instances {
		byAddr[inst.Addr.String()] = inst
	}
	var out []string
	for _, inst := range got.Instances {
		w := byAddr[inst.Addr.String()]
		name := inst.Addr.Type
		if inst.Addr.Mode == unit.Data {
			name = "data." + name
		}
		if w == nil || name != typ {
			continue
		}
		compare(nil, inst.Value, w.Value, func(kind string, p cty.Path, g, w cty.Value) {
			if pathKey(p) == path && (!unsoundOnly || kind == unsound && !underRepresentative(inst, p) && !configures(inst, p)) &&
				(!omittedOnly || !configures(inst, p)) {
				out = append(out, fmt.Sprintf("%s: configuration %s, plan %s", inst.Addr, show(g), show(w)))
			}
		})
	}
	return out
}

// configures reports whether the configuration of inst writes p or a value
// above it. A written object above p, a block or an element of a list of
// objects, does not write p: an attribute it omits is the provider's, which
// the row says.
func configures(inst *unit.Instance, p cty.Path) bool {
	var steps []any
	for i, s := range p {
		switch s := s.(type) {
		case cty.GetAttrStep:
			steps = append(steps, s.Name)
		case cty.IndexStep:
			if s.Key.Type() == cty.String {
				steps = append(steps, s.Key.AsString())
			} else {
				i, _ := s.Key.AsBigFloat().Int64()
				steps = append(steps, int(i))
			}
		}
		if _, ok := inst.Origin.Ranges[unit.PathKey(steps)]; ok && !holdsObjects(inst.Value, p[:i+1]) {
			return true
		}
	}
	return false
}

// holdsObjects reports whether the value at p of v is an object, or a
// collection of objects: a container the configuration writes part of.
func holdsObjects(v cty.Value, p cty.Path) bool {
	var t cty.Type
	if at, err := p.Apply(v); err == nil {
		t = at.Type()
	} else if _, isIndex := p[len(p)-1].(cty.IndexStep); isIndex {
		// An element of a set has no index to apply: it is of the set's
		// element type.
		parent, err := p[:len(p)-1].Apply(v)
		if err != nil || !parent.Type().IsSetType() {
			return false
		}
		return parent.Type().ElementType().IsObjectType()
	} else {
		return false
	}
	if t.IsListType() || t.IsSetType() || t.IsMapType() {
		t = t.ElementType()
	}
	return t.IsObjectType()
}

// underRepresentative reports whether p is in a representative block of inst,
// which stands for blocks the plan may not have; sigma checks those.
func underRepresentative(inst *unit.Instance, p cty.Path) bool {
	return slices.ContainsFunc(inst.Origin.Representatives, func(rep unit.Representative) bool {
		return len(p) >= len(rep.Path) && p[:len(rep.Path)].Equals(rep.Path)
	})
}

// factException is an entry of schemapath's facts_exceptions.json: a path the
// facts gate accepts with no row, since its provider plans it unknown when a
// configuration omits it.
type factException struct {
	Type string `json:"type"`
	Path string `json:"path"`
}

// TestFactsExceptionsMatchTerraform is O3 on the exceptions of the facts gate:
// each is omitted, so unknown in the unit, in a conformance case or a seed
// fixture, and the plan has it unknown wherever the unit does, in the elements
// of a set block too. A planted entry for a value a plan knows fails.
func TestFactsExceptionsMatchTerraform(t *testing.T) {
	raw, err := os.ReadFile("../../schemapath/facts_exceptions.json")
	if err != nil {
		t.Fatal(err)
	}
	var list []factException
	if err := json.Unmarshal(raw, &list); err != nil {
		t.Fatal(err)
	}
	units := planned(t)
	if problems := exceptionProblems(units, list); len(problems) > 0 {
		t.Errorf("facts_exceptions.json:\n%s", strings.Join(problems, "\n"))
	}
	// A value a row proves known, and one of the elements of a set block a
	// plan knows.
	for _, planted := range []factException{
		{Type: "aws_s3_bucket", Path: "force_destroy"},
		{Type: "aws_launch_configuration", Path: "ebs_block_device.delete_on_termination"},
	} {
		if problems := exceptionProblems(units, []factException{planted}); len(problems) == 0 {
			t.Errorf("O3 accepts the exception %s %s, which a plan knows", planted.Type, planted.Path)
		}
	}
}

// planned decodes each conformance case with a plan.json, and each fixture of
// the seed results rules, into the configuration's unit and the plan's. A case
// planned against a prior state is left out: its plan shows what the state
// holds, not what the provider plans for an omitted attribute.
func planned(t *testing.T) [][2]*unit.Unit {
	t.Helper()
	test.RequireConformancePlans(t)
	cases, err := filepath.Glob(filepath.Join(conformanceDir, "*", "*", "plan.json"))
	if err != nil {
		t.Fatal(err)
	}
	seeds, err := filepath.Glob("../../../../test/e2e/testdata/scoped_rules/*/test/*/plan.json")
	if err != nil || len(seeds) == 0 {
		t.Fatalf("no seed fixtures: %v", err)
	}
	var out [][2]*unit.Unit
	for _, planFile := range append(cases, seeds...) {
		dir, err := filepath.Abs(filepath.Dir(planFile))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(filepath.Join(dir, "prior.tfstate")); err == nil {
			continue
		}
		got, _, err := Decode(context.Background(), vfs.DiskFS{}, dir, nil, nil)
		data, readErr := os.ReadFile(planFile)
		if err != nil || readErr != nil {
			continue
		}
		if want, err := plan.Decode(data); err == nil && !want.Gaps.Types["*"] {
			out = append(out, [2]*unit.Unit{got, want})
		}
	}
	return out
}

// exceptionProblems lists, for each exception, the instances whose unit leaves
// it unknown where the plan knows it, or that no instance shows it unknown in
// both.
func exceptionProblems(units [][2]*unit.Unit, list []factException) []string {
	var problems []string
	for _, x := range list {
		shown := false
		for _, u := range units {
			byAddr := map[string]*unit.Instance{}
			for _, inst := range u[1].Instances {
				byAddr[inst.Addr.String()] = inst
			}
			for _, inst := range u[0].Instances {
				w := byAddr[inst.Addr.String()]
				if w == nil || inst.Addr.Mode != unit.Managed || inst.Addr.Type != x.Type {
					continue
				}
				gs, gpaired, gok := attrsThroughSets(inst.Value, x.Path)
				ws, wpaired, wok := attrsThroughSets(w.Value, x.Path)
				switch {
				case !gok || !wok || len(gs) != len(ws):
				case gpaired && wpaired:
					for i, g := range gs {
						switch {
						case g.IsKnown():
						case ws[i].IsKnown():
							problems = append(problems, fmt.Sprintf("%s %s: %s: configuration unknown, plan %s", x.Type, x.Path, inst.Addr, show(ws[i])))
						default:
							shown = true
						}
					}
				default:
					// Through a set, whose elements do not pair by index, each
					// value the unit leaves unknown pairs with one the plan
					// leaves unknown, in any order.
					gu, wu := unknowns(gs), unknowns(ws)
					if gu > wu {
						problems = append(problems, fmt.Sprintf("%s %s: %s: configuration unknown in %d elements, plan in %d", x.Type, x.Path, inst.Addr, gu, wu))
					}
					shown = shown || gu > 0 && wu > 0
				}
			}
		}
		if !shown {
			problems = append(problems, fmt.Sprintf("%s %s: no case omits it and plans it unknown", x.Type, x.Path))
		}
	}
	return problems
}

// attrsThroughSets is attrsAt through the elements of sets too, and whether
// no set was on the way, so that the values pair by index.
func attrsThroughSets(v cty.Value, path string) (vals []cty.Value, paired, ok bool) {
	vals, paired = []cty.Value{v}, true
	for _, name := range strings.Split(path, ".") {
		var next []cty.Value
		for _, v := range vals {
			elems := []cty.Value{v}
			if v.IsKnown() && !v.IsNull() && (v.Type().IsListType() || v.Type().IsTupleType() || v.Type().IsSetType()) {
				paired = paired && !v.Type().IsSetType()
				elems = v.AsValueSlice()
			}
			for _, e := range elems {
				a, ok := attrAt(e, name)
				if !ok {
					return nil, false, false
				}
				next = append(next, a)
			}
		}
		vals = next
	}
	return vals, paired, true
}

// unknowns is how many of vals are unknown.
func unknowns(vals []cty.Value) int {
	n := 0
	for _, v := range vals {
		if !v.IsKnown() {
			n++
		}
	}
	return n
}

// attrAt returns the attribute at the dotted path of names in v, an object,
// and false when an object on its way is null, unknown or lacks it.
func attrAt(v cty.Value, path string) (cty.Value, bool) {
	for _, name := range strings.Split(path, ".") {
		if !v.IsKnown() || v.IsNull() || !v.Type().IsObjectType() || !v.Type().HasAttribute(name) {
			return cty.NilVal, false
		}
		v = v.GetAttr(name)
	}
	return v, true
}
