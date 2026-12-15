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

	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/schema"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/unit"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/unit/plan"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
	"github.com/DataDog/datadog-iac-scanner/test"
)

// sigmaGroups are the groups that must have sigma cases: section 4 requires
// sigma on groups 1 to 4 and 14, group 6 has the unknown conditions of
// provider facts and group 13 the references read from unknown variables.
var sigmaGroups = []string{"1", "2", "3", "4", "6", "13", "14"}

// sigmaCase is the sigma.json of a case: the values of its variables in each
// run, and whether it is exact.
type sigmaCase struct {
	Runs  []map[string]json.RawMessage `json:"runs"`
	Exact bool                         `json:"exact"`
}

// TestUnknownInputsMatchEachRun is sigma: the variables of each case with a
// sigma.json are unknown to the configuration's unit, of the case and of its
// JSON twin, and concrete in each run Terraform planned. Every leaf the unit
// knows must equal the run's, in every run: a representative's, in each
// instance it stands for, and a representative block's, in each block of its
// dynamic block. An instance that is not a representative must be in every
// run, and every instance of a run must be one of the unit or stand for by
// one. In an exact case, a leaf the unit leaves unknown must not be equal in
// every run that has it, at least two, as it then did not depend on the
// unknown inputs, unless oracle_exceptions.json lists it as imprecise.
func TestUnknownInputsMatchEachRun(t *testing.T) {
	test.RequireConformancePlans(t)
	exceptions := readExceptions(t)
	for _, g := range sigmaGroups {
		files, err := filepath.Glob(filepath.Join(conformanceDir, g, "*", "sigma.json"))
		if err != nil {
			t.Fatal(err)
		}
		if len(files) == 0 {
			t.Errorf("group %s has no sigma case", g)
		}
		for _, f := range files {
			dir := filepath.Dir(f)
			name := strings.TrimPrefix(dir, conformanceDir+"/")
			t.Run(name, func(t *testing.T) { checkSigma(t, dir, dir, exceptions) })
			if _, err := os.Stat(filepath.Join(dir, twinFile)); err == nil {
				t.Run(name+"/json", func(t *testing.T) { checkSigma(t, dir, stageTwin(t, dir), exceptions) })
			}
		}
	}
}

// checkSigma checks the unit of the root module root against the runs of the
// case dir.
func checkSigma(t *testing.T, dir, root string, exceptions map[string]oracleException) {
	raw, err := os.ReadFile(filepath.Join(dir, "sigma.json"))
	if err != nil {
		t.Fatal(err)
	}
	var c sigmaCase
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		t.Fatal(err)
	}
	// The variables have no default and no value, so they are unknown.
	got, _, err := Decode(context.Background(), vfs.DiskFS{}, abs, nil, nil)
	if err != nil {
		t.Fatalf("decode the configuration: %v", err)
	}
	if len(c.Runs) < 2 {
		t.Fatalf("%d runs: sigma needs at least 2", len(c.Runs))
	}
	runs := make([]*unit.Unit, len(c.Runs))
	for i := range c.Runs {
		data, err := os.ReadFile(filepath.Join(dir, "sigma", fmt.Sprintf("%d.plan.json", i+1)))
		if err != nil {
			t.Fatalf("run %d: %v (run make conformance-plans)", i+1, err)
		}
		if runs[i], err = plan.Decode(data); err != nil {
			t.Fatalf("run %d: decode the plan: %v", i+1, err)
		}
	}
	sigma(t.Errorf, got, runs, c.Exact, exceptions)
	sigmaPartials(t.Errorf, got, runs)
}

// sigmaPartials checks the partial strings of got against runs: in each run
// that has its instance, the string is known, and has the start and end the
// unit says it has.
func sigmaPartials(errorf func(string, ...any), got *unit.Unit, runs []*unit.Unit) {
	for _, inst := range got.Instances {
		for _, p := range inst.Partial {
			for i, run := range runs {
				for _, ri := range run.Instances {
					if ri.Addr.String() != inst.Addr.String() {
						continue
					}
					v := ri.Value.GetAttr(p.Name)
					if !v.IsKnown() || v.IsNull() || !strings.HasPrefix(v.AsString(), p.Prefix) ||
						!strings.HasSuffix(v.AsString(), p.Suffix) {
						errorf("%s.%s: run %d plans %#v, which does not start with %q and end with %q",
							inst.Addr, p.Name, i+1, v, p.Prefix, p.Suffix)
					}
				}
			}
		}
	}
}

// sigma checks got, the configuration's unit, against runs, the units of the
// plans of its runs, and reports each disagreement with errorf. A run whose
// plan errored has not the instances Terraform plans, and a representative or
// a representative block that stands for nothing in every run is compared to
// nothing, so each fails.
func sigma(errorf func(string, ...any), got *unit.Unit, runs []*unit.Unit, exact bool, exceptions map[string]oracleException) {
	// seen holds, for each leaf the unit leaves unknown, the runs that know it
	// and the values they know.
	type observed struct{ runs, values map[string]bool }
	seen := map[string]*observed{}
	// stood holds each representative, and each representative block, by its
	// address and path, that stood for an instance or a block of a run.
	stood := map[string]bool{}
	for i, run := range runs {
		if run.Gaps.Types["*"] {
			errorf("run %d: the plan errored or is incomplete, so its instances are not those Terraform plans", i+1)
			continue
		}
		for _, d := range sigmaRun(errorf, got, run, stood, func(leaf, value string, x oracleException) {
			if _, ok := exceptions[x.key()]; ok {
				// A known imprecision, such as a provider default.
				return
			}
			if seen[leaf] == nil {
				seen[leaf] = &observed{runs: map[string]bool{}, values: map[string]bool{}}
			}
			seen[leaf].runs[fmt.Sprint(i)] = true
			seen[leaf].values[value] = true
		}) {
			if _, ok := exceptions[d.key()]; !ok {
				errorf("run %d: %s %s: %s", i+1, d.Kind, d.Type, d.Reason)
			}
		}
	}
	for _, inst := range got.Instances {
		if inst.Addr.Maybe() && !stood[inst.Addr.String()] {
			errorf("%s stands for no instance of any run", inst.Addr)
		}
		for _, rep := range inst.Origin.Representatives {
			if at := inst.Addr.String() + spellPath(rep.Path); !stood[at] {
				errorf("%s stands for no block of any run", at)
			}
		}
	}
	if !exact {
		return
	}
	// A run with no instance at a leaf, such as one with a count of 0, says
	// nothing of it.
	for leaf, o := range seen {
		if len(o.runs) >= 2 && len(o.values) == 1 {
			errorf("%s is unknown, but is equal in every run that has it", leaf)
		}
	}
}

// sigmaRun returns where the unit got disagrees with the unit of one run, and
// gives unknown each leaf got leaves unknown with the value the run knows and
// the exception that would accept it in O1. It sets in stood each
// representative and representative block that stands for an instance or a
// block of the run.
func sigmaRun(
	errorf func(string, ...any), got, run *unit.Unit, stood map[string]bool, unknown func(leaf, value string, x oracleException),
) []oracleException {
	matched := map[*unit.Instance]bool{}
	var out []oracleException
	for _, inst := range got.Instances {
		found := false
		for _, w := range run.Instances {
			if w.Addr.Mode == unit.Output || !standsFor(inst.Addr, w.Addr) {
				continue
			}
			found, matched[w], stood[inst.Addr.String()] = true, true, true
			out = append(out, sigmaValues(inst, w, stood, unknown)...)
		}
		if !found && !inst.Addr.Maybe() {
			errorf("addresses: %s is not in the run", inst.Addr)
		}
	}
	for _, w := range run.Instances {
		if w.Addr.Mode != unit.Output && !matched[w] {
			errorf("addresses: %s of the run is not in the configuration's unit", w.Addr)
		}
	}
	return out
}

// sigmaValues compares the value of inst, of the configuration's unit, to that
// of w, an instance it stands for. A representative block is compared to each
// block of w's list or set at its path, and set in stood when there is one.
func sigmaValues(inst, w *unit.Instance, stood map[string]bool, unknown func(leaf, value string, x oracleException)) []oracleException {
	typ := inst.Addr.Type
	if inst.Addr.Mode == unit.Data {
		typ = "data." + typ
	}
	res, _ := schema.LookupType(typ)
	var out []oracleException
	report := func(kind string, p cty.Path, g, wv cty.Value) {
		if kind == imprecise {
			unknown(inst.Addr.String()+spellPath(p), show(wv), oracleException{Type: typ, Path: pathKey(p), Kind: imprecise})
			return
		}
		if !wv.IsKnown() && omitted(g) && res != nil && isBlock(res.Block, p) {
			return
		}
		out = append(out, oracleException{
			Type: typ, Path: pathKey(p), Kind: kind, Configuration: show(g), Plan: show(wv),
			Reason: fmt.Sprintf("%s for %s at %s: configuration %s, run %s", inst.Addr, w.Addr, spellPath(p), show(g), show(wv)),
		})
	}
	value := inst.Value
	for _, rep := range inst.Origin.Representatives {
		p := rep.Path
		g, err := p.Apply(value)
		if err != nil || !g.IsKnown() || g.IsNull() || g.LengthInt() != 1 {
			continue
		}
		block := g.AsValueSlice()[0]
		wl, err := p.Apply(w.Value)
		if err == nil && !wl.IsKnown() && res != nil && computedAttribute(res.Block, p) {
			// The run wrote no block, so Terraform plans the Computed
			// attribute as unknown: the representative stands for none.
			continue
		}
		if err != nil || !wl.IsKnown() || wl.IsNull() {
			report(unsound, p, g, wl)
			continue
		}
		if wl.LengthInt() > 0 {
			stood[inst.Addr.String()+spellPath(p)] = true
		}
		for i, e := range wl.AsValueSlice() {
			compare(p.Index(cty.NumberIntVal(int64(i))), block, e, func(kind string, q cty.Path, g, wv cty.Value) {
				// Every block of the run is at the representative's index.
				report(kind, append(p.Copy().Index(cty.NumberIntVal(0)), q[len(p)+1:]...), g, wv)
			})
		}
		// The blocks are compared; the rest of the value is compared with the
		// run's blocks in place of the representative.
		value, _ = cty.Transform(value, func(q cty.Path, v cty.Value) (cty.Value, error) {
			if q.Equals(p) {
				return wl, nil
			}
			return v, nil
		})
	}
	compare(nil, value, w.Value, report)
	return out
}

// computedAttribute reports whether the attribute names of p lead to a Computed
// attribute of b, through its nested blocks.
func computedAttribute(b *schema.Block, p cty.Path) bool {
	for i, s := range p {
		a, ok := s.(cty.GetAttrStep)
		if !ok {
			continue
		}
		if nb := b.Blocks[a.Name]; nb != nil {
			b = nb.Block
			continue
		}
		attr := b.Attributes[a.Name]
		return attr != nil && attr.Computed && !slices.ContainsFunc(p[i+1:], func(s cty.PathStep) bool {
			_, ok := s.(cty.GetAttrStep)
			return ok
		})
	}
	return false
}

// standsFor reports whether the address a of the configuration's unit is b or,
// with an unknown key, stands for b.
func standsFor(a, b unit.Addr) bool {
	if a.Mode != b.Mode || a.Type != b.Type || a.Name != b.Name || len(a.Module) != len(b.Module) || !keyStandsFor(a.Key, b.Key) {
		return false
	}
	for i := range a.Module {
		if a.Module[i].Name != b.Module[i].Name || !keyStandsFor(a.Module[i].Key, b.Module[i].Key) {
			return false
		}
	}
	return true
}

func keyStandsFor(a, b *cty.Value) bool {
	switch {
	case a == nil || b == nil:
		return a == nil && b == nil
	case !a.IsKnown():
		return true
	}
	return a.RawEquals(*b)
}
