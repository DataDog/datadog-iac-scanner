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
	"strconv"
	"strings"
	"testing"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/topdown"
	"github.com/zclconf/go-cty/cty"

	_ "github.com/DataDog/datadog-iac-scanner/pkg/engine/rego" // registers datadog_scoped_link_edges
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/project"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/schema"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/unit"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/unit/plan"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
	"github.com/DataDog/datadog-iac-scanner/test"
)

// Kinds of disagreement between the edges of a unit and the applied states of
// its runs.
const (
	// uncertain is a certain edge that does not hold in a run.
	uncertain = "uncertain"
	// uncalibrated is a candidate that equals the referring value in no run.
	uncalibrated = "uncalibrated"
	// unclosed is a target a referring value equals in a run, at a path
	// whose links are closed, that is no candidate of the path.
	unclosed = "unclosed"
)

// linkException is a disagreement TestLinksHoldInEveryRun accepts, with its
// reason. Only an
// uncalibrated candidate may be accepted: the others are unsound. Form, when
// set, limits it to the unit of one form of the case: "hcl", "json", or
// "plan" for each of its plans.
type linkException struct {
	Case   string `json:"case"`
	From   string `json:"from"`
	Path   string `json:"path"`
	To     string `json:"to"`
	Form   string `json:"form,omitempty"`
	Reason string `json:"reason"`
}

// linkProblem is a disagreement of one edge, or of one missing edge.
type linkProblem struct {
	kind, from, path, to string
}

func (p linkProblem) String() string {
	return fmt.Sprintf("%s: %s at %s to %s", p.kind, p.from, p.path, p.to)
}

// TestLinksHoldInEveryRun checks that the links of a unit match the references
// in the applied state. Each case of testdata/conformance/links was applied by
// terraform test with a mock aws provider in runs of its own (generate.sh),
// whose states are in states/. The unit of its configuration and of its plan,
// or of the plan of each run of its variables.json, must agree with every run
// it stands for:
//
//   - a certain edge holds in every run: the referring value, or one of its
//     strings, equals the attribute of the target the edge reads;
//   - a candidate equals the referring value in at least one run, unless
//     link_exceptions.json lists it as uncalibrated;
//   - at a path whose links are closed, the referring value of each run
//     equals the identity of no instance that is not a candidate of it.
//
// Identities are those schema.Identifies names. The last check reads the
// paths the configuration writes, or the known strings of a plan, and the
// identities a target knows or does not configure: two values that derive
// from the same id are equal without referring to each other.
func TestLinksHoldInEveryRun(t *testing.T) {
	test.RequireConformancePlans(t)
	raw, err := os.ReadFile(filepath.Join(conformanceDir, "link_exceptions.json"))
	if err != nil {
		t.Fatal(err)
	}
	var exceptions []linkException
	if err := json.Unmarshal(raw, &exceptions); err != nil {
		t.Fatal(err)
	}
	used := make([]bool, len(exceptions))
	dirs, err := filepath.Glob(filepath.Join(conformanceDir, "links", "*", "states"))
	if err != nil || len(dirs) == 0 {
		t.Fatalf("no applied link case: run make conformance-plans (%v)", err)
	}
	for _, states := range dirs {
		dir := filepath.Dir(states)
		name := strings.TrimPrefix(filepath.ToSlash(dir), conformanceDir+"/")
		runs := appliedRuns(t, states)
		report := func(form string, problems []linkProblem) {
			for _, p := range problems {
				i := slices.IndexFunc(exceptions, func(x linkException) bool {
					return x.Case == name && x.From == p.from && x.Path == p.path && x.To == p.to &&
						(x.Form == "" || x.Form == strings.TrimRight(form, " 0123456789"))
				})
				if p.kind == uncalibrated && i >= 0 {
					used[i] = true
					continue
				}
				t.Errorf("%s (%s): %s", name, form, p)
			}
		}
		abs, err := filepath.Abs(dir)
		if err != nil {
			t.Fatal(err)
		}
		u, _, err := Decode(context.Background(), vfs.DiskFS{}, abs, nil, nil, nil)
		if err != nil {
			t.Fatalf("%s: decode the configuration: %v", name, err)
		}
		report("hcl", linkProblems(t, u, runs, true))
		for i, p := range casePlans(t, dir, len(runs)) {
			against := runs
			if len(p) == 1 {
				against = runs[i : i+1]
			}
			report(fmt.Sprintf("plan %d", i+1), linkProblems(t, p[0], against, false))
		}
	}
	for i, x := range exceptions {
		if !used[i] {
			t.Errorf("link_exceptions.json: %s %s at %s to %s accepts nothing: remove it", x.Case, x.From, x.Path, x.To)
		}
	}
}

// appliedRuns decodes the states of the runs in dir.
func appliedRuns(t *testing.T, dir string) []*unit.Unit {
	t.Helper()
	var runs []*unit.Unit
	for n := 1; ; n++ {
		data, err := os.ReadFile(filepath.Join(dir, fmt.Sprintf("%d.state.json", n)))
		if os.IsNotExist(err) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		u, _, err := plan.DecodeRoot(data)
		if err != nil {
			t.Fatalf("%s run %d: %v", dir, n, err)
		}
		runs = append(runs, u)
	}
	if len(runs) < 2 {
		t.Fatalf("%s: %d runs, the check needs 2", dir, len(runs))
	}
	return runs
}

// casePlans returns the unit of the plan of dir, compared with every run, or
// the unit of the plan of each run of its variables.json, compared with its
// run alone.
func casePlans(t *testing.T, dir string, n int) [][]*unit.Unit {
	t.Helper()
	files := []string{filepath.Join(dir, "plan.json")}
	if _, err := os.Stat(files[0]); os.IsNotExist(err) {
		files = nil
		for i := 1; i <= n; i++ {
			files = append(files, filepath.Join(dir, "runs", fmt.Sprintf("%d.plan.json", i)))
		}
	}
	var out [][]*unit.Unit
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		u, _, err := plan.DecodeRoot(data)
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		if len(files) == 1 {
			out = append(out, []*unit.Unit{u, u})
		} else {
			out = append(out, []*unit.Unit{u})
		}
	}
	return out
}

// linkProblems checks the links of u against runs: its edges, and the
// candidates links resolves from its via edges and literals. configured is
// true for the unit of a configuration, whose Origin tells the paths it
// writes.
func linkProblems(t *testing.T, u *unit.Unit, runs []*unit.Unit, configured bool) []linkProblem {
	resolved := resolvedLinks(t, u)
	var out []linkProblem
	for _, inst := range u.Instances {
		if inst.Addr.Mode == unit.Output {
			continue
		}
		for _, e := range mergedEdges(append(slices.Clone(inst.Edges), resolved[inst]...)) {
			p := linkProblem{from: inst.Addr.String(), path: strings.Join(e.Path, "."), to: e.To.String()}
			switch held, matched := edgeInRuns(inst, &e, runs); {
			case e.Certain && !e.To.Maybe() && !held:
				p.kind = uncertain
				out = append(out, p)
			case !(e.Certain && !e.To.Maybe()) && !matched:
				p.kind = uncalibrated
				out = append(out, p)
			}
		}
		if u.Gaps.Types["*"] || u.Gaps.Types[inst.Addr.TypeKey()] {
			continue
		}
		out = append(out, unclosedLinks(u, inst, resolved[inst], runs, configured)...)
	}
	return out
}

// resolvedLinks are the candidates links resolves for each instance of u
// beyond its edges: through its via edges, which read the whole target, and
// its literals, which read the attribute that has the string.
func resolvedLinks(t *testing.T, u *unit.Unit) map[*unit.Instance][]unit.Edge {
	t.Helper()
	v, err := project.Value(u)
	if err != nil {
		t.Fatal(err)
	}
	payload := ast.NewTerm(v)
	resources, literals := payload.Get(ast.StringTerm("resources")), payload.Get(ast.StringTerm("_literals"))
	byAddr := map[string]*unit.Instance{}
	for _, inst := range u.Instances {
		byAddr[inst.Addr.String()] = inst
	}
	out := map[*unit.Instance][]unit.Edge{}
	for _, inst := range u.Instances {
		doc := resources.Get(ast.StringTerm(inst.Addr.TypeKey())).Get(ast.StringTerm(inst.Addr.String()))
		if doc == nil {
			continue
		}
		edges := linkEdges(t, doc, resources, literals)
		for i := range edges.Value.(*ast.Array).Len() {
			e := edges.Value.(*ast.Array).Elem(i)
			to := byAddr[string(e.Get(ast.StringTerm("to")).Value.(ast.String))]
			if to == nil || bool(e.Get(ast.StringTerm("certain")).Value.(ast.Boolean)) {
				continue
			}
			var path []string
			p := e.Get(ast.StringTerm("path")).Value.(*ast.Array)
			for j := range p.Len() {
				path = append(path, string(p.Elem(j).Value.(ast.String)))
			}
			e2 := unit.Edge{Path: path, To: to.Addr}
			if a := e.Get(ast.StringTerm("attr")); a != nil {
				e2.ToAttr = string(a.Value.(ast.String))
			}
			out[inst] = append(out[inst], e2)
		}
	}
	return out
}

// linkEdges are the out links of doc, as links resolves them, with
// datadog_scoped_link_edges, which pkg/engine/rego registers.
func linkEdges(t *testing.T, doc, resources, literals *ast.Term) *ast.Term {
	t.Helper()
	var out *ast.Term
	args := []*ast.Term{doc, ast.StringTerm("out"), ast.StringTerm("*"), ast.ArrayTerm(), resources, literals}
	err := topdown.GetBuiltin("datadog_scoped_link_edges")(topdown.BuiltinContext{}, args, func(x *ast.Term) error {
		out = x
		return nil
	})
	if err != nil || out == nil {
		t.Fatalf("link edges: %v", err)
	}
	return out
}

// mergedEdges merges the edges of one path and target, as the payload does.
func mergedEdges(edges []unit.Edge) []unit.Edge {
	var out []unit.Edge
	for _, e := range edges {
		i := slices.IndexFunc(out, func(m unit.Edge) bool { return slices.Equal(m.Path, e.Path) && m.To.String() == e.To.String() })
		if i < 0 {
			out = append(out, e)
			continue
		}
		out[i].Certain = out[i].Certain || e.Certain
		if out[i].ToAttr == "" {
			out[i].ToAttr = e.ToAttr
		}
	}
	return out
}

// edgeInRuns reports whether e of inst holds in every run, and whether it
// matched in one: the referring value of an instance inst stands for holds
// the attribute of the target e reads, or one of its identities when e reads
// the whole target.
func edgeInRuns(inst *unit.Instance, e *unit.Edge, runs []*unit.Unit) (held, matched bool) {
	held = true
	for _, run := range runs {
		targets := standing(run, e.To)
		if len(targets) == 0 && !e.To.Maybe() {
			held = false
		}
		for _, from := range standing(run, inst.Addr) {
			strs := stringsAt(from.Value, e.Path)
			found := false
			for _, to := range targets {
				for s := range identities(to, e.ToAttr, nil, false) {
					found = found || slices.Contains(strs, s)
				}
			}
			held = held && found
			matched = matched || found
		}
	}
	return held, matched
}

// unclosedLinks returns the targets a referring value of inst equals in a
// run, at a path whose links are closed, that are no candidate of the path.
func unclosedLinks(u *unit.Unit, inst *unit.Instance, resolved []unit.Edge, runs []*unit.Unit, configured bool) []linkProblem {
	var out []linkProblem
	for _, path := range referringPaths(inst, configured) {
		if slices.ContainsFunc(inst.Open, func(o []string) bool { return overlap(o, path) }) {
			continue
		}
		for _, run := range runs {
			for _, from := range standing(run, inst.Addr) {
				strs := stringsAt(from.Value, path)
				for _, to := range run.Instances {
					target := standsIn(u, to.Addr)
					if to == from || target == nil || to.Addr.Mode == unit.Output || u.Gaps.Types[to.Addr.TypeKey()] {
						continue
					}
					for s := range identities(to, "", target, configured) {
						if slices.Contains(strs, s) && !hasEdge(append(slices.Clone(inst.Edges), resolved...), path, target.Addr) {
							out = append(out, linkProblem{kind: unclosed, from: inst.Addr.String(), path: strings.Join(path, "."), to: target.Addr.String()})
						}
					}
				}
			}
		}
	}
	return out
}

// referringPaths are the attribute paths of inst whose links the last check
// reads: those the configuration writes, or those of the known strings of a
// plan and of its unknown values that a configuration may write, which
// leaves out the attributes only the provider sets and the id of inst.
func referringPaths(inst *unit.Instance, configured bool) [][]string {
	var out [][]string
	add := func(p []string) {
		if len(p) > 0 && !slices.ContainsFunc(out, func(q []string) bool { return slices.Equal(p, q) }) {
			out = append(out, p)
		}
	}
	if configured {
		for key := range inst.Origin.Ranges {
			add(keyNames(key))
		}
		return out
	}
	_ = cty.Walk(inst.Value, func(p cty.Path, v cty.Value) (bool, error) {
		switch names := unit.AttrNames(p); {
		case v.Type() == cty.String && v.IsKnown() && !v.IsNull():
			add(names)
		case !v.IsKnown() && len(names) > 0 && settable(inst.Addr.TypeKey(), names[0]):
			add(names)
		}
		return true, nil
	})
	return out
}

// settable reports whether a configuration may set attribute name of typ,
// other than its id, which a schema may list as Optional.
func settable(typ, name string) bool {
	res, ok := schema.LookupType(typ, 0)
	if !ok || name == "id" {
		return false
	}
	a := res.Block.Attributes[name]
	return res.Block.Blocks[name] != nil || a != nil && (a.Optional || a.Required)
}

// keyNames are the attribute names of a path unit.PathKey spells.
func keyNames(key string) []string {
	var out []string
	for len(key) > 0 {
		if key[0] != '.' {
			i := strings.IndexByte(key, ']')
			key = key[i+1:]
			continue
		}
		q, err := strconv.QuotedPrefix(key[1:])
		if err != nil {
			return out
		}
		name, _ := strconv.Unquote(q)
		out = append(out, name)
		key = key[1+len(q):]
	}
	return out
}

// identities returns the strings of the identifying attributes of to, an
// instance of a run, or of its attribute attr when it is not "". With target,
// the instance of the unit that stands for to, it leaves out an identity the
// unit derives at apply from what it configures, which the configuration
// writes or, in a plan, which is unknown and a configuration may set: two
// values derived from one id are equal without referring to each other.
func identities(to *unit.Instance, attr string, target *unit.Instance, configured bool) map[string]bool {
	out := map[string]bool{}
	if !to.Value.Type().IsObjectType() || !to.Value.IsKnown() || to.Value.IsNull() {
		return out
	}
	for name := range to.Value.Type().AttributeTypes() {
		if attr != "" && name != attr || attr == "" && !schema.Identifies(to.Addr.TypeKey(), to.Major, name) {
			continue
		}
		v := to.Value.GetAttr(name)
		if v.Type() != cty.String || !v.IsKnown() || v.IsNull() {
			continue
		}
		if target != nil {
			_, written := target.Origin.Ranges[unit.PathKey([]any{name})]
			if !configured {
				written = settable(target.Addr.TypeKey(), name)
			}
			if tv, ok := attrAt(target.Value, name); written && ok && !tv.IsKnown() {
				continue
			}
		}
		out[v.AsString()] = true
	}
	return out
}

// stringsAt returns the known strings in the values at the attribute names
// path of v, through the elements of each collection on the way.
func stringsAt(v cty.Value, path []string) []string {
	var out []string
	if !v.IsKnown() || v.IsNull() {
		return nil
	}
	if len(path) == 0 {
		_ = cty.Walk(v, func(_ cty.Path, s cty.Value) (bool, error) {
			if s.Type() == cty.String && s.IsKnown() && !s.IsNull() {
				out = append(out, s.AsString())
			}
			return true, nil
		})
		return out
	}
	if v.Type().IsObjectType() {
		if !v.Type().HasAttribute(path[0]) {
			return nil
		}
		return stringsAt(v.GetAttr(path[0]), path[1:])
	}
	if v.CanIterateElements() {
		for it := v.ElementIterator(); it.Next(); {
			_, e := it.Element()
			out = append(out, stringsAt(e, path)...)
		}
	}
	return out
}

// standing returns the instances of run that a stands for.
func standing(run *unit.Unit, a unit.Addr) []*unit.Instance {
	var out []*unit.Instance
	for _, inst := range run.Instances {
		if standsFor(a, inst.Addr) {
			out = append(out, inst)
		}
	}
	return out
}

// standsIn returns the instance of u that stands for a, nil for none.
func standsIn(u *unit.Unit, a unit.Addr) *unit.Instance {
	for _, inst := range u.Instances {
		if standsFor(inst.Addr, a) {
			return inst
		}
	}
	return nil
}

// hasEdge reports whether inst has an edge to to from a path that overlaps
// path.
func hasEdge(edges []unit.Edge, path []string, to unit.Addr) bool {
	return slices.ContainsFunc(edges, func(e unit.Edge) bool {
		return overlap(e.Path, path) && e.To.String() == to.String()
	})
}

func overlap(p, q []string) bool {
	n := min(len(p), len(q))
	return slices.Equal(p[:n], q[:n])
}

// conformanceDir holds the cases of testdata/conformance, written by generate.sh.
const conformanceDir = "../../../../testdata/conformance"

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
