/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package plan

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/zclconf/go-cty/cty"

	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/schema"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/unit"
	"github.com/DataDog/datadog-iac-scanner/test"
)

// conformanceDir holds the cases of testdata/conformance, written by generate.sh.
const conformanceDir = "../../../../testdata/conformance"

// unknownMark stands for an unknown value in the trees the round trip compares.
const unknownMark = "\x00unknown"

// expectDoc is the part of a plan the round trip compares the decoder with. It
// is read on its own, not through the decoder.
type expectDoc struct {
	FormatVersion string          `json:"format_version"`
	Errored       bool            `json:"errored"`
	Complete      *bool           `json:"complete"`
	Configuration json.RawMessage `json:"configuration"`
	PlannedValues struct {
		RootModule *expectModule `json:"root_module"`
		Outputs    map[string]struct {
			Sensitive bool            `json:"sensitive"`
			Value     json.RawMessage `json:"value"`
		} `json:"outputs"`
	} `json:"planned_values"`
	ResourceChanges []struct {
		Address string `json:"address"`
		Change  struct {
			Actions        []string `json:"actions"`
			After          any      `json:"after"`
			AfterUnknown   any      `json:"after_unknown"`
			AfterSensitive any      `json:"after_sensitive"`
		} `json:"change"`
	} `json:"resource_changes"`
	PriorState *struct {
		Values struct {
			RootModule *expectModule `json:"root_module"`
		} `json:"values"`
	} `json:"prior_state"`
}

type expectModule struct {
	Resources []struct {
		Address         string `json:"address"`
		Mode            string `json:"mode"`
		Values          any    `json:"values"`
		SensitiveValues any    `json:"sensitive_values"`
	} `json:"resources"`
	ChildModules []*expectModule `json:"child_modules"`
}

// expectation is what the plan says about one address.
type expectation struct {
	after, unknown, sensitive any
}

func readDoc(data []byte) (*expectDoc, error) {
	var doc expectDoc
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	return &doc, dec.Decode(&doc)
}

// expectations maps each address the plan declares to what it says: planned
// values, overridden by the resource change, plus prior-state data sources.
func expectations(doc *expectDoc) map[string]expectation {
	out := map[string]expectation{}
	var walk func(m *expectModule)
	walk = func(m *expectModule) {
		if m == nil {
			return
		}
		for _, r := range m.Resources {
			out[r.Address] = expectation{after: r.Values, sensitive: r.SensitiveValues}
		}
		for _, c := range m.ChildModules {
			walk(c)
		}
	}
	walk(doc.PlannedValues.RootModule)
	for _, rc := range doc.ResourceChanges {
		if gone(rc.Change.Actions) {
			delete(out, rc.Address)
			continue
		}
		out[rc.Address] = expectation{rc.Change.After, rc.Change.AfterUnknown, rc.Change.AfterSensitive}
	}
	if doc.PriorState != nil {
		var walkPrior func(m *expectModule)
		walkPrior = func(m *expectModule) {
			if m == nil {
				return
			}
			for _, r := range m.Resources {
				if _, ok := out[r.Address]; !ok && r.Mode == "data" {
					out[r.Address] = expectation{after: r.Values, sensitive: r.SensitiveValues}
				}
			}
			for _, c := range m.ChildModules {
				walkPrior(c)
			}
		}
		walkPrior(doc.PriorState.Values.RootModule)
	}
	return out
}

// gone reports an action that leaves the instance out of planned_values: a
// delete, or a forget from a removed block with destroy = false.
func gone(actions []string) bool {
	return len(actions) == 1 && (actions[0] == "delete" || actions[0] == "forget")
}

// irTree is the value as a JSON tree, with unknowns as unknownMark.
func irTree(v cty.Value) any {
	switch {
	case !v.IsKnown():
		return unknownMark
	case v.IsNull():
		return nil
	}
	t := v.Type()
	switch {
	case t.IsObjectType():
		m := map[string]any{}
		for name := range t.AttributeTypes() {
			m[name] = irTree(v.GetAttr(name))
		}
		return m
	case t.IsMapType():
		m := map[string]any{}
		for it := v.ElementIterator(); it.Next(); {
			k, e := it.Element()
			m[k.AsString()] = irTree(e)
		}
		return m
	case t.IsListType() || t.IsSetType() || t.IsTupleType():
		arr := []any{}
		for it := v.ElementIterator(); it.Next(); {
			_, e := it.Element()
			arr = append(arr, irTree(e))
		}
		return arr
	case t == cty.String:
		return v.AsString()
	case t == cty.Number:
		return json.Number(v.AsBigFloat().Text('f', -1))
	case t == cty.Bool:
		return v.True()
	}
	return nil
}

// pathTree turns sensitive paths into a tree of true leaves.
func pathTree(paths []cty.Path) any {
	var root any
	for _, p := range paths {
		root = setPath(root, p)
	}
	return root
}

func setPath(x any, p cty.Path) any {
	if len(p) == 0 {
		return true
	}
	switch s := p[0].(type) {
	case cty.GetAttrStep:
		return setKey(x, s.Name, p[1:])
	case cty.IndexStep:
		if s.Key.Type() == cty.String {
			return setKey(x, s.Key.AsString(), p[1:])
		}
		n, _ := s.Key.AsBigFloat().Int64()
		i := int(n)
		arr, _ := x.([]any)
		for len(arr) <= i {
			arr = append(arr, nil)
		}
		arr[i] = setPath(arr[i], p[1:])
		return arr
	}
	return x
}

func setKey(x any, k string, rest cty.Path) any {
	m, _ := x.(map[string]any)
	if m == nil {
		m = map[string]any{}
	}
	m[k] = setPath(m[k], rest)
	return m
}

// overlay applies a mask tree to a value tree: true becomes unknownMark.
func overlay(v, m any) any {
	switch mm := m.(type) {
	case bool:
		if mm {
			return unknownMark
		}
	case map[string]any:
		vm, ok := v.(map[string]any)
		if !ok {
			return v
		}
		out := map[string]any{}
		for k, sub := range vm {
			out[k] = sub
		}
		for k, sub := range mm {
			out[k] = overlay(vm[k], sub)
		}
		return out
	case []any:
		va, ok := v.([]any)
		if !ok {
			return v
		}
		out := append([]any{}, va...)
		for i, sub := range mm {
			if i < len(out) {
				out[i] = overlay(out[i], sub)
			}
		}
		return out
	}
	return v
}

// norm is the canonical form of a tree of type t. Keys the type lacks are kept,
// so a decoder that drops them fails the round trip. Null object attributes are
// dropped, numbers have one spelling, and set elements are sorted. With sens,
// the tree is a sensitivity tree: only true leaves stay, and a set is sensitive
// when any element is.
func norm(x any, t cty.Type, sens bool) any {
	switch x := x.(type) {
	case nil:
		return nil
	case bool:
		if sens {
			if x {
				return true
			}
			return nil
		}
		return x
	case json.Number:
		return canonNumber(x)
	case string:
		// A sensitivity tree has only booleans. The fixtures have some strings
		// there (a hand-written kubernetes_pod); both sides ignore them.
		if sens {
			return nil
		}
		return x
	case map[string]any:
		out := map[string]any{}
		for k, sub := range x {
			at := cty.DynamicPseudoType
			switch {
			case t.IsObjectType():
				if a, ok := t.AttributeTypes()[k]; ok {
					at = a
				}
			case t.IsMapType():
				at = t.ElementType()
			}
			// A missing object attribute is null: the plan omits attributes its
			// provider version does not have.
			if n := norm(sub, at, sens); n != nil {
				out[k] = n
			}
		}
		if sens && len(out) == 0 {
			return nil
		}
		return out
	case []any:
		out := []any{}
		for i, sub := range x {
			et := cty.DynamicPseudoType
			switch {
			case t.IsListType() || t.IsSetType():
				et = t.ElementType()
			case t.IsTupleType() && i < len(t.TupleElementTypes()):
				et = t.TupleElementTypes()[i]
			}
			out = append(out, norm(sub, et, sens))
		}
		if t.IsSetType() {
			if sens {
				for _, e := range out {
					if e != nil {
						return true
					}
				}
				return nil
			}
			sort.Slice(out, func(i, j int) bool { return canonJSON(out[i]) < canonJSON(out[j]) })
		}
		if sens {
			for _, e := range out {
				if e != nil {
					return out
				}
			}
			return nil
		}
		return out
	}
	return x
}

func canonNumber(n json.Number) json.Number {
	f, _, err := big.ParseFloat(string(n), 10, 512, big.ToNearestEven)
	if err != nil {
		return n
	}
	return json.Number(f.Text('g', -1))
}

func canonJSON(x any) string {
	b, err := json.Marshal(x)
	if err != nil {
		return err.Error()
	}
	return string(b)
}

// check decodes one plan and compares the decoder's unit with the plan: the
// addresses, the gaps, every value, every sensitive path and every output.
// The error names the class of the failure first.
func check(data []byte) error {
	u, err := Decode(data)
	if err != nil {
		return fmt.Errorf("decode: %w", err)
	}
	doc, err := readDoc(data)
	if err != nil {
		return fmt.Errorf("decode: %w", err)
	}
	wantGap := doc.Errored || (doc.Complete != nil && !*doc.Complete) || doc.Configuration == nil
	if u.Gaps.Types["*"] != wantGap {
		return fmt.Errorf("gaps: want %v (errored %v, complete %v)", wantGap, doc.Errored, doc.Complete)
	}

	// A type is a gap only when the schema lacks it. A value the schema disagrees
	// with is drift: it is decoded with the plan's types and is not a gap.
	noSchema := map[string]bool{}
	for _, inst := range u.Instances {
		if inst.Addr.Declaration() {
			continue
		}
		if _, ok := schema.LookupType(lookupOf(inst.Addr)); !ok {
			noSchema[lookupOf(inst.Addr)] = true
		}
	}
	for typ := range u.Gaps.Types {
		if typ != "*" && !noSchema[typ] {
			return fmt.Errorf("gaps: %s is a gap but its schema has it", typ)
		}
	}
	for typ := range noSchema {
		if !u.Gaps.Types[typ] {
			return fmt.Errorf("gaps: %s has no schema but is not a gap", typ)
		}
	}

	exp := expectations(doc)
	got := map[string]bool{}
	declared, err := declarationsOf(doc)
	if err != nil {
		return fmt.Errorf("decode: %w", err)
	}
	for _, inst := range u.Instances {
		if !inst.Addr.Declaration() {
			got[inst.Addr.String()] = true
			continue
		}
		if err := checkDeclaration(doc, declared, inst); err != nil {
			return err
		}
		delete(declared, inst.Addr.String())
	}
	for a := range declared {
		return fmt.Errorf("addresses: declaration %s is missing from the unit", a)
	}
	for a := range exp {
		if !got[a] {
			return fmt.Errorf("addresses: %s is missing from the unit", a)
		}
	}
	for a := range got {
		if _, ok := exp[a]; !ok {
			return fmt.Errorf("addresses: %s is not in the plan", a)
		}
	}

	for _, inst := range u.Instances {
		addr := inst.Addr.String()
		if inst.Addr.Declaration() {
			continue
		}
		t := inst.Value.Type()
		e := exp[addr]
		want := overlay(e.after, e.unknown)
		if res, ok := schema.LookupType(lookupOf(inst.Addr)); ok {
			want = expectWriteOnly(want, res.Block)
		}
		if g, w := canonJSON(norm(irTree(inst.Value), t, false)), canonJSON(norm(want, t, false)); g != w {
			return fmt.Errorf("value %s: got %.300s want %.300s", addr, g, w)
		}
		if g, w := canonJSON(norm(pathTree(inst.Sensitive), t, true)), canonJSON(norm(e.sensitive, t, true)); g != w {
			return fmt.Errorf("sensitive %s: got %.300s want %.300s", addr, g, w)
		}
	}
	return nil
}

// expectWriteOnly marks the write-only attributes of block b unknown in the
// expected tree of one value of b. It reads the schema's write_only flags and
// walks the tree itself, so it does not share the decoder's mask. A block the
// plan has as null stays null, and every element of a list or set block is
// walked.
func expectWriteOnly(tree any, b *schema.Block) any {
	m, ok := tree.(map[string]any)
	if !ok {
		return tree
	}
	out := map[string]any{}
	for k, v := range m {
		out[k] = v
	}
	for name, a := range b.Attributes {
		if a.WriteOnly {
			out[name] = unknownMark
		}
	}
	for name, nb := range b.Blocks {
		switch nb.Nesting {
		case "single", "group":
			out[name] = expectWriteOnly(out[name], nb.Block)
		case "list", "set":
			elems, ok := out[name].([]any)
			if !ok {
				continue
			}
			next := make([]any, len(elems))
			for i, e := range elems {
				next[i] = expectWriteOnly(e, nb.Block)
			}
			out[name] = next
		}
	}
	return out
}

// lookupOf is the name schema.LookupType reads the instance's type under.
func lookupOf(a unit.Addr) string {
	if a.Mode == unit.Data {
		return "data." + a.Type
	}
	return a.Type
}

// declarationsOf indexes the declarations of the configuration of doc by
// address: the variables, module calls and outputs of each module, as the plan
// writes them, but for the outputs of the root, which are its planned outputs.
func declarationsOf(doc *expectDoc) (map[string]map[string]any, error) {
	out := map[string]map[string]any{}
	for name, o := range doc.PlannedValues.Outputs {
		out["output."+name] = map[string]any{"sensitive": o.Sensitive}
	}
	if len(doc.Configuration) == 0 {
		return out, nil
	}
	var cfg struct {
		RootModule map[string]any `json:"root_module"`
	}
	dec := json.NewDecoder(bytes.NewReader(doc.Configuration))
	dec.UseNumber()
	if err := dec.Decode(&cfg); err != nil {
		return nil, err
	}
	var walk func(m map[string]any, prefix string)
	walk = func(m map[string]any, prefix string) {
		for kind, mode := range map[string]string{"variables": "var.", "outputs": "output.", "module_calls": "module."} {
			decls, _ := m[kind].(map[string]any)
			for name, d := range decls {
				decl, _ := d.(map[string]any)
				if kind == "outputs" && prefix == "" {
					for k, v := range decl {
						if k != "sensitive" {
							out["output."+name][k] = v
						}
					}
					continue
				}
				out[prefix+mode+name] = decl
				if kind == "module_calls" {
					child, _ := decl["module"].(map[string]any)
					walk(child, prefix+"module."+name+".")
				}
			}
		}
	}
	walk(cfg.RootModule, "")
	return out, nil
}

// checkDeclaration compares the value of inst, a declaration, with what the
// plan declares for it in declared, and the value of a root output with its
// planned value.
func checkDeclaration(doc *expectDoc, declared map[string]map[string]any, inst *unit.Instance) error {
	addr := inst.Addr.String()
	decl, ok := declared[addr]
	if !ok {
		return fmt.Errorf("addresses: declaration %s is not in the plan", addr)
	}
	str := func(k string) any {
		if s, ok := decl[k].(string); ok && s != "" {
			return s
		}
		return nil
	}
	sensitive, _ := decl["sensitive"].(bool)
	var want map[string]any
	var sens any
	switch inst.Addr.Mode {
	case unit.Variable:
		want = map[string]any{"default": decl["default"], "description": str("description"), "type": unknownMark,
			"sensitive": sensitive, "nullable": unknownMark}
		if sensitive {
			sens = map[string]any{"default": true}
		}
	case unit.Output:
		var value any = unknownMark
		if o := doc.PlannedValues.Outputs[inst.Addr.Name]; len(inst.Addr.Module) == 0 && o.Value != nil {
			dec := json.NewDecoder(bytes.NewReader(o.Value))
			dec.UseNumber()
			if err := dec.Decode(&value); err != nil {
				return fmt.Errorf("output %s: %w", addr, err)
			}
		}
		want = map[string]any{"value": value, "description": str("description"), "sensitive": sensitive}
		if sensitive {
			sens = map[string]any{"value": true}
		}
	case unit.Call:
		want = map[string]any{"source": decl["source"], "version": str("version_constraint"), "count": nil, "for_each": nil}
		for k, attr := range map[string]string{"count_expression": "count", "for_each_expression": "for_each"} {
			if decl[k] != nil {
				want[attr] = unknownMark
			}
		}
	}
	t := inst.Value.Type()
	if g, w := canonJSON(norm(irTree(inst.Value), t, false)), canonJSON(norm(want, t, false)); g != w {
		return fmt.Errorf("declaration %s: got %.300s want %.300s", addr, g, w)
	}
	if g, w := canonJSON(norm(pathTree(inst.Sensitive), t, true)), canonJSON(norm(sens, t, true)); g != w {
		return fmt.Errorf("sensitive declaration %s: got %s want %s", addr, g, w)
	}
	return nil
}

// TestConformancePlans runs the round trip over every conformance case.
func TestConformancePlans(t *testing.T) {
	test.RequireConformancePlans(t)
	files, err := filepath.Glob(filepath.Join(conformanceDir, "*", "*", "plan.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(files) == 0 {
		t.Fatal("no conformance plans: run make conformance-plans")
	}
	for _, f := range files {
		t.Run(strings.TrimPrefix(f, conformanceDir+"/"), func(t *testing.T) {
			data, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			if err := check(data); err != nil {
				t.Error(err)
			}
		})
	}
	for _, row := range driftRows {
		t.Run("drift/"+row.name, func(t *testing.T) {
			data, err := editedPlan(row.file, row.edit)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("panic: %v", r)
				}
			}()
			if !row.malformed {
				if err := check(data); err != nil {
					t.Error(err)
				}
			}
			u, err := Decode(data)
			if err != nil {
				t.Fatal(err)
			}
			if err := row.assert(u); err != nil {
				t.Error(err)
			}
		})
	}
}
