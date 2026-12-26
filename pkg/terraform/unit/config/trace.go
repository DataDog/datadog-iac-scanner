/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package config

import (
	"crypto/rand"
	"encoding/hex"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/hashicorp/hcl/v2/hcldec"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
	"github.com/zclconf/go-cty/cty/function"

	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/tfeval"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/facts"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/schema"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/unit"
)

// The tracer finds the edges of a unit with two evaluations of its module.
//
// The first marks what references read: each attribute of an instance with a
// ref, and each unknown leaf of a variable with open. An unknown attribute
// the instance does not configure may be one the provider sets from what it
// configures, as the output of terraform_data is its input, so its ref is a
// via ref: the edge it gives is via the instance (unit.Edge.Via), whose
// candidates are those of what the instance configures too, resolved when
// read. It is open when what the instance configures is, or when the provider
// may set it from the account (schema.FromAccount). cty
// carries the marks through locals, module calls, expressions and functions,
// so each value of an instance carries the refs it derives from, which are
// its candidates. An unknown value that carries open, or no ref, is open: it
// may be the id of any instance, and a function that drops marks, such as
// hcl's try of an unknown value, cannot make it absent.
//
// The second evaluation replaces each string attribute of an instance that
// the instance does not configure and that the first evaluation leaves
// unknown by a sentinel string of its own. A value that is unknown in the
// first evaluation is certain to the attribute whose sentinel it equals in
// the second, when that attribute is the only replaced one it derives from:
// it then flows from it unchanged, through any foreign key on the way,
// whatever the attribute is at apply. A function or an operator applied to a
// sentinel gives unknown in the second evaluation: lower of a lower-case
// sentinel, or replace of a pattern it does not hold, would leave it as it
// is, and a comparison would decide a condition on it, where apply may give
// another value. A known value is certain to an attribute it derives from and
// equals. Whether the attribute identifies the instance (schema.Identifies)
// does not matter: a reference reads the value of that instance, so the
// value is that instance's, as policy_name = alicloud_ram_policy.p.policy_name
// is the name of p, whatever the provider's identity schema says. Identity
// only decides whether an equal value that is no reference, a literal or a
// value of a plan, names the instance (unit.AddLiterals). A value in a
// representative block, which may not be there, is never certain.
type tracer struct {
	// sentinels is true in the second evaluation.
	sentinels bool
	// addrs holds the address of each instance a ref names, by its text.
	addrs map[string]unit.Addr
	// versions are the provider majors of the unit (facts.Select).
	versions facts.Versions
}

// ref marks a value read from attribute attr of the instance at addr, or
// from the whole instance when attr is "". replaced is true when the second
// evaluation replaces the attribute by its sentinel, and via when the
// instance does not configure the attribute, which may derive from what it
// configures.
type ref struct {
	addr, attr    string
	replaced, via bool
}

// MarkKey is the key of r in the cache key of a module evaluation
// (tfeval.KeyMark): an evaluation with the inputs marked alike is the same.
func (r ref) MarkKey() string {
	return "ref " + strconv.Quote(r.addr) + " " + strconv.Quote(r.attr) + " " + strconv.FormatBool(r.replaced) +
		" " + strconv.FormatBool(r.via)
}

// openMark marks an unknown value read from a variable.
type openMark struct{}

// MarkKey is the key of an open mark in the cache key of a module evaluation.
func (openMark) MarkKey() string { return "open" }

// sentinelPrefix starts every sentinel. It holds a random token of the
// process, so that no string of a configuration holds a sentinel.
var sentinelPrefix = func() string {
	var token [16]byte
	_, _ = rand.Read(token[:])
	return "\x00sentinel " + hex.EncodeToString(token[:]) + " "
}()

// sentinelOf is the string the second evaluation gives attribute attr of the
// instance at addr.
func sentinelOf(addr, attr string) string {
	return sentinelPrefix + addr + " " + attr
}

func (t *tracer) Attributes(r *tfeval.ResolvedResource, attrs map[string]cty.Value) map[string]cty.Value {
	addr := address(r, r.Calls())
	text, lookup := addr.String(), addr.TypeKey()
	major := t.versions.Major(schema.ProviderAddress(lookup))
	t.addrs[text] = addr
	inputsOpen := !t.sentinels && openInputs(r, attrs)
	attrs = withComputed(attrs, lookup, major)
	out := make(map[string]cty.Value, len(attrs))
	for name, v := range attrs {
		_, configured := r.Attributes[name]
		known := v.IsKnown()
		if r.Data && r.Body != nil {
			// main's localdata computes some attributes a data source does not
			// configure, which the decoder has unknown (decodedData).
			_, configured = r.Body.Attributes[name]
			known = known && configured
		}
		replaced := !configured && !known && isString(lookup, major, name)
		r := ref{addr: text, attr: name, replaced: replaced}
		switch {
		case !t.sentinels && !configured && !v.IsKnown():
			r.via = true
			out[name] = v.WithMarks(unconfiguredMarks(r, lookup, major, inputsOpen))
		case !t.sentinels:
			out[name] = v.Mark(r)
		case replaced:
			out[name] = cty.StringVal(sentinelOf(text, name))
		default:
			out[name] = v
		}
	}
	return out
}

// withComputed returns attrs, the attributes tfeval gives an instance of the
// type lookup, with each Computed or Optional attribute of its schema at major that
// attrs lacks, unknown, and each such attribute of the blocks attrs has:
// tfeval gives an instance what it configures and the attributes a static
// read of the module names, so a dynamic read, as each.value.id under a
// for_each of the instances of a block or b.arn in a for over them, read an
// attribute the object did not have, and the body that read it was rejected,
// and with it every instance of its type. Terraform plans a Computed one
// unknown, and an Optional one null or the provider's default (facts), which
// the reference does not know. The tracer marks it as the attributes a static
// read names.
func withComputed(attrs map[string]cty.Value, lookup string, major int) map[string]cty.Value {
	res, ok := schema.LookupType(lookup, major)
	if !ok {
		return attrs
	}
	var out map[string]cty.Value
	set := func(name string, v cty.Value) {
		if out == nil {
			out = make(map[string]cty.Value, len(attrs)+len(res.Block.Attributes))
			maps.Copy(out, attrs)
		}
		out[name] = v
	}
	for name, a := range res.Block.Attributes {
		if _, ok := attrs[name]; !ok && (a.Computed || a.Optional) {
			set(name, cty.UnknownVal(a.ImpliedType()))
		}
	}
	for name, nb := range res.Block.Blocks {
		if v, ok := attrs[name]; ok {
			w, changed := computedUnknown(v, nb.Block, true)
			if l, ok := blockList(w, nb); ok {
				w, changed = l, true
			}
			if changed {
				set(name, w)
			}
		}
	}
	if out == nil {
		return attrs
	}
	return out
}

// blockList is v, the value of the blocks nb as tfeval gives them to a
// reference, as a list of blocks when nb is a list or set of blocks: tfeval
// gives one block as an object, which metadata[0] or metadata.0 indexes in
// Terraform, as in kubernetes_secret.s.metadata[0].name.
func blockList(v cty.Value, nb *schema.NestedBlock) (cty.Value, bool) {
	u, marks := v.Unmark()
	if nb.Nesting != nestingList && nb.Nesting != nestingSet || !u.IsKnown() || u.IsNull() || !u.Type().IsObjectType() {
		return v, false
	}
	return cty.TupleVal([]cty.Value{u}).WithMarks(marks), true
}

// computedUnknown is v, a block of b or a collection of them, with its marks,
// and whether it changed: with add, each Computed or Optional attribute of b
// that v lacks, at any depth of its nested blocks, is unknown, as withComputed adds
// them, and none is added when the elements of a list or set would no longer
// have one type; without add, each Computed attribute v has is unknown, as
// decodedData makes them, but for the sentinel the second evaluation gives
// one, which is what the attribute is at apply.
func computedUnknown(v cty.Value, b *schema.Block, add bool) (cty.Value, bool) {
	u, marks := v.Unmark()
	t := u.Type()
	switch {
	case !u.IsKnown() || u.IsNull():
		return v, false
	case t.IsObjectType():
		w, changed := computedObject(u, b, add)
		if !changed {
			return v, false
		}
		return w.WithMarks(marks), true
	case !t.IsListType() && !t.IsSetType() && !t.IsTupleType() || u.LengthInt() == 0:
		return v, false
	}
	var elems []cty.Value
	changed := false
	for it := u.ElementIterator(); it.Next(); {
		_, e := it.Element()
		w, ok := computedUnknown(e, b, add)
		changed = changed || ok
		elems = append(elems, w)
	}
	switch {
	case !changed:
		return v, false
	case t.IsTupleType():
		return cty.TupleVal(elems).WithMarks(marks), true
	case slices.ContainsFunc(elems[1:], func(e cty.Value) bool { return !e.Type().Equals(elems[0].Type()) }):
		return v, false
	case t.IsListType():
		return cty.ListVal(elems).WithMarks(marks), true
	}
	return cty.SetVal(elems).WithMarks(marks), true
}

// computedObject is computedUnknown on u, a known object of b.
func computedObject(u cty.Value, b *schema.Block, add bool) (cty.Value, bool) {
	attrs := u.AsValueMap()
	if attrs == nil {
		attrs = map[string]cty.Value{}
	}
	changed := false
	for name, a := range b.Attributes {
		e, ok := attrs[name]
		if w, set := computedAttribute(e, ok, a, add); set {
			attrs[name], changed = w, true
		}
	}
	for name, nb := range b.Blocks {
		if e, ok := attrs[name]; ok {
			w, ok := computedUnknown(e, nb.Block, add)
			if l, isList := blockList(w, nb); isList && add {
				w, ok = l, true
			}
			if ok {
				attrs[name], changed = w, true
			}
		}
	}
	if !changed {
		return u, false
	}
	return cty.ObjectVal(attrs), true
}

// computedAttribute is what computedObject sets attribute a to, e when ok,
// and whether it sets it.
func computedAttribute(e cty.Value, ok bool, a *schema.Attribute, add bool) (cty.Value, bool) {
	switch {
	case !ok && add && (a.Computed || a.Optional):
		return cty.UnknownVal(a.ImpliedType()), true
	case ok && !add && a.Computed && !holdsSentinel(e):
		_, m := e.Unmark()
		return cty.UnknownVal(e.Type()).WithMarks(m), true
	}
	return cty.NilVal, false
}

// dependsOn is the meta-argument of what an instance depends on.
const dependsOn = "depends_on"

// openInputs reports whether a value r configures is open. depends_on is not
// what r configures: a data source that depends on a resource reads what its
// arguments name, after the resource.
func openInputs(r *tfeval.ResolvedResource, attrs map[string]cty.Value) bool {
	for name := range r.Attributes {
		if name == dependsOn {
			// What an instance depends on orders its read or its apply,
			// and sets none of its values.
			continue
		}
		_, marks := attrs[name].UnmarkDeepWithPaths()
		for _, m := range marks {
			if m.Marks.Has(openMark{}) {
				return true
			}
		}
	}
	return false
}

func (t *tracer) Instances(r *tfeval.ResolvedResource) cty.Value {
	if t.sentinels {
		return cty.DynamicVal
	}
	addr := address(r, r.Calls())
	t.addrs[addr.String()] = addr
	return cty.DynamicVal.Mark(ref{addr: addr.String()})
}

func (t *tracer) Variable(v cty.Value) cty.Value {
	if t.sentinels || v.IsWhollyKnown() {
		return v
	}
	u, marks := v.UnmarkDeepWithPaths()
	idx := indexMarks(marks)
	out, err := cty.Transform(u, func(p cty.Path, x cty.Value) (cty.Value, error) {
		if !x.IsKnown() && len(idx.refsAt(p)) == 0 {
			return x.Mark(openMark{}), nil
		}
		return x, nil
	})
	if err != nil {
		return v.Mark(openMark{})
	}
	return markWithPaths(out, marks)
}

// Functions gives, in both evaluations, the functions of funcs, with those
// whose result depends on the machine that runs the plan unknown where the
// scan cannot know it (unknownOnHost), and in the second evaluation those that
// give unknown for a sentinel (unknownOfSentinels).
func (t *tracer) Functions(funcs map[string]function.Function) map[string]function.Function {
	out := make(map[string]function.Function, len(funcs))
	for name, f := range funcs {
		if pred, ok := hostDependent[name]; ok {
			f = unknownWhen(f, pred)
		}
		if t.sentinels {
			f = unknownOfSentinels(name, f)
		}
		out[name] = f
	}
	return out
}

// ContextVariables gives terraform.workspace unknown, to every reference,
// a local's included: the workspace is chosen where the plan runs, and tfeval
// binds "default".
func (t *tracer) ContextVariables(vars map[string]cty.Value) map[string]cty.Value {
	if _, ok := vars["terraform"]; !ok {
		return vars
	}
	out := make(map[string]cty.Value, len(vars))
	for name, v := range vars {
		out[name] = v
	}
	out["terraform"] = cty.ObjectVal(map[string]cty.Value{"workspace": cty.UnknownVal(cty.String)})
	return out
}

// hostDependent are the functions whose result depends on the machine that
// runs the plan, by when the scan cannot know it, for the arguments and the
// result the scan's machine gives: fileexists is false for a file the plan's
// pipeline builds before it runs, and pathexpand expands "~" to the home of
// whoever runs it, not the scanner's.
var hostDependent = map[string]func(args []cty.Value, v cty.Value) bool{
	fileExists: func(_ []cty.Value, v cty.Value) bool {
		v, _ = v.Unmark()
		return v.Type() == cty.Bool && v.IsKnown() && !v.IsNull() && v.False()
	},
	"pathexpand": func(args []cty.Value, _ cty.Value) bool {
		if len(args) != 1 {
			return false
		}
		p, _ := args[0].Unmark()
		return p.Type() == cty.String && p.IsKnown() && !p.IsNull() && strings.HasPrefix(p.AsString(), "~")
	},
}

// unknownWhen returns f, whose result is unknown, with the marks of the one f
// gives, when unknown reports so of the arguments and that result.
func unknownWhen(f function.Function, unknown func(args []cty.Value, v cty.Value) bool) function.Function {
	params := f.Params()
	spec := &function.Spec{
		Description: f.Description(),
		Params:      make([]function.Parameter, len(params)),
		Type:        f.ReturnTypeForValues,
		Impl: func(args []cty.Value, ret cty.Type) (cty.Value, error) {
			v, err := f.Call(args)
			if err != nil || !unknown(args, v) {
				return v, err
			}
			_, marks := v.UnmarkDeepWithPaths()
			out := cty.UnknownVal(ret)
			for _, m := range marks {
				out = out.WithMarks(m.Marks)
			}
			return out, nil
		},
	}
	// The wrapper takes every argument as it is, for f to check.
	allowAll := func(p function.Parameter) function.Parameter {
		p.AllowMarked, p.AllowUnknown, p.AllowNull, p.AllowDynamicType = true, true, true, true
		return p
	}
	for i, p := range params {
		spec.Params[i] = allowAll(p)
	}
	if vp := f.VarParam(); vp != nil {
		p := allowAll(*vp)
		spec.VarParam = &p
	}
	return function.New(spec)
}

// Operation gives, in both evaluations, the operation that gives unknown for
// an operand or a result that holds a sentinel, and is op otherwise: no value
// of the first evaluation holds one, since a sentinel holds a token of the
// process (sentinelPrefix). The two evaluations, and those of every root,
// then trace the same syntax, which they share (SyntaxKey).
func (t *tracer) Operation(op *hclsyntax.Operation) *hclsyntax.Operation {
	if w, ok := sentinelOps.Load(op); ok {
		return w.(*hclsyntax.Operation)
	}
	w := &hclsyntax.Operation{Impl: unknownOfSentinels("", op.Impl), Type: op.Type, ShortCircuit: op.ShortCircuit}
	got, _ := sentinelOps.LoadOrStore(op, w)
	w = got.(*hclsyntax.Operation)
	sentinelOps.LoadOrStore(w, w)
	return w
}

// sentinelOps holds the operation Operation gives in place of each operation
// of hclsyntax, and itself, which tfeval may visit again.
var sentinelOps sync.Map // *hclsyntax.Operation -> *hclsyntax.Operation

// SyntaxKey is the key of the syntax t traces (tfeval.SyntaxKeyer): both
// evaluations give the operations of Operation, and their unchosen branches
// by Unchosen, which reads nothing of t, so the evaluations of every root
// share the syntax they trace.
func (t *tracer) SyntaxKey() string { return "config sentinel operations" }

// Unchosen drops the refs and open of v, the branch a conditional does not
// take, which apply does not read.
func (t *tracer) Unchosen(v cty.Value) cty.Value {
	u, marks := v.Unmark()
	keep := cty.ValueMarks{}
	for m := range marks {
		switch m.(type) {
		case ref, openMark:
		default:
			keep[m] = struct{}{}
		}
	}
	return u.WithMarks(keep)
}

// unknownOfSentinels is f, the function name or an operation, but for an
// argument or a result that holds a sentinel, which gives unknown. length of
// a collection reads its structure only, so a count stays known.
func unknownOfSentinels(name string, f function.Function) function.Function {
	return unknownWhen(f, func(args []cty.Value, v cty.Value) bool {
		return holdsSentinel(v) || holdsSentinel(args...) && (name != "length" || len(args) != 1 || args[0].Type() == cty.String)
	})
}

// holdsSentinel reports whether one of vals holds a string with a sentinel.
func holdsSentinel(vals ...cty.Value) bool {
	for _, v := range vals {
		if anyValue(v, func(x cty.Value) bool {
			x, _ = x.Unmark()
			return x.Type() == cty.String && x.IsKnown() && !x.IsNull() && strings.Contains(x.AsString(), sentinelPrefix)
		}) {
			return true
		}
	}
	return false
}

// unconfiguredMarks are the marks of r, an unknown attribute of an instance
// of the type lookup at major that it does not configure: r, and open when what the
// instance configures is (inputsOpen) or the provider may fill it from the
// account. An attribute that identifies the instance (schema.Identifies) is
// that instance's whatever it configures, so inputsOpen does not open it.
func unconfiguredMarks(r ref, lookup string, major int, inputsOpen bool) cty.ValueMarks {
	if inputsOpen && !schema.Identifies(lookup, major, r.attr) || schema.FromAccount(lookup, major, r.attr) {
		return cty.NewValueMarks(r, openMark{})
	}
	return cty.NewValueMarks(r)
}

// isString reports whether attribute attr of the type lookup at major is a string, the
// only kind a sentinel can stand for.
func isString(lookup string, major int, attr string) bool {
	if attr == "id" {
		return true
	}
	res, ok := schema.LookupType(lookup, major)
	if !ok || res.Block.Attributes[attr] == nil {
		return false
	}
	return res.Block.Attributes[attr].ImpliedType() == cty.String
}

// leafEdge is an edge of a decoded value, with the path of the value that
// carries it, and how many replaced refs that value derives from.
type leafEdge struct {
	edge     unit.Edge
	at       cty.Path
	replaced int
}

// bySentinel reports whether le may be certain by its sentinel: the value
// derives from one replaced attribute only, so that a conditional between
// two, such as a conditional on an unknown condition, whose result hcl marks
// with both branches, stays a candidate of each.
func (le *leafEdge) bySentinel() bool { return le.replaced == 1 }

// trace returns the edges and the open paths of v, the decoded value of an
// instance, whose marks are marks.
func (t *tracer) trace(v cty.Value, marks []cty.PathValueMarks) (edges []leafEdge, open [][]string) {
	idx := indexMarks(marks)
	for _, m := range marks {
		refs := idx.refsAt(m.Path)
		replaced := 0
		for _, r := range refs {
			if r.replaced {
				replaced++
			}
		}
		for mark := range m.Marks {
			r, ok := mark.(ref)
			if !ok {
				continue
			}
			to, ok := t.addrs[r.addr]
			if !ok {
				continue
			}
			edges = append(edges, leafEdge{
				edge: unit.Edge{Path: unit.AttrNames(m.Path), To: to, ToAttr: r.attr, Via: r.via}, at: m.Path, replaced: replaced,
			})
		}
	}
	if !anyValue(v, func(x cty.Value) bool { return !x.IsKnown() }) {
		// Most values are wholly known, and have no open path.
		return edges, nil
	}
	_ = cty.Walk(v, func(p cty.Path, x cty.Value) (bool, error) {
		if !x.IsKnown() && (idx.openAt(p) || len(idx.refsAt(p)) == 0) {
			open = append(open, unit.AttrNames(p))
		}
		return x.IsKnown(), nil
	})
	return edges, open
}

// certify decides which edges of the instances of u are certain. pending
// holds what the tracer found in each instance, and sentinels the traced
// value of each instance in the second evaluation, by address, nil when it
// did not run.
func certify(u *unit.Unit, pending map[*unit.Instance]*decoded, sentinels map[string]cty.Value) {
	values := make(map[string]cty.Value, len(u.Instances))
	for _, inst := range u.Instances {
		values[inst.Addr.String()] = inst.Value
	}
	for _, inst := range u.Instances {
		d, ok := pending[inst]
		if !ok {
			continue
		}
		for i := range d.edges {
			le := &d.edges[i]
			e := le.edge
			e.Certain = !inRepresentative(inst, le.at) && certain(le, d.traced, values, sentinels[inst.Addr.String()])
			inst.Edges = append(inst.Edges, e)
		}
	}
}

// certain reports whether the value at le.at of traced, the traced value of an
// instance, flows unchanged from the attribute le names: a known value equal
// to it, or an unknown one equal to its sentinel in sentinel, the traced
// value of the instance in the second evaluation.
func certain(le *leafEdge, traced cty.Value, values map[string]cty.Value, sentinel cty.Value) bool {
	v, err := le.at.Apply(traced)
	switch {
	case err != nil || v.IsNull() || v.Type() != cty.String && v.IsKnown():
		return false
	case v.IsKnown():
		attr, ok := attribute(values[le.edge.To.String()], le.edge.ToAttr)
		return ok && attr == v.AsString()
	case !le.bySentinel() || sentinel == cty.NilVal:
		return false
	}
	sv, err := le.at.Apply(sentinel)
	return err == nil && sv.IsKnown() && !sv.IsNull() && sv.Type() == cty.String &&
		sv.AsString() == sentinelOf(le.edge.To.String(), le.edge.ToAttr)
}

// attribute returns the string at attribute name of v, the value of an
// instance, when it is known.
func attribute(v cty.Value, name string) (string, bool) {
	if v == cty.NilVal || !v.Type().IsObjectType() || !v.Type().HasAttribute(name) {
		return "", false
	}
	a := v.GetAttr(name)
	if !a.IsKnown() || a.IsNull() || a.Type() != cty.String {
		return "", false
	}
	return a.AsString(), true
}

// inRepresentative reports whether p is in a representative block of inst.
func inRepresentative(inst *unit.Instance, p cty.Path) bool {
	return slices.ContainsFunc(inst.Origin.Representatives, func(rep unit.Representative) bool { return p.HasPrefix(rep.Path) })
}

// listSpec is s with every set a list, of attributes and of blocks, so that
// the elements of a set keep their own marks: cty gives a set the marks of its
// elements.
func listSpec(s hcldec.ObjectSpec) hcldec.ObjectSpec {
	out := make(hcldec.ObjectSpec, len(s))
	for name, sp := range s {
		switch sp := sp.(type) {
		case *hcldec.AttrSpec:
			out[name] = &hcldec.AttrSpec{Name: sp.Name, Type: listType(sp.Type), Required: sp.Required}
		case *hcldec.BlockSetSpec:
			out[name] = &hcldec.BlockListSpec{TypeName: sp.TypeName, Nested: listSpec(sp.Nested.(hcldec.ObjectSpec))}
		case *hcldec.BlockListSpec:
			out[name] = &hcldec.BlockListSpec{TypeName: sp.TypeName, Nested: listSpec(sp.Nested.(hcldec.ObjectSpec))}
		case *hcldec.BlockSpec:
			out[name] = &hcldec.BlockSpec{TypeName: sp.TypeName, Nested: listSpec(sp.Nested.(hcldec.ObjectSpec))}
		}
	}
	return out
}

// listType is t with every set a list.
func listType(t cty.Type) cty.Type {
	switch {
	case t.IsSetType() || t.IsListType():
		return cty.List(listType(t.ElementType()))
	case t.IsMapType():
		return cty.Map(listType(t.ElementType()))
	case t.IsObjectType():
		attrs := map[string]cty.Type{}
		for name, at := range t.AttributeTypes() {
			attrs[name] = listType(at)
		}
		var optional []string
		for name := range t.OptionalAttributes() {
			optional = append(optional, name)
		}
		return cty.ObjectWithOptionalAttrs(attrs, optional)
	}
	return t
}

// countAttr is the count meta-argument and fileExists the fileexists function.
const (
	countAttr  = "count"
	fileExists = "fileexists"
)
