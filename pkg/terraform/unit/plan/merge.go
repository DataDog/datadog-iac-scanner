/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package plan

import (
	"encoding/json"
	"slices"
	"strconv"
	"strings"

	tfjson "github.com/hashicorp/terraform-json"
	"github.com/zclconf/go-cty/cty"
	"github.com/zclconf/go-cty/cty/convert"

	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/facts"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/schema"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/unit"
)

// Root is what a plan says of the root module it was made from.
type Root struct {
	// Declares holds the addresses the root module declares, as its
	// configuration writes them: its resources and data sources, such as
	// aws_s3_bucket.b and data.aws_ami.a, and its module calls, variables and
	// outputs, as module.m, var.v and output.o.
	Declares map[string]bool
	// Variables are the values of its variables the plan was made with.
	Variables map[string]cty.Value
	// alone holds, of each instance of the plan whose provider major its
	// version constraints decide, that major and the top-level attributes
	// its block in the configuration writes an expression of (Alone).
	alone map[*unit.Instance]aloneOf
	// prior holds, of each managed instance of the plan that it updates or
	// leaves, its state's value as the plan has it, before decoding: the
	// change's before, or the planned values of one with no change. The
	// service applies the values of the others now (facts.Table.Planned).
	prior map[*unit.Instance]any
}

// aloneOf is the major and the written attributes of an instance (Root.alone),
// with the expressions of its block.
type aloneOf struct {
	major   int
	written map[string]bool
	exprs   map[string]*tfjson.Expression
}

// omits reports whether the configuration of inst, a plan's instance, omits
// the attribute at path: a top-level attribute it writes no expression of, or
// null, or an attribute under blocks it writes only statically, omitted in
// each (staticOmits). A block may be a dynamic one the configuration does
// not show.
func (a aloneOf) omits(inst *unit.Instance, path []string) bool {
	switch {
	case facts.BlockAt(inst.Addr.TypeKey(), a.major, path):
		return false
	case len(path) == 1:
		return !a.written[path[0]]
	}
	v, _ := inst.Value.UnmarkDeep()
	return blocksOmit(a.exprs[path[0]], v, path)
}

// staticOmits reports whether each of blocks, the blocks a configuration
// writes of a block whose plan value is v, omits path, where the plan has one
// element of v for each, a list or a single block: a dynamic block would
// write another, and the elements of a set are not in the order of blocks.
func staticOmits(blocks []map[string]*tfjson.Expression, v cty.Value, path []string) bool {
	var elems []cty.Value
	switch t := v.Type(); {
	case !v.IsKnown() || v.IsNull():
		return false
	case t.IsObjectType():
		elems = []cty.Value{v}
	case t.IsListType():
		elems = v.AsValueSlice()
	}
	if len(elems) != len(blocks) {
		return false
	}
	for i, b := range blocks {
		e := b[path[0]]
		if len(path) == 1 && e != nil || len(path) > 1 && !blocksOmit(e, elems[i], path) {
			return false
		}
	}
	return true
}

// blocksOmit reports whether e, the expression of the block at path[0] of
// obj, an object of a plan, writes its blocks statically and each omits the
// rest of path (staticOmits).
func blocksOmit(e *tfjson.Expression, obj cty.Value, path []string) bool {
	if e == nil || e.NestedBlocks == nil || !obj.IsKnown() || obj.IsNull() || !obj.Type().IsObjectType() ||
		!obj.Type().HasAttribute(path[0]) {
		return false
	}
	return staticOmits(e.NestedBlocks, obj.GetAttr(path[0]), path[1:])
}

// Alone gives the instances of u, the unit of a plan read alone, r its root
// module, the values the service applies that table gives (facts.Table.Planned)
// where the configuration of the plan omits them (aloneOf.omits) and its
// version constraints admit one embedded major of its provider: the plan
// records no provider version, and its configuration shows no dynamic block,
// so a block keeps the plan's value. The configuration is read as its decoder
// reads it (facts.Table.Apply) from the plan's value with each attribute it
// omits null (configView), so that the conditions of a row read what the
// configuration writes and the first row of a path that holds decides it. A
// row with a link condition (facts.Table.Linked), which the decoder reads
// after the others, holds where the attribute is omitted and links certainly
// to an instance that meets it, of an instance the plan creates, as in a
// merged plan (linkedApplied).
func Alone(u *unit.Unit, r *Root, table facts.Table) {
	if r == nil || len(table) == 0 || u.Gaps.Types["*"] {
		return
	}
	omitted := func(inst *unit.Instance, a aloneOf) facts.Proven {
		var cfg *unit.Instance
		return func(path []string, want cty.Value, holds func(cty.Value) (bool, bool)) bool {
			if !a.omits(inst, path) {
				return false
			}
			if cfg == nil {
				cfg = &unit.Instance{Value: table.Apply(inst.Addr.TypeKey(), a.major, nil, a.configView(inst))}
			}
			return proven(inst, cfg)(path, want, holds)
		}
	}
	byAddr := make(map[string]*unit.Instance, len(u.Instances))
	var linked []*unit.Instance
	for _, inst := range u.Instances {
		byAddr[inst.Addr.String()] = inst
		a, ok := r.alone[inst]
		if !ok || u.Gaps.ValuesIncomplete(inst.Addr.TypeKey()) {
			continue
		}
		inst.Value = table.Planned(inst.Addr.TypeKey(), a.major, inst.Value, omitted(inst, a), priorOf(r, inst))
		if inst.Major == a.major && !r.updates(inst) {
			linked = append(linked, inst)
		}
	}
	// After every instance has its rows: a link condition reads the target's.
	for _, inst := range linked {
		target := func(path string) (string, cty.Value, bool) { return u.LinkTarget(byAddr, inst, path) }
		a := r.alone[inst]
		omits := func(path []string, _ cty.Value, _ func(cty.Value) (bool, bool)) bool { return a.omits(inst, path) }
		inst.Value = table.Linked(inst.Addr.TypeKey(), a.major, inst.Value, omits, target)
	}
}

// configView is the value of inst, a plan's instance, as its configuration
// writes it: each top-level attribute it omits null, and under the blocks it
// writes only statically, one for each element of the plan's value
// (staticOmits), each attribute the block omits null.
func (a aloneOf) configView(inst *unit.Instance) cty.Value {
	v, _ := inst.Value.UnmarkDeep()
	res, ok := schema.LookupType(inst.Addr.TypeKey(), a.major)
	if !ok {
		return v
	}
	return viewOf(res.Block, v, func(name string) (bool, []map[string]*tfjson.Expression) {
		if e := a.exprs[name]; e != nil && e.NestedBlocks != nil {
			return true, e.NestedBlocks
		}
		return a.written[name], nil
	})
}

// viewOf is v, an object of block b, with each attribute written reports the
// configuration omits null, and each block it writes statically viewed the
// same way, element by element, where v has one element for each.
func viewOf(b *schema.Block, v cty.Value, written func(name string) (bool, []map[string]*tfjson.Expression)) cty.Value {
	if !v.IsKnown() || v.IsNull() || !v.Type().IsObjectType() {
		return v
	}
	attrs := v.AsValueMap()
	for name, x := range attrs {
		w, blocks := written(name)
		nb := b.Blocks[name]
		switch {
		case nb == nil && b.Attributes[name] != nil && !w:
			attrs[name] = cty.NullVal(x.Type())
		case nb != nil && blocks != nil:
			attrs[name] = viewBlocks(nb, x, blocks)
		}
	}
	return cty.ObjectVal(attrs)
}

// viewBlocks is v, the plan's value of the nested block nb, each element
// viewed with the expressions of the block the configuration writes of it, in
// order, when v is a list or a single block with one element for each. The
// elements of a set are not in the order of blocks, and keep the plan's
// values.
func viewBlocks(nb *schema.NestedBlock, v cty.Value, blocks []map[string]*tfjson.Expression) cty.Value {
	at := func(i int) func(name string) (bool, []map[string]*tfjson.Expression) {
		return func(name string) (bool, []map[string]*tfjson.Expression) {
			e := blocks[i][name]
			if e != nil && e.NestedBlocks != nil {
				return true, e.NestedBlocks
			}
			return e != nil, nil
		}
	}
	switch t := v.Type(); {
	case !v.IsKnown() || v.IsNull():
		return v
	case t.IsObjectType() && len(blocks) == 1:
		return viewOf(nb.Block, v, at(0))
	case t.IsListType() && v.LengthInt() == len(blocks):
		elems := v.AsValueSlice()
		for i := range elems {
			elems[i] = viewOf(nb.Block, elems[i], at(i))
		}
		return cty.ListVal(elems)
	}
	return v
}

// Merge gives the instances of u, the unit of a plan, what root says of them
// that the plan does not show: root is the unit of the root module the plan
// was made from, decoded with the plan's variables. The instances, their
// values, edges and open paths stay the plan's. An instance takes the Origin
// of its instance in root, or of the representative of its block there,
// where its values are written, but its representative blocks: the plan
// shows the blocks a dynamic block generates, which the root has one
// representative of when their number is unknown. It takes the edges of it
// to the instances of u:
// the instance a reference names, which the plan writes without its key. An
// edge root is certain of is taken only when the plan's value at its path is
// unknown or equal to root's: a value the plan knows otherwise is not the one
// root traced. An instance of a type root has a gap of, such as one whose
// values root cannot read, takes only the Origin of the instance of its
// address in root, the block that declares it: no edge, and nothing of a
// representative, which may stand for another declaration. A root that is a gap of every
// type is not merged: the caller reads the plan alone. It returns, for each
// instance of u that took from root, the instance of root it took from.
//
// An instance of a provider whose major root selects, as its instances have
// it (unit.Instance.Major), is decoded with the schema of that major first
// (withMajors). An instance of a type root has no gap of takes the values
// the service applies, which table gives, where the configuration omits
// them (applied), as of a resource the plan creates when pr, what the plan
// says of root, has no state's value of it (Root.prior), and otherwise as
// facts.Table.Planned reads an update.
func Merge(u *unit.Unit, pr *Root, root *unit.Unit, table facts.Table) map[*unit.Instance]*unit.Instance {
	withMajors(u, root)
	from := map[*unit.Instance]*unit.Instance{}
	addrs := make(map[string]bool, len(u.Instances))
	for _, inst := range u.Instances {
		addrs[inst.Addr.String()] = true
	}
	byAddr := make(map[string]*unit.Instance, len(root.Instances))
	var represented []*unit.Instance
	for _, inst := range root.Instances {
		byAddr[inst.Addr.String()] = inst
		if inst.Addr.Maybe() {
			represented = append(represented, inst)
		}
	}
	for _, inst := range u.Instances {
		gap := root.Gaps.Types[inst.Addr.TypeKey()]
		r := byAddr[inst.Addr.String()]
		for _, rep := range represented {
			if r == nil && !gap && represents(&rep.Addr, &inst.Addr) {
				r = rep
			}
		}
		if r == nil {
			continue
		}
		from[inst] = r
		inst.Value = applied(table, inst, r, gap, priorOf(pr, inst))
		inst.Origin.Range = r.Origin.Range
		inst.Origin.Ranges = setRanges(r.Origin.Ranges, r.Value, inst.Value)
		inst.Origin.Documents = setRanges(r.Origin.Documents, r.Value, inst.Value)
		if gap {
			continue
		}
		for i := range r.Edges {
			e := &r.Edges[i]
			if !addrs[e.To.String()] || e.Certain && !agrees(valuesAt(inst.Value, e.Path), valuesAt(r.Value, e.Path)) {
				continue
			}
			inst.Edges = append(inst.Edges, *e)
		}
	}
	linkedApplied(u, pr, table, from)
	return from
}

// linkedApplied sets, in each instance of u, a plan, that took from an
// instance of the root (from), the values of the rows of table with a link
// condition (facts.Table.Linked): where the plan has the attribute unknown,
// the root proves the row's value there as applied reads it (proven), and
// the instance of the plan the attribute certainly links to meets the row's
// condition, of an instance pr has no prior of (Root.prior): a resource the
// plan updates keeps its state's. The root's target alone does not prove it: a
// plan made from another configuration may link elsewhere.
func linkedApplied(u *unit.Unit, pr *Root, table facts.Table, from map[*unit.Instance]*unit.Instance) {
	if len(table) == 0 || len(from) == 0 {
		return
	}
	byAddr := make(map[string]*unit.Instance, len(u.Instances))
	for _, inst := range u.Instances {
		byAddr[inst.Addr.String()] = inst
	}
	for inst, r := range from {
		if inst.Major == 0 || r.Major != inst.Major || pr.updates(inst) || u.Gaps.ValuesIncomplete(inst.Addr.TypeKey()) {
			continue
		}
		target := func(path string) (string, cty.Value, bool) { return u.LinkTarget(byAddr, inst, path) }
		inst.Value = table.Linked(inst.Addr.TypeKey(), inst.Major, inst.Value, proven(inst, r), target)
	}
}

// applied is the value of inst, an instance of a plan, with the values the
// service applies that table gives (facts.Table.Planned) where the plan has
// it unknown and r, its instance in the root, omits it, as of a resource it
// creates, or of one it updates, given prior (Root.prior, facts.Table.Planned), unless the root
// has a gap of its type, whose values it cannot read: the root,
// decoded from the configuration with the same rows, has the row's value at
// every place of its path only when its configuration omits it there, or
// writes null, which Terraform reads as omitted, and a dynamic block writes
// none of it. A plan alone proves it of fewer attributes (Alone): its
// configuration shows no dynamic block, and the major of an instance of no
// root is a guess (planMajors) unless its version constraints decide it.
func applied(table facts.Table, inst, r *unit.Instance, gap bool, prior cty.Value) cty.Value {
	if gap || len(table) == 0 || inst.Major == 0 || r.Major != inst.Major ||
		inst.Addr.Mode != unit.Managed && inst.Addr.Mode != unit.Data {
		return inst.Value
	}
	return table.Planned(inst.Addr.TypeKey(), inst.Major, inst.Value, proven(inst, r), prior)
}

// updates reports whether the plan of r updates or leaves inst, a managed
// instance it has the state's value of (Root.prior).
func (r *Root) updates(inst *unit.Instance) bool {
	_, ok := r.prior[inst]
	return ok
}

// priorOf is the state's value of inst, decoded as inst.Value is, when r has
// one (Root.prior), cty.NilVal when it has none, and unknown when it does not
// decode, which no row's value equals (facts.Table.Planned).
func priorOf(r *Root, inst *unit.Instance) cty.Value {
	raw, ok := r.prior[inst]
	if !ok {
		return cty.NilVal
	}
	v, _, err := decodeAs(inst.Addr.TypeKey(), inst.Major, raw, nil)
	if err != nil {
		return cty.DynamicVal
	}
	return v
}

// proven proves a row omitted in inst, an instance of a plan, from r, its
// instance in the root: the root has the row's value, its unknown fields
// unknown, at each place where the row's conditions hold, and the plan's own
// configuration writes no reference there: a plan made from another
// configuration than the root's may.
func proven(inst, r *unit.Instance) facts.Proven {
	rv, _ := r.Value.UnmarkDeep()
	return func(path []string, want cty.Value, holds func(cty.Value) (bool, bool)) bool {
		if writesReference(inst, path) {
			return false
		}
		n := 0
		for _, obj := range objectsAt(rv, path[:len(path)-1]) {
			ok, known := false, obj.IsKnown()
			if known {
				ok, known = holds(obj)
			}
			switch {
			case !known:
				return false
			case !ok:
				continue
			}
			at := valuesAt(obj, path[len(path)-1:])
			if slices.ContainsFunc(at, func(x cty.Value) bool {
				c, err := convert.Convert(want, x.Type())
				return err != nil || !x.RawEquals(c)
			}) {
				return false
			}
			n += len(at)
		}
		return n > 0
	}
}

// objectsAt returns the objects at path in v, each element of a block list or
// set taken apart, with an unknown value where v has one on the way.
func objectsAt(v cty.Value, path []string) []cty.Value {
	var out []cty.Value
	var walk func(cty.Value)
	walk = func(x cty.Value) {
		switch t := x.Type(); {
		case !x.IsKnown():
			out = append(out, x)
		case x.IsNull():
		case t.IsObjectType():
			out = append(out, x)
		case x.CanIterateElements():
			for it := x.ElementIterator(); it.Next(); {
				_, e := it.Element()
				walk(e)
			}
		}
	}
	for _, x := range valuesAt(v, path) {
		walk(x)
	}
	return out
}

// writesReference reports whether the configuration of inst, a plan's
// instance, writes an expression with references at, above or under path.
// The open values of a block it has no expression for do not count: the
// root, decoded from the configuration, has the row's value there only when
// no dynamic block writes it.
func writesReference(inst *unit.Instance, path []string) bool {
	return slices.ContainsFunc(inst.Referring, func(p []string) bool { return under(p, path) || under(path, p) })
}

// setRanges returns ranges, the Origin.Ranges of an instance of the root whose
// value is rv, keyed for pv, the plan's value of the instance. A set is keyed
// by the order of its elements, which sorts them by their values, and the
// plan's may sort otherwise once it knows a value the root did not: the
// ranges under an element of a set of the root are keyed by the index of the
// element of the plan's set that alone may be it (compatible), and dropped
// when no element or more than one may be, or that element may be another of
// the root's too, so Locate places them on the enclosing step the
// configuration writes. A value with no set keeps ranges. The
// Origin.Documents of the instance, keyed by the same paths, are rekeyed the
// same way.
func setRanges[V any](ranges map[string]V, rv, pv cty.Value) map[string]V {
	if len(ranges) == 0 || !hasSet(rv.Type()) {
		return ranges
	}
	rv, _ = rv.UnmarkDeep()
	pv, _ = pv.UnmarkDeep()
	out := make(map[string]V, len(ranges))
	keys := make([]string, 0, len(ranges))
	for k := range ranges {
		keys = append(keys, k)
	}
	rekeySet(ranges, keys, "", "", rv, pv, out)
	return out
}

// hasSet reports whether t is or holds a set.
func hasSet(t cty.Type) bool {
	switch {
	case t.IsSetType():
		return true
	case t.IsListType() || t.IsMapType():
		return hasSet(t.ElementType())
	case t.IsObjectType():
		for _, at := range t.AttributeTypes() {
			if hasSet(at) {
				return true
			}
		}
	case t.IsTupleType():
		for _, et := range t.TupleElementTypes() {
			if hasSet(et) {
				return true
			}
		}
	}
	return false
}

// rekeySet writes into out the ranges of keys, the keys of ranges at or under
// the payload path spelled rp, at the same path under pp: rv is the root's
// value at rp and pv the plan's at pp, cty.NilVal when the plan has none.
func rekeySet[V any](ranges map[string]V, keys []string, rp, pp string, rv, pv cty.Value, out map[string]V) {
	if w, ok := ranges[rp]; ok {
		out[pp] = w
	}
	t := rv.Type()
	if !hasSet(t) || !rv.IsKnown() || rv.IsNull() {
		for _, k := range keys {
			out[pp+k[len(rp):]] = ranges[k]
		}
		return
	}
	if pv != cty.NilVal && (!pv.IsKnown() || pv.IsNull() || !pv.Type().Equals(t)) {
		pv = cty.NilVal
	}
	if t.IsSetType() {
		if pv != cty.NilVal {
			rekeyElements(ranges, keys, rp, pp, rv, pv, out)
		}
		return
	}
	for _, c := range children(rv, pv) {
		if in := keysUnder(keys, rp+c.seg); len(in) > 0 {
			rekeySet(ranges, in, rp+c.seg, pp+c.seg, c.r, c.p, out)
		}
	}
}

// rekeyElements is rekeySet on rv and pv, known sets of the root and of the
// plan: the keys under each element of rv go under the element of pv
// matchElements pairs it with, or nowhere.
func rekeyElements[V any](ranges map[string]V, keys []string, rp, pp string, rv, pv cty.Value, out map[string]V) {
	re, pe := rv.AsValueSlice(), pv.AsValueSlice()
	for i, j := range matchElements(re, pe) {
		if j >= 0 {
			p := rp + "[" + strconv.Itoa(i) + "]"
			rekeySet(ranges, keysUnder(keys, p), p, pp+"["+strconv.Itoa(j)+"]", re[i], pe[j], out)
		}
	}
}

// keysUnder returns the keys at or under the payload path spelled prefix.
func keysUnder(keys []string, prefix string) []string {
	var in []string
	for _, k := range keys {
		if k == prefix || strings.HasPrefix(k, prefix+".") || strings.HasPrefix(k, prefix+"[") {
			in = append(in, k)
		}
	}
	return in
}

// child is a step of a payload path, spelled seg, and the values of the root
// and of the plan there, cty.NilVal when the plan has none.
type child struct {
	seg  string
	r, p cty.Value
}

// children lists the children of rv, a known object, map, list or tuple of
// the root, and of pv, the plan's value there or cty.NilVal.
func children(rv, pv cty.Value) []child {
	t := rv.Type()
	var out []child
	at := func(seg string, r cty.Value, k cty.Value) {
		p := cty.NilVal
		if pv != cty.NilVal && pv.HasIndex(k).True() {
			p = pv.Index(k)
		}
		out = append(out, child{seg, r, p})
	}
	switch {
	case t.IsObjectType():
		for name := range t.AttributeTypes() {
			p := cty.NilVal
			if pv != cty.NilVal {
				p = pv.GetAttr(name)
			}
			out = append(out, child{"." + strconv.Quote(name), rv.GetAttr(name), p})
		}
	case t.IsMapType():
		for k, r := range rv.AsValueMap() {
			at("."+strconv.Quote(k), r, cty.StringVal(k))
		}
	default:
		for i, r := range rv.AsValueSlice() {
			at("["+strconv.Itoa(i)+"]", r, cty.NumberIntVal(int64(i)))
		}
	}
	return out
}

// matchElements returns, for each element of re, the elements of a set of
// the root, the index of the element of pe, the plan's elements of the set,
// that alone may be it and that may be no other element of re, -1 for none.
func matchElements(re, pe []cty.Value) []int {
	agree := make([][]int, len(re))
	agreed := make([]int, len(pe))
	for i, r := range re {
		for j, p := range pe {
			if compatible(r, p) {
				agree[i] = append(agree[i], j)
				agreed[j]++
			}
		}
	}
	out := make([]int, len(re))
	for i, js := range agree {
		out[i] = -1
		if len(js) == 1 && agreed[js[0]] == 1 {
			out[i] = js[0]
		}
	}
	return out
}

// compatible reports whether r, an element of a set of the root, may be p, an
// element of the plan's: no value both know and set differs. A value one
// leaves unknown, or a set that holds an unknown, whose elements cannot be
// paired, may be anything, and so may two values of different types and a
// null, which may be an attribute the configuration omits and the provider
// plans a default of. A false answer can pair an element with another, so
// compatible errs towards true, which at worst leaves an element unpaired.
func compatible(r, p cty.Value) bool {
	switch {
	case !r.IsKnown() || !p.IsKnown() || !r.Type().Equals(p.Type()) || r.IsNull() || p.IsNull():
		return true
	case r.IsWhollyKnown() && p.IsWhollyKnown() && !hasNull(r) && !hasNull(p):
		return r.Equals(p).True()
	}
	t := r.Type()
	switch {
	case t.IsSetType():
		return true
	case t.IsObjectType() || t.IsListType() || t.IsTupleType() || t.IsMapType():
		return compatibleElements(r, p)
	}
	return r.Equals(p).True()
}

// compatibleElements is compatible on the elements of r and p, a known
// object, list, tuple or map of one type.
func compatibleElements(r, p cty.Value) bool {
	if r.Type().IsObjectType() {
		for name := range r.Type().AttributeTypes() {
			if !compatible(r.GetAttr(name), p.GetAttr(name)) {
				return false
			}
		}
		return true
	}
	if r.LengthInt() != p.LengthInt() {
		return false
	}
	for it := r.ElementIterator(); it.Next(); {
		k, e := it.Element()
		if p.HasIndex(k).False() || !compatible(e, p.Index(k)) {
			return false
		}
	}
	return true
}

// hasNull reports whether v holds a null, which compatible does not compare.
func hasNull(v cty.Value) bool {
	found := false
	_ = cty.Walk(v, func(_ cty.Path, x cty.Value) (bool, error) {
		found = found || x.IsNull()
		return !found, nil
	})
	return found
}

// represents reports whether rep, a representative, stands for a: the same
// block, through the same module calls, each key of rep unknown or a's.
func represents(rep, a *unit.Addr) bool {
	if rep.Mode != a.Mode || rep.Type != a.Type || rep.Name != a.Name || len(rep.Module) != len(a.Module) ||
		!sameKey(rep.Key, a.Key) {
		return false
	}
	for i, s := range rep.Module {
		if s.Name != a.Module[i].Name || !sameKey(s.Key, a.Module[i].Key) {
			return false
		}
	}
	return true
}

// sameKey reports whether an instance of rep, a key of a representative, may
// have key k: rep is unknown, or both are none or equal.
func sameKey(rep, k *cty.Value) bool {
	switch {
	case rep == nil || k == nil:
		return rep == nil && k == nil
	case !rep.IsKnown():
		return true
	}
	return rep.RawEquals(*k)
}

// agrees reports whether the values of the plan, ps, are each unknown or
// equal to the one of the root at the same place, rs: valuesAt of both at one
// path. A plan that does not know a list on the path does not know how many
// values are under it.
func agrees(ps, rs []cty.Value) bool {
	if len(ps) != len(rs) {
		return slices.ContainsFunc(ps, func(p cty.Value) bool { return !p.IsKnown() })
	}
	for i, p := range ps {
		p, _ = p.UnmarkDeep()
		r, _ := rs[i].UnmarkDeep()
		if p.IsKnown() && !agreesKnown(p, r) {
			return false
		}
	}
	return true
}

// agreesKnown reports whether r, a value of the root, is p, a known value of
// the plan, at each place p knows.
func agreesKnown(p, r cty.Value) bool {
	switch {
	case !r.IsKnown() || !p.Type().Equals(r.Type()) && !p.IsNull():
		return false
	case p.IsWhollyKnown() && r.IsWhollyKnown():
		return p.Equals(r).True()
	case p.IsNull() || r.IsNull() || p.Type().IsSetType():
		return p.IsNull() && r.IsNull()
	}
	return agreesElements(p, r)
}

// agreesElements is agreesKnown on the elements of p and r, a known list,
// tuple, map or object.
func agreesElements(p, r cty.Value) bool {
	if !p.CanIterateElements() || p.LengthInt() != r.LengthInt() {
		return false
	}
	for it := p.ElementIterator(); it.Next(); {
		k, pe := it.Element()
		var re cty.Value
		switch {
		case p.Type().IsObjectType():
			re = r.GetAttr(k.AsString())
		case r.HasIndex(k).True():
			re = r.Index(k)
		default:
			return false
		}
		if pe.IsKnown() && !agreesKnown(pe, re) {
			return false
		}
	}
	return true
}

// withMajors decodes again each resource and data source instance of u, the
// unit of a plan, whose provider root, the unit of its root module, has
// instances of a major, with the schema of that major: a plan does not record
// the versions of its providers, so decodeInstance decodes it with the pinned
// ones. A provider root selects no major of (0) keeps them, and so does an
// instance whose type that major has no schema of, or whose value does not
// decode with it.
func withMajors(u, root *unit.Unit) {
	majors := map[string]int{}
	for _, inst := range root.Instances {
		if inst.Major != 0 {
			majors[schema.ProviderAddress(inst.Addr.TypeKey())] = inst.Major
		}
	}
	if len(majors) == 0 {
		return
	}
	for _, inst := range u.Instances {
		m := majors[schema.ProviderAddress(inst.Addr.TypeKey())]
		if inst.Addr.Mode != unit.Managed && inst.Addr.Mode != unit.Data || m == 0 || m == inst.Major {
			continue
		}
		if redecode(inst, m) {
			inst.Major = m
		}
	}
}

// redecode decodes inst, an instance of a plan, with the schema of major m,
// and reports whether it now has m: not when m has no schema of its type, the
// value does not decode with it, or a path inst marks sensitive reaches its
// value but not the new one, whose nesting differs there.
func redecode(inst *unit.Instance, m int) bool {
	lookup := inst.Addr.TypeKey()
	was, _ := schema.LookupType(lookup, inst.Major)
	now, ok := schema.LookupType(lookup, m)
	switch {
	case !ok:
		return false
	case now == was:
		return true
	}
	after, mask := planTree(inst.Value)
	v, _, err := decodeAs(lookup, m, after, mask)
	if err != nil || !v.IsKnown() || v.IsNull() || slices.ContainsFunc(inst.Sensitive, func(p cty.Path) bool {
		_, before := p.Apply(inst.Value)
		_, after := p.Apply(v)
		return before == nil && after != nil
	}) {
		return false
	}
	inst.Value = v
	return true
}

// planTree returns v, a value a plan was decoded to, as the plan writes it:
// its after, with numbers as json.Number, and its after_unknown, which
// decodeValue reads back to v.
func planTree(v cty.Value) (after, mask any) {
	switch {
	case !v.IsKnown():
		return nil, true
	case v.IsNull():
		return nil, nil
	}
	t := v.Type()
	switch {
	case t.IsObjectType() || t.IsMapType():
		return objectTree(v)
	case t.IsListType() || t.IsSetType() || t.IsTupleType():
		return collectionTree(v)
	}
	switch t {
	case cty.String:
		return v.AsString(), nil
	case cty.Bool:
		return v.True(), nil
	case cty.Number:
		return json.Number(v.AsBigFloat().Text('f', -1)), nil
	}
	return nil, nil
}

// objectTree is planTree of v, a known object or map.
func objectTree(v cty.Value) (after, mask any) {
	out, masks := map[string]any{}, map[string]any{}
	for it := v.ElementIterator(); it.Next(); {
		k, e := it.Element()
		a, m := planTree(e)
		out[k.AsString()] = a
		if m != nil {
			masks[k.AsString()] = m
		}
	}
	if len(masks) == 0 {
		return out, nil
	}
	return out, masks
}

// collectionTree is planTree of v, a known list, set or tuple.
func collectionTree(v cty.Value) (after, mask any) {
	out, masks, unknown := []any{}, []any{}, false
	for it := v.ElementIterator(); it.Next(); {
		_, e := it.Element()
		a, m := planTree(e)
		out = append(out, a)
		if m == nil {
			m = false
		}
		masks, unknown = append(masks, m), unknown || m != false
	}
	if !unknown {
		return out, nil
	}
	return out, masks
}
