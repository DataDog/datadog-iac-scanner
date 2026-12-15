/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package plan

import (
	"slices"
	"strconv"
	"strings"

	"github.com/zclconf/go-cty/cty"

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
func Merge(u, root *unit.Unit) map[*unit.Instance]*unit.Instance {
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
	return from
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
