/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package project

import (
	"encoding/json"
	"strings"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/zclconf/go-cty/cty"

	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/schema"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/unit"
)

// Value returns the document for u, as the value Rego reads. Each instance is
// resources[type][address] =
// {id, type, attrs, computed, _unknowns, _maybe}: type is the
// resource type, "data.<type>" for a data source and the pseudo type of a
// declaration (unit.Addr.Declaration), and address is Terraform's address text. attrs holds the plan's
// values, with the unknown ones left out. computed holds the keys derived from
// them (see derive). _unknowns has the unknown leaves of attrs and computed, in
// the shape of attrs: a single block's mask is a one-element array, as its
// value is, not the object after_unknown has. _maybe is true for a representative, which may
// stand for no instance (unit.Addr.Maybe). _representatives lists the paths of
// the representative blocks of the instance (unit.Representative), each of
// which stands for blocks whose number is unknown. _edges and _open are the
// references of the instance (see linkValues). _partial lists its unknown strings
// whose start or end is known (unit.Partial), which only the starts_with and
// ends_with of scoped.rego read.
// _incomplete.types names the types the unit may not have read completely, and
// _incomplete.open_in the open paths of the instances of each type. _literals
// indexes the literal links of the unit (see linkValues). attrs is
// empty for an instance of a type whose values may be incomplete.
//
// It is built as OPA values: a scan evaluates its results rules on it, and
// building it as Go maps to convert it after cost about as much again. The
// values of attrs and their masks, which are most of a document, are
// converted from cty here; the keys derive computes and the small lists of
// an instance are converted with ast.InterfaceToValue.
func Value(u *unit.Unit) (ast.Value, error) {
	idx := &unitIndex{byAddr: make(map[string]*unit.Instance, len(u.Instances)), gaps: u.Gaps}
	for _, inst := range u.Instances {
		idx.byAddr[inst.Addr.String()] = inst
	}
	resources := map[string]*ast.Term{}
	var typeOrder []string
	docs := map[string]*valueDoc{}
	var order []*valueDoc
	for _, inst := range u.Instances {
		typ := inst.Addr.TypeKey()
		byAddr, ok := resources[typ]
		if !ok {
			byAddr = ast.ObjectTerm()
			resources[typ] = byAddr
			typeOrder = append(typeOrder, typ)
		}
		doc, err := instanceValue(inst, typ, idx)
		if err != nil {
			return nil, err
		}
		addr := inst.Addr.String()
		if old, ok := docs[addr]; ok {
			// An address has the document of its last instance, which
			// the links of both instances write into.
			old.dropped = true
		}
		docs[addr], doc.byAddr = doc, byAddr
		order = append(order, doc)
	}
	openIn, literals := linkValues(u, docs, idx.byAddr)
	for _, doc := range order {
		if !doc.dropped {
			doc.byAddr.Value.(ast.Object).Insert(ast.StringTerm(doc.addr), doc.term())
		}
	}
	byType := ast.NewObject()
	for _, typ := range typeOrder {
		byType.Insert(ast.StringTerm(typ), resources[typ])
	}
	types := ast.NewObject()
	for t, gap := range u.Gaps.Types {
		if gap {
			types.Insert(ast.StringTerm(t), ast.BooleanTerm(true))
		}
	}
	// A type the "*" gap does not make incomplete has false (Gaps.Settled):
	// the values of its instances are read, not its instances.
	for t := range u.Gaps.Settled {
		if u.Gaps.Types["*"] && !u.Gaps.Types[t] {
			types.Insert(ast.StringTerm(t), ast.BooleanTerm(false))
		}
	}
	return ast.NewObject(
		ast.Item(ast.StringTerm("resources"), ast.NewTerm(byType)),
		ast.Item(ast.StringTerm("_incomplete"), ast.ObjectTerm(
			ast.Item(ast.StringTerm("types"), ast.NewTerm(types)),
			ast.Item(ast.StringTerm("open_in"), ast.NewTerm(openIn)),
		)),
		ast.Item(ast.StringTerm("_literals"), ast.NewTerm(literals)),
	), nil
}

// valueDoc is the document of an instance while Value builds it: its fields
// but _edges and _open, which the links of the unit fill.
type valueDoc struct {
	addr         string
	fields       [][2]*ast.Term
	out, in      []*ast.Term
	literal, ids []*ast.Term
	open         []*ast.Term
	byAddr       *ast.Term
	dropped      bool
}

func (d *valueDoc) term() *ast.Term {
	items := make([][2]*ast.Term, 0, len(d.fields)+2)
	items = append(items, d.fields...)
	items = append(items,
		ast.Item(ast.StringTerm("_edges"), ast.ObjectTerm(
			ast.Item(ast.StringTerm("out"), ast.ArrayTerm(d.out...)),
			ast.Item(ast.StringTerm("in"), ast.ArrayTerm(d.in...)),
			ast.Item(ast.StringTerm("literal"), ast.ArrayTerm(d.literal...)),
			ast.Item(ast.StringTerm("ids"), ast.ArrayTerm(d.ids...)),
		)),
		ast.Item(ast.StringTerm("_open"), ast.ArrayTerm(d.open...)),
	)
	return ast.ObjectTerm(items...)
}

// instanceValue is the document of inst, an object of its schema's block,
// but its _edges and _open.
func instanceValue(inst *unit.Instance, typ string, idx *unitIndex) (*valueDoc, error) {
	computed, computedUnknowns := map[string]any{}, map[string]any{}
	var block *schema.Block
	if r, ok := schema.LookupType(typ, inst.Major); ok {
		block = r.Block
	}
	attrs, masks, _ := objectValue(inst.Value, block)
	if idx.gaps.ValuesIncomplete(typ) {
		// The values of the type may be incomplete: value(…) is undefined
		// over them, and so is a ref under attrs.
		attrs = ast.ObjectTerm()
	}
	unknowns := masks
	if unknowns == nil {
		unknowns = ast.ObjectTerm()
	}
	if block != nil {
		derive(inst, block, idx, computed, computedUnknowns)
	}
	// The payload paths of the representatives, and the partial strings as
	// {path, prefix, suffix}, path being their path in attrs.
	reps, parts := []any{}, []any{}
	for _, r := range inst.Origin.Representatives {
		reps = append(reps, r.Payload)
	}
	for _, p := range inst.Partial {
		parts = append(parts, map[string]any{"path": []any{p.Name}, "prefix": p.Prefix, "suffix": p.Suffix})
	}
	var small [4]ast.Value
	for i, v := range []any{computed, computedUnknowns, reps, parts} {
		val, err := ast.InterfaceToValue(v)
		if err != nil {
			return nil, err
		}
		small[i] = val
	}
	addr := inst.Addr.String()
	return &valueDoc{addr: addr, fields: [][2]*ast.Term{
		ast.Item(ast.StringTerm("id"), ast.StringTerm(addr)),
		ast.Item(ast.StringTerm("type"), ast.StringTerm(typ)),
		ast.Item(ast.StringTerm("attrs"), attrs),
		ast.Item(ast.StringTerm("computed"), ast.NewTerm(small[0])),
		ast.Item(ast.StringTerm("_unknowns"), ast.ObjectTerm(
			ast.Item(ast.StringTerm("attrs"), unknowns),
			ast.Item(ast.StringTerm("computed"), ast.NewTerm(small[1])),
		)),
		ast.Item(ast.StringTerm("_maybe"), ast.BooleanTerm(inst.Addr.Maybe())),
		ast.Item(ast.StringTerm("_representatives"), ast.NewTerm(small[2])),
		ast.Item(ast.StringTerm("_partial"), ast.NewTerm(small[3])),
	}}, nil
}

// linkValues sets the _edges and _open of the document of each instance of
// u, docs keyed by address, and returns _incomplete.open_in and _literals.
// byAddr holds the instances of u by address.
//
// _edges.out lists each edge of an instance as {path, to, type, certain}: the
// attribute path of the referring value, the address and type of the target,
// and whether the target is certain. An edge via its target (unit.Edge.Via)
// has via true and through, the path of the target whose links it has too.
// _edges.in lists the same edges on their target, as {path, from, type,
// certain, via, through} with the referring instance and its type. An edge is
// certain only when its target may not be missing, and an in edge only when
// its referrer may not be missing either: an instance that may not exist
// refers to its targets in each instance that exists, but a target is not
// certain to be referred to by it. An edge to an address the unit has no
// instance of is only an out edge.
//
// _edges.literal lists the literals of an instance (unit.Literal) as {path,
// value, referring}, but those at a join's key path (joinedPath), which the
// join links, and _edges.ids the strings that may name it (unit.NamesOf) and
// that a literal of the unit has. _literals[value] is {to, from}: the
// instances the string may name, as {to, type, attr} with the attribute that has it, and the literals that have it, as {from, type,
// path, referring}. links resolves them, and the via edges, when it reads them.
//
// _open lists the open paths of an instance, and open_in[type] those of the
// instances of type, each once. The edges and open paths of an instance are
// those of its references and of the join keys (instanceLinks).
func linkValues(u *unit.Unit, docs map[string]*valueDoc, byAddr map[string]*unit.Instance) (openIn, literals ast.Object) {
	openInByType := map[string][]*ast.Term{}
	var openTypes []string
	seen := map[string]bool{}
	joined := joinLinks(u, byAddr)
	// The terms the edges share, which the edges of a join that many
	// instances share a key of repeat (edgeTerms).
	terms := &edgeTerms{strings: map[string]*ast.Term{}, paths: map[string]*ast.Term{}}
	for _, inst := range u.Instances {
		from, typ := inst.Addr.String(), inst.Addr.TypeKey()
		doc := docs[from]
		edges, open := instanceLinks(inst, joined)
		for i := range edges {
			e := &edges[i]
			to := e.To.String()
			certain := e.Certain && !e.To.Maybe()
			doc.out = append(doc.out, terms.edge("to", to, e.To.TypeKey(), e, certain))
			if target, ok := docs[to]; ok {
				target.in = append(target.in, terms.edge("from", from, typ, e, certain && !inst.Addr.Maybe()))
			}
		}
		for _, p := range open {
			doc.open = append(doc.open, pathValue(p))
			if key := typ + "\x00" + strings.Join(p, "\x00"); !seen[key] {
				seen[key] = true
				if _, ok := openInByType[typ]; !ok {
					openTypes = append(openTypes, typ)
				}
				openInByType[typ] = append(openInByType[typ], pathValue(p))
			}
		}
	}
	openIn = ast.NewObject()
	for _, typ := range openTypes {
		openIn.Insert(ast.StringTerm(typ), ast.ArrayTerm(openInByType[typ]...))
	}
	return openIn, literalValues(u, docs)
}

// edgeTerms are the string and path terms of the edges of a payload, each
// made once: terms are not changed once built, so the edges share them.
type edgeTerms struct {
	strings, paths map[string]*ast.Term
}

func (t *edgeTerms) str(s string) *ast.Term {
	if term, ok := t.strings[s]; ok {
		return term
	}
	term := ast.StringTerm(s)
	t.strings[s] = term
	return term
}

func (t *edgeTerms) path(p []string) *ast.Term {
	key := strings.Join(p, "\x00")
	if term, ok := t.paths[key]; ok {
		return term
	}
	term := pathValue(p)
	t.paths[key] = term
	return term
}

// edge is e as an edge of _edges, whose peer, "to" or "from", is addr of the
// type typ.
func (t *edgeTerms) edge(peer, addr, typ string, e *unit.Edge, certain bool) *ast.Term {
	items := [][2]*ast.Term{
		ast.Item(t.str("path"), t.path(e.Path)),
		ast.Item(t.str(peer), t.str(addr)),
		ast.Item(t.str("type"), t.str(typ)),
		ast.Item(t.str("certain"), ast.BooleanTerm(certain)),
	}
	if e.Via {
		items = append(items,
			ast.Item(t.str("via"), ast.BooleanTerm(true)),
			ast.Item(t.str("through"), t.path(e.Through)))
	}
	return ast.ObjectTerm(items...)
}

// literalValues sets _edges.literal and _edges.ids of the documents of the
// instances of u, and returns _literals (see linkValues).
func literalValues(u *unit.Unit, docs map[string]*valueDoc) ast.Object {
	type entry struct{ to, from []*ast.Term }
	byValue := map[string]*entry{}
	var values []string
	for _, inst := range u.Instances {
		from := inst.Addr.String()
		for _, l := range inst.Literals {
			if joinedPath(inst.Addr.TypeKey(), l.Path) {
				continue
			}
			e := byValue[l.Value]
			if e == nil {
				e = &entry{}
				byValue[l.Value] = e
				values = append(values, l.Value)
			}
			e.from = append(e.from, ast.ObjectTerm(
				ast.Item(ast.StringTerm("from"), ast.StringTerm(from)),
				ast.Item(ast.StringTerm("type"), ast.StringTerm(inst.Addr.TypeKey())),
				ast.Item(ast.StringTerm("path"), pathValue(l.Path)),
				ast.Item(ast.StringTerm("referring"), ast.BooleanTerm(l.Referring)),
			))
			docs[from].literal = append(docs[from].literal, ast.ObjectTerm(
				ast.Item(ast.StringTerm("path"), pathValue(l.Path)),
				ast.Item(ast.StringTerm("value"), ast.StringTerm(l.Value)),
				ast.Item(ast.StringTerm("referring"), ast.BooleanTerm(l.Referring)),
			))
		}
	}
	if len(byValue) == 0 {
		return ast.NewObject()
	}
	for value, targets := range unit.NamesOf(u) {
		e := byValue[value]
		if e == nil {
			continue
		}
		added := map[string]bool{}
		for _, t := range targets {
			to := t.Addr.String()
			e.to = append(e.to, ast.ObjectTerm(
				ast.Item(ast.StringTerm("to"), ast.StringTerm(to)),
				ast.Item(ast.StringTerm("type"), ast.StringTerm(t.Addr.TypeKey())),
				ast.Item(ast.StringTerm("attr"), ast.StringTerm(t.Attr)),
			))
			if doc, ok := docs[to]; ok && !added[to] {
				added[to] = true
				doc.ids = append(doc.ids, ast.StringTerm(value))
			}
		}
	}
	out := ast.NewObject()
	for _, v := range values {
		e := byValue[v]
		out.Insert(ast.StringTerm(v), ast.ObjectTerm(
			ast.Item(ast.StringTerm("to"), ast.ArrayTerm(e.to...)),
			ast.Item(ast.StringTerm("from"), ast.ArrayTerm(e.from...)),
		))
	}
	return out
}

// pathValue is the value of an attribute path.
func pathValue(path []string) *ast.Term {
	out := make([]*ast.Term, len(path))
	for i, n := range path {
		out[i] = ast.StringTerm(n)
	}
	return ast.ArrayTerm(out...)
}

// trueTerm is the mask of an unknown value, and falseTerm of an element of a
// collection with no unknown.
var trueTerm, falseTerm = ast.BooleanTerm(true), ast.BooleanTerm(false)

// convertValue returns the payload of v, the value of an attribute or of an
// element of a block collection. b is the block schema when v is an object of
// a block, and nil for an attribute value. mask has the unknown leaves of v in
// the shape of its payload, as _unknowns needs: true for an unknown value, and
// nil when there are none. A single block's mask is wrapped in an array, as
// the block's payload is. present is false when v contributes no value: it is
// unknown or null.
func convertValue(v cty.Value, b *schema.Block) (out, mask *ast.Term, present bool) {
	switch {
	case !v.IsKnown():
		return nil, trueTerm, false
	case v.IsNull():
		return nil, nil, false
	case v.Type().IsObjectType() || v.Type().IsMapType():
		return objectValue(v, b)
	case v.Type().IsListType() || v.Type().IsSetType() || v.Type().IsTupleType():
		return collectionValue(v, b)
	}
	switch v.Type() {
	case cty.String:
		return ast.StringTerm(v.AsString()), nil, true
	case cty.Bool:
		return ast.BooleanTerm(v.True()), nil, true
	}
	// A number keeps every digit Terraform has.
	return ast.NumberTerm(json.Number(v.AsBigFloat().Text('f', -1))), nil, true
}

// objectValue converts an object or a map. Within a block, an attribute the
// block names as a nested block goes through blockValueOf; any other
// attribute is an attribute value. The mask is nil when no leaf is unknown.
// It reads the attributes of a known object in the order of their names as
// its iterator gives them, which keysOf sorts them in, and without the
// normalization of the name GetAttr makes.
func objectValue(v cty.Value, b *schema.Block) (out, mask *ast.Term, present bool) {
	var fields, masks [][2]*ast.Term
	add := func(name string, child cty.Value) {
		var o, m *ast.Term
		var ok bool
		if nb, isBlock := schema.NestedBlockOf(b, name); isBlock {
			o, m, ok = blockValueOf(child, nb)
		} else {
			o, m, ok = convertValue(child, nil)
		}
		key := ast.StringTerm(name)
		if ok {
			fields = append(fields, ast.Item(key, o))
		}
		if m != nil {
			masks = append(masks, ast.Item(key, m))
		}
	}
	if v.Type().IsObjectType() && v.IsKnown() && !v.IsNull() {
		fields = make([][2]*ast.Term, 0, len(v.Type().AttributeTypes()))
		for it := v.ElementIterator(); it.Next(); {
			k, child := it.Element()
			add(k.AsString(), child)
		}
	} else {
		for _, name := range keysOf(v) {
			add(name, childOf(v, name))
		}
	}
	if len(masks) == 0 {
		return ast.ObjectTerm(fields...), nil, true
	}
	return ast.ObjectTerm(fields...), ast.ObjectTerm(masks...), true
}

// blockValueOf converts the value of a nested block. A single or group block
// is one object, and a list or set block is a collection of objects. Each
// becomes an array, so a single block is an array of one. No embedded schema
// has a map of blocks (TestEmbeddedSchemasHaveOnlyDecodedShapes). An empty
// list of blocks is dropped; an empty attribute list is not a block and stays
// [].
//
// The plan's value keeps its own type when it drifts from the schema's
// nesting, as when an older provider wrote a single block as a list: the
// value's type, not the nesting, picks the conversion.
func blockValueOf(v cty.Value, nb *schema.NestedBlock) (out, mask *ast.Term, present bool) {
	t := v.Type()
	isObject := t.IsObjectType() || t.IsMapType()
	switch {
	case !v.IsKnown():
		return nil, trueTerm, false
	case v.IsNull():
		return nil, nil, false
	case !isObject && !t.IsListType() && !t.IsSetType() && !t.IsTupleType():
		return convertValue(v, nil)
	case isObject:
		obj, m, _ := objectValue(v, nb.Block)
		if m != nil {
			m = ast.ArrayTerm(m)
		}
		return ast.ArrayTerm(obj), m, true
	case v.LengthInt() == 0:
		return nil, nil, false
	}
	return collectionValue(v, nb.Block)
}

// collectionValue converts a list, set or tuple, whose elements are of the
// block b, or attribute values when b is nil. An unknown or null element is
// null in the payload, so the indexes of the other elements stay aligned.
func collectionValue(v cty.Value, b *schema.Block) (out, mask *ast.Term, present bool) {
	slice := v.AsValueSlice()
	elems := make([]*ast.Term, 0, len(slice))
	masks := make([]*ast.Term, 0, len(slice))
	for _, e := range slice {
		o, m, ok := convertValue(e, b)
		if !ok {
			o = ast.NullTerm()
		}
		elems, masks = append(elems, o), append(masks, m)
	}
	return ast.ArrayTerm(elems...), wrapList(masks, falseTerm, ast.ArrayTerm), true
}
