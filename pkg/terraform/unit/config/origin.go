/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package config

import (
	"slices"
	"strconv"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hcldec"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
	"github.com/zclconf/go-cty/cty/convert"

	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/schema"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/unit"
)

// Locate returns the range that writes the value at path, a path of the
// payload of inst, which Decode built: that of the deepest step of path the
// configuration writes, or the range of the block that declares inst when it
// writes none of them, as for a Computed attribute. Its file is the one that
// writes the step, an override file included. A step that names blocks with
// no index after it, as ["ingress"] or ["ingress", "cidr_blocks"], is on the
// block the configuration writes, the first of them when it writes several
// (firstElement).
//
// A path into a JSON document an attribute holds, which a rule reads at the
// attribute or at its computed <attribute>_doc, is on the line of the deepest
// step of it the document writes, a key or an element, when the
// configuration writes the document as jsonencode of constructors or as the
// JSON text of a template (locateDocument), and else on the attribute's, as
// for a document a data source renders or one of a Terraform JSON file. The
// path reads the document as computed has it: a key in another case, as a
// condition key is lower-case, and the element 0 of a value that is no array
// are found.
//
// An override file, a dynamic block, a map key and a multi-line value each
// have their own range. Of several blocks, the first is in the file that
// declares the resource, then in source order. A path at ["provisioner"],
// the blocks of computed.provisioners, is on the provisioner block, the first
// without an index, an argument of one on its line, and a connection block
// on its own (metaOrigin); a plan has them in the configuration of the
// instance's block (provisionerPointer). The region of the finding, and the
// point a fix of a missing attribute goes, the end of the block, are the
// Terraform detector's (DetectKindLine.LocateLine), as for a legacy finding.
func Locate(inst *unit.Instance, path []any) hcl.Range {
	if r, ok := locateDocument(inst, path); ok {
		return r
	}
	path = attributeOfDocument(inst, path)
	for n := len(path); n > 0; n-- {
		key := unit.PathKey(path[:n])
		if w, ok := inst.Origin.Ranges[key]; ok {
			return w.Range
		}
		if _, name := path[n-1].(string); name && (n == len(path) || !isIndex(path[n])) {
			if r, ok := firstElement(inst, key); ok {
				return r
			}
		}
	}
	return inst.Origin.Range
}

// metaOrigin records in o where meta, the meta-arguments of an instance's
// block, writes its provisioner and connection blocks, which no schema has:
// each block at ["provisioner", i] and ["connection", 0], in the order of the
// instance's provisioners, each argument of one under it, and the connection
// of a provisioner at ["provisioner", i, "connection", 0]. A rule reads a
// provisioner in computed.provisioners and reports it at ["provisioner"],
// the name of its block, which no fix writes: no range is exact.
func metaOrigin(meta *hcl.BodyContent, o *unit.Origin) {
	if meta == nil {
		return
	}
	n := 0
	for _, b := range meta.Blocks {
		switch b.Type {
		case blockProvisioner:
			at := []any{blockProvisioner, n}
			n++
			o.Ranges[unit.PathKey(at)] = unit.Written{Range: b.DefRange}
			content, rest, _ := b.Body.PartialContent(provisionerSchema)
			recordArguments(rest, at, o)
			for _, c := range content.Blocks {
				conn := append(slices.Clip(at), blockConnection, 0)
				o.Ranges[unit.PathKey(conn)] = unit.Written{Range: c.DefRange}
				recordArguments(c.Body, conn, o)
			}
		case blockConnection:
			at := []any{blockConnection, 0}
			o.Ranges[unit.PathKey(at)] = unit.Written{Range: b.DefRange}
			recordArguments(b.Body, at, o)
		}
	}
}

// recordArguments records in o the range of each argument of body, a block
// at path.
func recordArguments(body hcl.Body, path []any, o *unit.Origin) {
	attrs, _ := body.JustAttributes()
	for name, a := range attrs {
		o.Ranges[unit.PathKey(append(slices.Clip(path), name))] = unit.Written{Range: a.Range}
	}
}

// isIndex reports whether step is an index of a path, as PathKey spells it.
func isIndex(step any) bool {
	return strings.HasPrefix(unit.PathKey([]any{step}), "[")
}

// firstElement returns the range of the element of the list or set of blocks
// at key, a PathKey, that the configuration writes first: in the file that
// declares inst before any other, else in the first file by name, then
// first in its file. It reads the elements from the first on, up to one the
// configuration does not write, as an element of a set a dynamic block
// writes. ok is false when the configuration does not write the first.
func firstElement(inst *unit.Instance, key string) (hcl.Range, bool) {
	var first hcl.Range
	found := false
	decl := inst.Origin.Range.Filename
	before := func(a, b hcl.Range) bool {
		if a.Filename != b.Filename {
			if a.Filename == decl || b.Filename == decl {
				return a.Filename == decl
			}
			return a.Filename < b.Filename
		}
		return a.Start.Byte < b.Start.Byte
	}
	for i := 0; ; i++ {
		w, ok := inst.Origin.Ranges[key+"["+strconv.Itoa(i)+"]"]
		if !ok {
			break
		}
		if !found || before(w.Range, first) {
			first, found = w.Range, true
		}
	}
	return first, found
}

// originWalk records the origin of the value of one instance.
type originWalk struct {
	ctx         *hcl.EvalContext
	root        string
	represented map[hcl.Range]bool
	// dynamic holds the DefRange of each dynamic block, which the blocks it
	// generates have.
	dynamic map[hcl.Range]bool
	origin  unit.Origin
	// sets indexes the elements of each set the blocks of the instance
	// write, by the PathKey of its payload path, once for all its blocks.
	sets map[string]setIndex
	// planned applies the provider facts to an element decoded again at a
	// payload path, and gives it the plan's shape when it is a block of b, not
	// nil, as the instance's value has them.
	planned func(path []any, e cty.Value, b *schema.Block) cty.Value
	// source is the source of a file, nil when it cannot be read.
	source func(file string) []byte
}

// origin walks body, the expanded body the value v of a block b was decoded
// from with facts applied, and returns where it writes each payload path of v.
// s is the schema of what body may write of b, bodySchemas of b or less.
// source gives the source of a file.
func origin(body hcl.Body, b *schema.Block, s *hcl.BodySchema, v, traced cty.Value, ctx *hcl.EvalContext, root string,
	represented, dynamic map[hcl.Range]bool, planned func(path []any, e cty.Value, b *schema.Block) cty.Value,
	source func(file string) []byte) unit.Origin {
	w := originWalk{
		ctx: ctx, root: root, represented: represented, dynamic: dynamic,
		origin: unit.Origin{Ranges: map[string]unit.Written{}}, sets: map[string]setIndex{}, planned: planned,
		source: source,
	}
	w.body(body, b, s, v, traced, nil, nil, true)
	return w.origin
}

// body records the attributes and nested blocks of body, a block b whose value
// is v at path, the payload path of v, and p, its path in the instance's value,
// with s, the schema of what body may write of b. traced is the list-form
// decoded value of body from the initial hcldec.Decode pass. exact is whether
// body is the only one that writes v.
func (w *originWalk) body(body hcl.Body, b *schema.Block, s *hcl.BodySchema, v, traced cty.Value, path []any, p cty.Path, exact bool) {
	content, _, _ := body.PartialContent(s)
	for name, a := range content.Attributes {
		at := append(slices.Clip(path), name)
		w.origin.Ranges[unit.PathKey(at)] = unit.Written{Range: a.Range, Exact: exact}
		w.expr(a.Expr, child(v, name), at, exact)
		if d := documentOrigin(a.Expr, w.ctx, w.root, w.source); d != nil {
			if w.origin.Documents == nil {
				w.origin.Documents = map[string]*unit.Document{}
			}
			w.origin.Documents[unit.PathKey(at)] = d
		}
	}
	attrBlocks := attributeBlocks(b, body)
	byType := map[string][]*hcl.Block{}
	for _, blk := range append(content.Blocks, attrBlocks...) {
		byType[blk.Type] = append(byType[blk.Type], blk)
	}
	for name, blocks := range byType {
		if nb, ok := b.Blocks[name]; ok {
			w.blocks(blocks, nb, child(v, name), child(traced, name), append(slices.Clip(path), name), p.GetAttr(name), exact)
		} else {
			w.attributeBlocks(blocks, b.Attributes[name], child(v, name), append(slices.Clip(path), name), p.GetAttr(name), exact)
		}
	}
}

// blocks records the blocks of nb that write v, at path in the payload and p in
// the instance's value, under a body that is exact or not.
func (w *originWalk) blocks(blocks []*hcl.Block, nb *schema.NestedBlock, v, traced cty.Value, path []any, p cty.Path, exact bool) {
	if nb.Nesting == nestingList || nb.Nesting == nestingSet {
		w.representative(blocks, path, p)
	}
	for i, blk := range blocks {
		var at int
		var e, te cty.Value
		var ep cty.Path
		switch nb.Nesting {
		case nestingList:
			at, e, te, ep = i, index(v, i), index(traced, i), p.IndexInt(i)
		case nestingSet:
			te = index(traced, i)
			if at, e = w.setElement(blk, nb.Block, v, te, path); at < 0 {
				continue
			}
			ep = p.Index(e)
		default:
			at, e, te, ep = 0, v, traced, p
		}
		elem := append(slices.Clip(path), at)
		w.body(blk.Body, nb.Block, bodySchemas.of(nb.Block), e, te, elem, ep, w.record(elem, blk.DefRange, exact && !w.dynamic[blk.DefRange]))
	}
}

// record records r as the range that writes the element at elem, exact or
// not, and returns whether it is exact: an element another block already
// wrote, as two equal blocks of a set do, is not, nor is the other's.
func (w *originWalk) record(elem []any, r hcl.Range, exact bool) bool {
	key := unit.PathKey(elem)
	if prev, ok := w.origin.Ranges[key]; ok {
		prev.Exact, exact = false, false
		w.origin.Ranges[key] = prev
	}
	w.origin.Ranges[key] = unit.Written{Range: r, Exact: exact}
	return exact
}

// representative records the list or set that blocks write, at path in the
// payload and p in the instance's value, as a representative when a dynamic
// block that gave a representative writes one of them.
func (w *originWalk) representative(blocks []*hcl.Block, path []any, p cty.Path) {
	if slices.ContainsFunc(blocks, func(blk *hcl.Block) bool { return w.represented[blk.DefRange] }) {
		w.origin.Representatives = append(w.origin.Representatives, unit.Representative{Path: p, Payload: path})
	}
}

// setElement returns the index in v, a set of blocks of b at path in the
// payload, of the element blk writes, and the element, or -1 when none is
// equal to it: the payload holds a set in cty's order, not the configuration's.
func (w *originWalk) setElement(blk *hcl.Block, b *schema.Block, v, te cty.Value, path []any) (int, cty.Value) {
	if !v.IsKnown() || v.IsNull() || !v.CanIterateElements() {
		return -1, cty.NilVal
	}
	var e cty.Value
	if te != cty.NilVal {
		e = withSets(te, b, decodeSpecs.of(b))
	} else {
		var diags hcl.Diagnostics
		e, diags = hcldec.Decode(blk.Body, setSpecs.of(b), w.ctx)
		if diags.HasErrors() {
			return -1, cty.NilVal
		}
		e, _ = e.UnmarkDeep()
	}
	e = withImpliedType(e, b)
	e = withoutDir(w.planned(path, e, b), w.root)
	return w.element(v, e, path)
}

// attributeBlocks records the blocks that write a, an attribute of a list or
// set of objects, whose value is v, at path in the payload and p in the
// instance's value, under a body that is exact or not, and the arguments of
// each, with what they write, as an element written as an object does.
func (w *originWalk) attributeBlocks(blocks []*hcl.Block, a *schema.Attribute, v cty.Value, path []any, p cty.Path, exact bool) {
	w.representative(blocks, path, p)
	t := a.ImpliedType()
	for i, blk := range blocks {
		at, ev := i, cty.NilVal
		if t.IsSetType() {
			e, diags := hcldec.Decode(blk.Body, attrsSpec(t.ElementType()), w.ctx)
			if diags.HasErrors() {
				continue
			}
			e, _ = e.UnmarkDeep()
			if at, ev = w.element(v, withoutDir(w.planned(path, e, nil), w.root), path); at < 0 {
				continue
			}
		}
		elem := append(slices.Clip(path), at)
		elemExact := w.record(elem, blk.DefRange, exact && !w.dynamic[blk.DefRange])
		e := ev
		if !t.IsSetType() {
			e = index(v, i)
		}
		attrs, _ := blk.Body.JustAttributes()
		for name, attr := range attrs {
			attrAt := append(slices.Clip(elem), name)
			w.origin.Ranges[unit.PathKey(attrAt)] = unit.Written{Range: attr.Range, Exact: elemExact}
			w.expr(attr.Expr, child(e, name), attrAt, elemExact)
		}
	}
}

// expr records the items and elements of expr, the expression of an attribute
// or of an item of one, whose value is v at path: the item of an object
// constructor, or of a JSON object, written with each key of a map or object,
// and the element of a tuple constructor, or of a JSON array, at each index
// of a list or tuple. The elements of a set are in cty's order, so an element
// of a set is recorded at the index of the element of v equal to its value
// (setElements). exact is whether the range of expr is exact.
func (w *originWalk) expr(expr hcl.Expression, v cty.Value, path []any, exact bool) {
	if !v.IsKnown() || v.IsNull() {
		return
	}
	t := v.Type()
	expr = hcl.UnwrapExpression(expr)
	switch expr.(type) {
	case *hclsyntax.ObjectConsExpr, *hclsyntax.TupleConsExpr:
	case hclsyntax.Expression:
		// Any other expression of HCL is no constructor.
		return
	}
	switch {
	case t.IsObjectType() || t.IsMapType():
		w.items(expr, v, path, exact)
	case t.IsListType() || t.IsTupleType():
		w.elements(expr, v, path, exact)
	case t.IsSetType():
		w.setElements(expr, v, path, exact)
	}
}

// setElements records the elements of expr, a tuple constructor or a JSON
// array whose value is v, a set, at path: each at the index in v of the
// element equal to its value, converted to the type of the set's elements
// with the facts applied, as the blocks of an attribute of a set of objects
// are (attributeBlocks). An element equal to none, as one with an unknown
// value that a fact makes known, is not recorded, and two equal elements are
// not exact.
func (w *originWalk) setElements(expr hcl.Expression, v cty.Value, path []any, exact bool) {
	elems, diags := hcl.ExprList(expr)
	if diags.HasErrors() {
		return
	}
	et := v.Type().ElementType()
	for _, elem := range elems {
		e, diags := elem.Value(w.ctx)
		if diags.HasErrors() {
			continue
		}
		e, _ = e.UnmarkDeep()
		c, err := convert.Convert(e, et)
		if err != nil {
			continue
		}
		at, x := w.element(v, withoutDir(w.planned(path, c, nil), w.root), path)
		if at < 0 {
			continue
		}
		elemAt := append(slices.Clip(path), at)
		w.expr(elem, x, elemAt, w.record(elemAt, elem.Range(), exact))
	}
}

// items records the items of expr, an object constructor or a JSON object
// whose value is v, an object or a map, at path.
func (w *originWalk) items(expr hcl.Expression, v cty.Value, path []any, exact bool) {
	items, diags := hcl.ExprMap(expr)
	if diags.HasErrors() {
		return
	}
	for _, item := range items {
		k, diags := item.Key.Value(w.ctx)
		if diags.HasErrors() || !k.IsKnown() || k.IsNull() || k.Type() != cty.String {
			continue
		}
		at := append(slices.Clip(path), k.AsString())
		// A key written twice holds the value of its last item.
		itemExact := w.record(at, hcl.RangeBetween(item.Key.Range(), item.Value.Range()), exact)
		w.expr(item.Value, child(v, k.AsString()), at, itemExact)
	}
}

// elements records the elements of expr, a tuple constructor or a JSON array
// whose value is v, a list or a tuple, at path.
func (w *originWalk) elements(expr hcl.Expression, v cty.Value, path []any, exact bool) {
	elems, diags := hcl.ExprList(expr)
	if diags.HasErrors() {
		return
	}
	for i, elem := range elems {
		at := append(slices.Clip(path), i)
		w.origin.Ranges[unit.PathKey(at)] = unit.Written{Range: elem.Range(), Exact: exact}
		w.expr(elem, index(v, i), at, exact)
	}
}

// attributeBlocks are the blocks of body that write an attribute of b, of a
// list or set of objects, as withBlockAttributes reads them.
func attributeBlocks(b *schema.Block, body hcl.Body) []*hcl.Block {
	s := attributeBlockSchemas.of(b)
	if s == nil {
		return nil
	}
	content, _, _ := body.PartialContent(s)
	return content.Blocks
}

var (
	// bodySchemas holds the schema of the attributes and blocks of a block.
	bodySchemas = &perBlock[*hcl.BodySchema]{f: func(b *schema.Block) *hcl.BodySchema {
		s := &hcl.BodySchema{}
		for name := range b.Attributes {
			s.Attributes = append(s.Attributes, hcl.AttributeSchema{Name: name})
		}
		for name := range b.Blocks {
			s.Blocks = append(s.Blocks, hcl.BlockHeaderSchema{Type: name})
		}
		return s
	}}
	// attributeBlockSchemas holds the schema of the blocks that may write the
	// attributes of a block whose type is a list or a set of objects, nil for
	// none.
	attributeBlockSchemas = &perBlock[*hcl.BodySchema]{f: func(b *schema.Block) *hcl.BodySchema {
		var headers []hcl.BlockHeaderSchema
		for name, a := range b.Attributes {
			if t := a.ImpliedType(); (t.IsListType() || t.IsSetType()) && t.ElementType().IsObjectType() {
				headers = append(headers, hcl.BlockHeaderSchema{Type: name})
			}
		}
		if len(headers) == 0 {
			return nil
		}
		return &hcl.BodySchema{Blocks: headers}
	}}
)

// child is the attribute or key name of v, or an unknown value when v has
// none.
func child(v cty.Value, name string) cty.Value {
	switch {
	case !v.IsKnown() || v.IsNull():
	case v.Type().IsObjectType() && v.Type().HasAttribute(name):
		return v.GetAttr(name)
	case v.Type().IsMapType() && v.HasIndex(cty.StringVal(name)).True():
		return v.Index(cty.StringVal(name))
	}
	return cty.DynamicVal
}

// index is element i of v, a list or tuple, or an unknown value when v has none.
func index(v cty.Value, i int) cty.Value {
	t := v.Type()
	if !v.IsKnown() || v.IsNull() || !t.IsListType() && !t.IsTupleType() || i >= v.LengthInt() {
		return cty.DynamicVal
	}
	return v.Index(cty.NumberIntVal(int64(i)))
}

// element returns the index of e in v, a set at path in the payload, in cty's
// order, and the element, or -1. Unknowns are equal when they are of the same
// type, as two decodings of one block give them.
func (w *originWalk) element(v, e cty.Value, path []any) (int, cty.Value) {
	key := unit.PathKey(path)
	ix, ok := w.sets[key]
	if !ok {
		ix = newSetIndex(v)
		w.sets[key] = ix
	}
	for _, j := range ix.byKey[setKey(e)] {
		if ix.elems[j].RawEquals(e) {
			return j, ix.elems[j]
		}
	}
	return -1, cty.NilVal
}

// setIndex holds the elements of a set in cty's order, and their indexes by
// setKey, so that finding the element of each block of a set does not scan
// the set.
type setIndex struct {
	elems []cty.Value
	byKey map[int][]int
}

func newSetIndex(v cty.Value) setIndex {
	ix := setIndex{byKey: map[int][]int{}}
	if !v.IsKnown() || v.IsNull() || !v.Type().IsSetType() {
		return ix
	}
	ix.elems = v.AsValueSlice()
	for j, x := range ix.elems {
		k := setKey(x)
		ix.byKey[k] = append(ix.byKey[k], j)
	}
	return ix
}

// setKey is the hash cty gives v, unmarked, in a set: two values RawEquals
// finds equal have the same key, an unknown whatever its refinements. Values
// with the same key are not always equal.
func setKey(v cty.Value) int {
	u, _ := v.UnmarkDeep()
	return u.Hash()
}
