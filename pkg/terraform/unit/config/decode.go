/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package config

import (
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/ext/dynblock"
	"github.com/hashicorp/hcl/v2/hcldec"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	hcljson "github.com/hashicorp/hcl/v2/json"
	"github.com/zclconf/go-cty/cty"
	"github.com/zclconf/go-cty/cty/convert"
	"github.com/zclconf/go-cty/cty/function"

	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/functions"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/tfeval"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/facts"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/schema"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/unit"
	"github.com/DataDog/datadog-iac-scanner/pkg/tfpath"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
)

// decoder is the tfeval decoder hook of one Decode call.
type decoder struct {
	fsys vfs.FS
	// fileBlocks holds the blocks of each file read again so far, and
	// sources the source of each file read for the origin of a template.
	fileBlocks map[string][]*hcl.Block
	sources    map[string][]byte
	// facts are applied for the versions of the root module.
	facts    facts.Table
	versions facts.Versions
	// trace finds the edges of each instance.
	trace *tracer
	// sentinels holds, in the second evaluation, the blocks whose instances
	// it decodes.
	sentinels map[declaration]bool
	// rootFuncs holds the file functions of each root directory (rootFunctions).
	rootFuncs map[string]map[string]function.Function
	// dataIn is the last data object terraformContext read, and dataOut its
	// decodedData: tfeval binds a new object only when a data source
	// changes, and every instance in between reads the same.
	dataIn, dataOut cty.Value
}

// declaration is where a block starts (blockStart), as the range of the
// origin of its instances holds it. The blocks of a module that several calls
// read share it, which only decode more.
type declaration struct {
	file         string
	line, column int
}

func declarationAt(file string, start hcl.Pos) declaration {
	return declaration{file: file, line: start.Line, column: start.Column}
}

// decoded is what the decoder gives tfeval for an instance: its value, where
// the value is written, and its references (see tracer).
type decoded struct {
	value cty.Value
	// major is the major of the provider's schema value has the type of.
	major int
	// unmarked means value has no marks.
	unmarked bool
	origin   unit.Origin
	// encoded, partial and provisioners are those of unit.Instance.
	encoded      map[string]cty.Value
	partial      []unit.Partial
	provisioners []unit.Provisioner
	edges        []leafEdge
	open         [][]string
	// traced is the value the edges are found in: value as hcldec decodes it
	// with every set a list, whose elements keep their own marks.
	traced cty.Value
	// rejected means hcldec rejected the body, or an expression of it did not
	// evaluate. It belongs to this decode alone: tfeval evaluates a data block
	// again once what it reads changes, such as the outputs of a module call,
	// and only the decode of the last evaluation is the instance's.
	rejected bool
}

// skips reports whether d decodes no instance of block: in the second
// evaluation, one it does not trace.
func (d *decoder) skips(block *hclsyntax.Block) bool {
	file := block.TypeRange.Filename
	return d.sentinels != nil && !d.sentinels[declarationAt(file, blockStart(file, block.TypeRange.Start, block.Body))]
}

// decode decodes one instance of block in ctx against the schema of its type,
// into a decoded, or returns nil for a type with no schema.
func (d *decoder) decode(block *hclsyntax.Block, ctx *hcl.EvalContext) any {
	if d.skips(block) {
		return nil
	}
	file := block.TypeRange.Filename
	lookup := lookupOf(block)
	major := d.versions.Major(schema.ProviderAddress(lookup))
	res, ok := schema.LookupType(lookup, major)
	if !ok {
		return nil
	}
	data := ctx
	ctx, root := d.terraformContext(ctx)
	ctx.Functions = d.rootFunctions(root)
	// The second evaluation reads the body tfeval evaluates, whose operators
	// are the tracer's, and not the files the decoder reads again for JSON and
	// override files: only certainty reads it.
	src := hcl.Body(block.Body)
	if d.sentinels == nil {
		src = d.body(block)
	}
	s, bs := decodeSpecs.of(res.Block), bodySchemas.of(res.Block)
	if src == hcl.Body(block.Body) {
		w := writtenOf(res.Block, s, block.Body)
		s, bs = w.spec, w.schema
	}
	meta, body, diags := src.PartialContent(metaSchema)
	unexpanded := body
	represented, dynamic := map[hcl.Range]bool{}, map[hcl.Range]bool{}
	body = dynblock.Expand(repBody{Body: body, represented: represented, dynamic: dynamic}, ctx)
	// One decode gives both values: with every set a list, the elements of a
	// set keep their own marks, which the tracer reads, and with the sets of
	// the schema (withSets), it is what hcldec gives for the spec of the schema.
	tspec := withBlockAttributes(s, res.Block, body)
	if d.sentinels != nil {
		// certify reads the traced value of the second evaluation alone.
		return decoded{traced: sentinelTrace(body, tspec, ctx, res.Block, block.Body, tfpath.IsJSONConfig(file))}
	}
	tv, more := hcldec.Decode(listBody{Body: body, spec: tspec}, tspec, ctx)
	diags = append(diags, more...)
	traced, tmarks := tv.UnmarkDeepWithPaths()
	docs := documentsOf(lookup, ctx, data)
	// The marks of sensitive variables are set back on the value the plan
	// shape gives, whose paths are those of v. A value with no marks, as most
	// are, needs no other walk to have none.
	v, marks := withSets(traced, res.Block, tspec), []cty.PathValueMarks(nil)
	if len(tmarks) > 0 {
		v, marks = withSets(tv, res.Block, tspec).UnmarkDeepWithPaths()
	}
	v = withImpliedType(v, res.Block)
	deferred := docs != nil && (len(represented) > 0 || !v.IsWhollyKnown() && !atPlan(unexpanded, tspec, docs))
	v = d.planned(lookup, major, v, res.Block, deferred)
	v = withoutDir(v, root)
	o := origin(body, res.Block, bs, v, traced, ctx, root, represented, dynamic, d.elementPlanned(lookup, major), d.source)
	metaOrigin(meta, &o)
	enc, partial := fromExpressions(unexpanded, v, marks, res.Block, ctx, root)
	if docs != nil {
		enc = withDocuments(enc, lookup, unexpanded, docs, root)
	}
	// The instance reads the sensitive marks of its value alone (sensitivePaths).
	marks = sensitiveMarks(marks)
	v, o.Representatives = mixedUnknown(markWithPaths(v, marks), o.Representatives)
	out := decoded{
		value: v, major: major, unmarked: len(marks) == 0, origin: o, encoded: enc, partial: partial,
		provisioners: provisioners(meta, ctx), rejected: diags.HasErrors(), traced: traced,
	}
	out.edges, out.open = d.trace.trace(traced, tmarks)
	return out
}

// omissions is how a plan of an instance of lookup shows what its
// configuration omits, for planShape: planned is set when its provider plans
// it, so an omitted Optional attribute may have a value the configuration
// does not show, and is false for a type Terraform plans itself, and nulls is
// facts.Table.Nulls of d.
func (d *decoder) omissions(lookup string, major int) (planned bool, nulls func(at []string, obj func() cty.Value) bool) {
	if schema.ProviderAddress(lookup) == schema.BuiltinSource {
		return false, nil
	}
	return true, d.facts.Nulls(lookup, major)
}

// elementPlanned is what gives an element decoded again at a payload path of
// an instance of lookup the facts of d, and the plan's shape when it is a
// block of b, not nil, as the instance's value has them.
func (d *decoder) elementPlanned(lookup string, major int) func(path []any, e cty.Value, b *schema.Block) cty.Value {
	planned, nulls := d.omissions(lookup, major)
	return func(path []any, e cty.Value, b *schema.Block) cty.Value {
		at := names(path)
		e = d.facts.Apply(lookup, major, at, e)
		if b == nil {
			return e
		}
		return planShape(e, b, at, planned, nulls)
	}
}

// documentsOf is the documentContext of an instance of lookup in ctx, the
// context of its decode, and data, tfeval's, for a data source, and nil for a
// resource.
func documentsOf(lookup string, ctx, data *hcl.EvalContext) *hcl.EvalContext {
	if !strings.HasPrefix(lookup, "data.") {
		return nil
	}
	return documentContext(ctx, data)
}

// atPlan reports whether body, decoded with s in ctx (documentContext), is
// wholly known: the configuration of a data source as Terraform has it at
// plan, where the Computed attributes of the data sources it reads are known
// once Terraform reads them, as localdata's are in ctx. The decoder has them
// unknown (decodedData), and calls it for a body it decodes not wholly known:
// ctx binds data alone anew, so a body that reads no data decodes in it as it
// does for the decoder, and is not decoded again.
func atPlan(body hcl.Body, s hcldec.Spec, ctx *hcl.EvalContext) bool {
	if !slices.ContainsFunc(dynblock.VariablesHCLDec(body, s), func(t hcl.Traversal) bool {
		return t.RootName() == dataVariable
	}) {
		return false
	}
	v, _ := hcldec.Decode(dynblock.Expand(body, ctx), s, ctx)
	v, _ = v.UnmarkDeep()
	return v.IsWhollyKnown()
}

// perBlock holds what f builds of each schema block it was asked for so far:
// the schemas are shared and never change, and building the type, the spec or
// the body schema of a large block for each instance costs as much as
// decoding it.
type perBlock[T any] struct {
	built sync.Map
	f     func(*schema.Block) T
}

func (p *perBlock[T]) of(b *schema.Block) T {
	v, ok := p.built.Load(b)
	if !ok {
		v, _ = p.built.LoadOrStore(b, p.f(b))
	}
	return v.(T)
}

var (
	impliedTypes = &perBlock[cty.Type]{f: (*schema.Block).ImpliedType}
	// decodeSpecs holds the spec every instance of a block is decoded with,
	// and setSpecs the spec of a block of a set, decoded again for its origin.
	decodeSpecs = &perBlock[hcldec.ObjectSpec]{f: func(b *schema.Block) hcldec.ObjectSpec { return listSpec(spec(b)) }}
	setSpecs    = &perBlock[hcldec.ObjectSpec]{f: spec}
)

// writtenSpecs holds the writtenBody of each block and names it was built for.
var writtenSpecs sync.Map

type writtenKey struct {
	block *schema.Block
	names string
}

// writtenBody is what an instance of a block reads of a body that writes some of
// the names of the block, as an attribute, a block or the label of a dynamic
// block: a schema has many more attributes and blocks than a body writes.
type writtenBody struct {
	// spec is s, the decodeSpecs of the block, with each attribute and block
	// the body does not write the literal hcldec decodes for it then, a null
	// attribute, an empty list or set of blocks, or a null block: hcldec
	// builds the type of such a value again for each body. A name the body
	// writes keeps its spec, so what hcldec decodes and rejects is the same.
	spec hcldec.ObjectSpec
	// schema is the bodySchemas of the block with the names the body writes
	// alone, whose content origin reads: the body has none of the others.
	schema *hcl.BodySchema
}

// writtenOf is the writtenBody of b, whose decodeSpecs is s, for body.
func writtenOf(b *schema.Block, s hcldec.ObjectSpec, body *hclsyntax.Body) *writtenBody {
	names := make([]string, 0, len(body.Attributes)+len(body.Blocks))
	for name := range body.Attributes {
		names = append(names, name)
	}
	for _, blk := range body.Blocks {
		names = append(names, blk.Type)
		if blk.Type == dynamicType {
			names = append(names, blk.Labels...)
		}
	}
	slices.Sort(names)
	names = slices.Compact(names)
	key := writtenKey{block: b, names: strings.Join(names, "\x00")}
	if w, ok := writtenSpecs.Load(key); ok {
		return w.(*writtenBody)
	}
	bs := &hcl.BodySchema{}
	for _, name := range names {
		if b.Attributes[name] != nil {
			bs.Attributes = append(bs.Attributes, hcl.AttributeSchema{Name: name})
		}
		if b.Blocks[name] != nil {
			bs.Blocks = append(bs.Blocks, hcl.BlockHeaderSchema{Type: name})
		}
	}
	out := make(hcldec.ObjectSpec, len(s))
	for name, sp := range s {
		out[name] = sp
		if _, written := slices.BinarySearch(names, name); written {
			continue
		}
		switch sp := sp.(type) {
		case *hcldec.AttrSpec:
			out[name] = &hcldec.LiteralSpec{Value: cty.NullVal(sp.Type.WithoutOptionalAttributesDeep())}
		case *hcldec.BlockListSpec:
			out[name] = &hcldec.LiteralSpec{Value: cty.ListValEmpty(hcldec.ImpliedType(sp.Nested))}
		case *hcldec.BlockSetSpec:
			out[name] = &hcldec.LiteralSpec{Value: cty.SetValEmpty(hcldec.ImpliedType(sp.Nested))}
		case *hcldec.BlockSpec:
			out[name] = &hcldec.LiteralSpec{Value: cty.NullVal(hcldec.ImpliedType(sp.Nested).WithoutOptionalAttributesDeep())}
		}
	}
	w, _ := writtenSpecs.LoadOrStore(key, &writtenBody{spec: out, schema: bs})
	return w.(*writtenBody)
}

// withImpliedType is v converted to the implied type of b, or v when it does
// not convert. A value hcldec decodes often has that type already.
func withImpliedType(v cty.Value, b *schema.Block) cty.Value {
	want := impliedType(b)
	if v.Type().Equals(want) {
		return v
	}
	if c, err := convert.Convert(v, want); err == nil {
		return c
	}
	return v
}

// impliedType is the implied type of b, built once.
func impliedType(b *schema.Block) cty.Type {
	return impliedTypes.of(b)
}

// withSets is v, a value of b that hcldec decoded with listSpec, with the sets
// of b in place of its lists, as hcldec decodes it with spec: a set of blocks
// and an attribute whose type holds a set are converted, and cty gives a set
// the marks of its elements. An attribute that s, the spec of v, decodes from
// blocks (withBlockAttributes) is a list of blocks with both specs, and is
// left as it is. It rebuilds only the objects on the way to a set.
func withSets(v cty.Value, b *schema.Block, s hcldec.ObjectSpec) cty.Value {
	want := impliedType(b)
	if v.Type().Equals(want) {
		return v
	}
	v, marks := v.Unmark()
	if !v.IsKnown() || v.IsNull() || !v.Type().IsObjectType() {
		if c, err := convert.Convert(v, want); err == nil {
			v = c
		}
		return v.WithMarks(marks)
	}
	return cty.ObjectVal(withSetsAttrs(attributes(v), b, s)).WithMarks(marks)
}

// withSetsAttrs is withSets of an object by its attributes, attrs, which it
// changes in place and returns.
func withSetsAttrs(attrs map[string]cty.Value, b *schema.Block, s hcldec.ObjectSpec) map[string]cty.Value {
	for name, a := range b.Attributes {
		av, ok := attrs[name]
		if _, blocks := s[name].(*hcldec.BlockListSpec); blocks {
			continue
		}
		t := a.ImpliedType()
		switch {
		case !ok || av.Type().Equals(t):
		case av.IsNull():
			attrs[name] = cty.NullVal(t).WithMarks(av.Marks())
		default:
			if c, err := convert.Convert(av, t); err == nil {
				attrs[name] = c
			}
		}
	}
	for name, nb := range b.Blocks {
		if bv, ok := attrs[name]; ok {
			attrs[name] = blocksWithSets(bv, nb)
		}
	}
	return attrs
}

// blocksWithSets is withSets for the value v of the nested blocks nb.
func blocksWithSets(v cty.Value, nb *schema.NestedBlock) cty.Value {
	if nb.Nesting != nestingList && nb.Nesting != nestingSet {
		return withSets(v, nb.Block, nil)
	}
	ety := impliedType(nb.Block)
	want := cty.List(ety)
	if nb.Nesting == nestingSet {
		want = cty.Set(ety)
	}
	if v.Type().Equals(want) {
		return v
	}
	v, marks := v.Unmark()
	var out cty.Value
	switch {
	case !v.IsKnown() || v.IsNull() || !v.Type().IsListType():
		out = v
		if c, err := convert.Convert(v, want); err == nil {
			out = c
		}
	case v.LengthInt() == 0 && nb.Nesting == nestingSet:
		out = cty.SetValEmpty(ety)
	case v.LengthInt() == 0:
		out = cty.ListValEmpty(ety)
	default:
		elems := make([]cty.Value, 0, v.LengthInt())
		for it := v.ElementIterator(); it.Next(); {
			_, e := it.Element()
			elems = append(elems, withSets(e, nb.Block, nil))
		}
		out = cty.ListVal(elems)
		if nb.Nesting == nestingSet {
			out = cty.SetVal(elems)
		}
	}
	return out.WithMarks(marks)
}

// planned is planShape of v, a value of b decoded for an instance of lookup,
// with the facts of d applied first: they read omitted attributes as null,
// before planShape makes the Computed ones unknown, but for those a row proves
// the provider plans null. The object is rebuilt once.
// A data source Terraform reads at apply, deferred, has no facts: its plan has
// what it configures alone. Terraform defers a data source whose configuration
// is not wholly known at plan (atPlan), such as one with a representative
// block, which stands for dynamic blocks whose for_each is unknown.
func (d *decoder) planned(lookup string, major int, v cty.Value, b *schema.Block, deferred bool) cty.Value {
	if deferred {
		return planShape(v, b, nil, false, nil)
	}
	planned, nulls := d.omissions(lookup, major)
	if !v.IsKnown() || v.IsNull() || !v.Type().IsObjectType() {
		return planShape(d.facts.Apply(lookup, major, nil, v), b, nil, planned, nulls)
	}
	attrs := attributes(v)
	d.facts.ApplyAttrs(lookup, major, attrs)
	return shapeAttrs(v, attrs, b, nil, planned, nulls)
}

// names are the attribute names of a payload path, without its indexes.
func names(path []any) []string {
	var out []string
	for _, s := range path {
		if name, ok := s.(string); ok {
			out = append(out, name)
		}
	}
	return out
}

// mixedUnknown returns v with each list or set of reps that holds other
// blocks than its representative block wholly unknown, with the marks of
// what it held, and the reps that are left. The other blocks are not at their
// index in each list Terraform plans, whose number of dynamic blocks is
// unknown, and a representative is a list of one element: Terraform plans
// such a list as unknown too. A rep under such a list is dropped with it.
func mixedUnknown(v cty.Value, reps []unit.Representative) (cty.Value, []unit.Representative) {
	var mixed []cty.Path
	for _, rep := range reps {
		l, err := rep.Path.Apply(v)
		if u, _ := l.Unmark(); err == nil && u.IsKnown() && !u.IsNull() && u.LengthInt() != 1 {
			mixed = append(mixed, rep.Path)
		}
	}
	if len(mixed) == 0 {
		return v, reps
	}
	v, _ = cty.Transform(v, func(p cty.Path, x cty.Value) (cty.Value, error) {
		if slices.ContainsFunc(mixed, p.Equals) {
			_, marks := x.UnmarkDeep()
			return cty.UnknownVal(x.Type()).WithMarks(marks), nil
		}
		return x, nil
	})
	var kept []unit.Representative
	for _, rep := range reps {
		if !slices.ContainsFunc(mixed, rep.Path.HasPrefix) {
			kept = append(kept, rep)
		}
	}
	return v, kept
}

// terraformContext returns a child of ctx that binds path and data as the
// decoder sees them, and the root directory tfeval binds path.root to, ""
// when ctx has no path.
//
// path.root and path.module are bound as Terraform binds them: "." and the
// module's directory relative to the root, unknown for a module outside it,
// such as one fetched from a registry. path.cwd stays absolute, as
// Terraform's is.
//
// A data source has each Computed attribute unknown, as the decoder gives its
// instance: main's localdata computes some of them, in a format that is not
// Terraform's, so a referrer would know a value the plan does not have.
func (d *decoder) terraformContext(ctx *hcl.EvalContext) (child *hcl.EvalContext, root string) {
	child = ctx.NewChild()
	child.Variables = map[string]cty.Value{}
	if data := variable(ctx, "data"); data != cty.NilVal {
		if d.dataIn == cty.NilVal || !tfeval.SameValue(d.dataIn, data) {
			d.dataIn, d.dataOut = data, decodedData(data, d.versions)
		}
		child.Variables["data"] = d.dataOut
	}
	p := variable(ctx, "path")
	if p == cty.NilVal || !p.Type().IsObjectType() || !p.Type().HasAttribute("root") || !p.Type().HasAttribute("module") {
		return child, ""
	}
	root = p.GetAttr("root").AsString()
	module := p.GetAttr("module").AsString()
	rel := cty.UnknownVal(cty.String)
	if r, err := filepath.Rel(filepath.FromSlash(root), filepath.FromSlash(module)); err == nil && !escapes(r) {
		rel = cty.StringVal(filepath.ToSlash(r))
	}
	child.Variables["path"] = cty.ObjectVal(map[string]cty.Value{
		"cwd": p.GetAttr("cwd"), "module": rel, "root": cty.StringVal("."),
	})
	return child, root
}

// rootFileFunctions are the functions that read a path, which Terraform
// resolves against the directory it runs in, the root's.
var rootFileFunctions = []string{
	"file", fileExists, "fileset", "filebase64", "filemd5", "filesha1", "filesha256", "filesha512",
	"filebase64sha256", "filebase64sha512", "templatefile", "abspath",
}

// rootFunctions returns the file functions of a decode in a module of root:
// tfeval's read a relative path from the module's directory, which its own
// path.module, an absolute path, does not depend on, but the decoder binds
// path.module relative to the root, as Terraform does, so a relative path is
// read from the root, as Terraform reads it. The context's other functions
// are its parent's, and so are all of them when root is "", for a context
// with no path.
func (d *decoder) rootFunctions(root string) map[string]function.Function {
	if root == "" {
		return nil
	}
	if funcs, ok := d.rootFuncs[root]; ok {
		return funcs
	}
	all := functions.EvalFuncsWithRoot(root, root, functions.NewScanFS(d.fsys))
	funcs := make(map[string]function.Function, len(rootFileFunctions))
	for _, name := range rootFileFunctions {
		funcs[name] = all[name]
	}
	funcs = d.trace.Functions(funcs)
	if d.rootFuncs == nil {
		d.rootFuncs = map[string]map[string]function.Function{}
	}
	d.rootFuncs[root] = funcs
	return funcs
}

// variable is the value ctx or one of its parents binds name to, cty.NilVal
// for none.
func variable(ctx *hcl.EvalContext, name string) cty.Value {
	for c := ctx; c != nil; c = c.Parent() {
		if v, ok := c.Variables[name]; ok {
			return v
		}
	}
	return cty.NilVal
}

// decodedData makes unknown each Computed attribute of the data sources of
// data, the object of types, then names, then instances that tfeval binds,
// keeping the marks of each level, by the schema of the major of versions. A
// type with no schema keeps its values.
func decodedData(data cty.Value, versions facts.Versions) cty.Value {
	u, marks := data.Unmark()
	if !u.IsKnown() || u.IsNull() || !u.Type().IsObjectType() {
		return data
	}
	types := u.AsValueMap()
	for typ, byName := range types {
		lookup := "data." + typ
		res, ok := schema.LookupType(lookup, versions.Major(schema.ProviderAddress(lookup)))
		n, nmarks := byName.Unmark()
		if !ok || !n.IsKnown() || n.IsNull() || !n.Type().IsObjectType() {
			continue
		}
		names := n.AsValueMap()
		for name, v := range names {
			names[name] = instances(v, res.Block)
		}
		types[typ] = cty.ObjectVal(names).WithMarks(nmarks)
	}
	return cty.ObjectVal(types).WithMarks(marks)
}

// instances applies computedUnknown to v, an instance of b, or to each
// instance of v, a list of them under count or an object of them under
// for_each.
func instances(v cty.Value, b *schema.Block) cty.Value {
	u, marks := v.Unmark()
	if u.IsKnown() && !u.IsNull() && u.Type().IsObjectType() {
		byKey := u.AsValueMap()
		for k := range byKey {
			if b.Attributes[k] == nil && b.Blocks[k] == nil {
				// Not an attribute of b: v is keyed by for_each.
				for k, e := range byKey {
					byKey[k], _ = computedUnknown(e, b, false)
				}
				return cty.ObjectVal(byKey).WithMarks(marks)
			}
		}
	}
	v, _ = computedUnknown(v, b, false)
	return v
}

func escapes(rel string) bool {
	return rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// withoutDir makes unknown each string of v that holds dir: tfeval evaluates
// the locals, variables and module inputs that read a path with its own
// absolute paths, so such a string is not the value Terraform plans, and a
// direct read of path.cwd depends on where the scan runs.
func withoutDir(v cty.Value, dir string) cty.Value {
	if dir == "" {
		return v
	}
	holds := func(e cty.Value) bool {
		u, _ := e.Unmark()
		return u.Type() == cty.String && u.IsKnown() && !u.IsNull() && strings.Contains(u.AsString(), dir)
	}
	// Most values hold no such string, and a search does not rebuild them.
	if !anyValue(v, holds) {
		return v
	}
	out, err := cty.Transform(v, func(_ cty.Path, e cty.Value) (cty.Value, error) {
		if holds(e) {
			_, marks := e.Unmark()
			return cty.UnknownVal(cty.String).WithMarks(marks), nil
		}
		return e, nil
	})
	if err != nil {
		return v
	}
	return out
}

// anyValue reports whether f holds for v or a value in it, as a cty.Walk of v
// visits them, without the paths and the sorted attribute names a walk builds
// for each value.
func anyValue(v cty.Value, f func(cty.Value) bool) bool {
	if f(v) {
		return true
	}
	v, _ = v.Unmark()
	if !v.IsKnown() || v.IsNull() {
		return false
	}
	t := v.Type()
	switch {
	case t.IsObjectType():
		for name := range t.AttributeTypes() {
			if anyValue(v.GetAttr(name), f) {
				return true
			}
		}
	case v.CanIterateElements():
		for it := v.ElementIterator(); it.Next(); {
			if _, e := it.Element(); anyValue(e, f) {
				return true
			}
		}
	}
	return false
}

// attributes is v.AsValueMap() of v, a known object with no marks of its
// own, without the sorted names its iterator builds.
func attributes(v cty.Value) map[string]cty.Value {
	types := v.Type().AttributeTypes()
	out := make(map[string]cty.Value, len(types))
	for name := range types {
		out[name] = v.GetAttr(name)
	}
	return out
}

// body is the body hcldec reads for block, tfeval's effective block. tfeval
// turns the blocks nested in a JSON block into attributes, since it has no
// schema to tell them apart, so a JSON block is read again as hcl/json gives
// it, which a schema decodes as Terraform does. A block an override file
// changed is read again from its declaration and from each override, and they
// are merged as Terraform merges them. A block that cannot be read again keeps
// tfeval's body.
func (d *decoder) body(block *hclsyntax.Block) hcl.Body {
	file := block.TypeRange.Filename
	overrides := overrideFiles(block)
	if len(overrides) == 0 && !tfpath.IsJSONConfig(file) {
		return block.Body
	}
	body := d.declared(file, block)
	if body == nil {
		return block.Body
	}
	for _, f := range overrides {
		override := d.declared(f, block)
		if override == nil {
			return block.Body
		}
		body = mergedBody{base: body, override: override}
	}
	return body
}

// source is the source of file, nil when it cannot be read.
func (d *decoder) source(file string) []byte {
	src, ok := d.sources[file]
	if !ok {
		src, _ = d.fsys.ReadFile(file)
		d.sources[file] = src
	}
	return src
}

// declared is the body of the block of file with the type and labels of
// block, as hcl or hcl/json reads it, or nil for none.
func (d *decoder) declared(file string, block *hclsyntax.Block) hcl.Body {
	blocks, ok := d.fileBlocks[file]
	if !ok {
		blocks = fileBlocks(d.fsys, file)
		d.fileBlocks[file] = blocks
	}
	for _, b := range blocks {
		if b.Type == block.Type && slices.Equal(b.Labels, block.Labels) {
			return b.Body
		}
	}
	return nil
}

// fileSchema holds the blocks of a configuration file that declare instances.
var fileSchema = &hcl.BodySchema{Blocks: []hcl.BlockHeaderSchema{
	{Type: "resource", LabelNames: []string{"type", "name"}},
	{Type: "data", LabelNames: []string{"type", "name"}},
}}

func fileBlocks(fsys vfs.FS, file string) []*hcl.Block {
	src, err := fsys.ReadFile(file)
	if err != nil {
		return nil
	}
	var f *hcl.File
	var diags hcl.Diagnostics
	if tfpath.IsJSONConfig(file) {
		f, diags = hcljson.Parse(src, file)
	} else {
		f, diags = hclsyntax.ParseConfig(src, file, hcl.InitialPos)
	}
	if diags.HasErrors() {
		return nil
	}
	content, _, _ := f.Body.PartialContent(fileSchema)
	if content == nil {
		return nil
	}
	return content.Blocks
}

// The nesting modes of blocks whose spec is a collection.
const (
	nestingList = "list"
	nestingSet  = "set"
)

// spec is the hcldec spec of a block, as Terraform's configschema builds it
// for the nestings the embedded schemas have: single, list and set blocks of
// no dynamic type (TestEmbeddedSchemasHaveOnlyDecodedShapes).
func spec(b *schema.Block) hcldec.ObjectSpec {
	out := hcldec.ObjectSpec{}
	for name, a := range b.Attributes {
		out[name] = &hcldec.AttrSpec{Name: name, Type: specType(a)}
	}
	for name, nb := range b.Blocks {
		nested := spec(nb.Block)
		switch nb.Nesting {
		case nestingList:
			out[name] = &hcldec.BlockListSpec{TypeName: name, Nested: nested}
		case nestingSet:
			out[name] = &hcldec.BlockSetSpec{TypeName: name, Nested: nested}
		default:
			out[name] = &hcldec.BlockSpec{TypeName: name, Nested: nested}
		}
	}
	return out
}

// withBlockAttributes lets body write an attribute of b whose type is a list or
// a set of objects as blocks, one per element, as Terraform accepts for the
// providers that declare such attributes (its lang/blocktoattr). An element's
// attributes that its block omits are null. Only the attributes of the
// instance's own body are read this way, not those of its nested blocks. s is
// not changed: a body with such blocks gets a copy.
func withBlockAttributes(s hcldec.ObjectSpec, b *schema.Block, body hcl.Body) hcldec.ObjectSpec {
	blocks := attributeBlocks(b, body)
	if len(blocks) == 0 {
		return s
	}
	s = maps.Clone(s)
	for _, blk := range blocks {
		if _, done := s[blk.Type].(*hcldec.BlockListSpec); done {
			continue
		}
		// With every set a list, as listSpec has the other attributes, so
		// that the elements of a set the block writes keep their own marks.
		elem := listType(b.Attributes[blk.Type].ImpliedType().ElementType())
		s[blk.Type] = &hcldec.BlockListSpec{TypeName: blk.Type, Nested: attrsSpec(elem)}
	}
	return s
}

// sentinelTrace is the traced value of the second evaluation of body, the
// expanded body src tfeval gives, decoded with the spec s against the schema
// b, json when it is a block of a JSON file.
func sentinelTrace(body hcl.Body, s hcldec.ObjectSpec, ctx *hcl.EvalContext, b *schema.Block, src *hclsyntax.Body, json bool) cty.Value {
	if json {
		s = withJSONBlocks(s, b, src)
	}
	tv, _ := hcldec.Decode(listBody{Body: body, spec: s}, s, ctx)
	traced, _ := tv.UnmarkDeepWithPaths()
	if json {
		traced = jsonBlocks(traced, b)
	}
	return traced
}

// withJSONBlocks is s with each block of b that body, the body tfeval gives
// for a block of a JSON file, holds as an attribute read as that attribute:
// tfeval reads the arguments of a JSON body alone, and a block is one there.
// Its value is as JSON writes it, an object or a list of objects, which
// jsonBlocks shapes as the blocks are.
func withJSONBlocks(s hcldec.ObjectSpec, b *schema.Block, body *hclsyntax.Body) hcldec.ObjectSpec {
	var out hcldec.ObjectSpec
	for name := range body.Attributes {
		if b.Blocks[name] == nil {
			continue
		}
		if out == nil {
			out = maps.Clone(s)
		}
		out[name] = &hcldec.AttrSpec{Name: name, Type: cty.DynamicPseudoType}
	}
	if out == nil {
		return s
	}
	return out
}

// jsonBlocks is v, an object of the type of b decoded by withJSONBlocks, with
// each block of b a list of blocks, as the traced value of an HCL body has
// it: a list or set block written as one JSON object is a list of it, and a
// single block written as a list of one object is that object.
func jsonBlocks(v cty.Value, b *schema.Block) cty.Value {
	if v.IsNull() || !v.IsKnown() || !v.Type().IsObjectType() {
		return v
	}
	attrs := v.AsValueMap()
	changed := false
	for name, nb := range b.Blocks {
		if bv, ok := jsonBlock(attrs[name], nb); ok {
			attrs[name], changed = bv, true
		}
	}
	if !changed {
		return v
	}
	return cty.ObjectVal(attrs)
}

// jsonBlock is v, the value of the nested blocks nb as JSON writes them,
// shaped as jsonBlocks says, and whether it changed.
func jsonBlock(v cty.Value, nb *schema.NestedBlock) (cty.Value, bool) {
	if v == cty.NilVal || v.IsNull() || !v.IsKnown() {
		return v, false
	}
	var elems []cty.Value
	switch {
	case v.Type().IsObjectType():
		elems = []cty.Value{v}
	case v.Type().IsTupleType() || v.Type().IsListType():
		elems = v.AsValueSlice()
	default:
		return v, false
	}
	for i := range elems {
		elems[i] = jsonBlocks(elems[i], nb.Block)
	}
	switch {
	case nb.Nesting == nestingList || nb.Nesting == nestingSet:
		return cty.TupleVal(elems), true
	case len(elems) == 1:
		return elems[0], true
	}
	return v, false
}

// attrsSpec is the spec of a block that writes an object of type t, one
// attribute per attribute of t.
func attrsSpec(t cty.Type) hcldec.ObjectSpec {
	out := hcldec.ObjectSpec{}
	for name, at := range t.AttributeTypes() {
		out[name] = &hcldec.AttrSpec{Name: name, Type: at}
	}
	return out
}

// specType is the type configuration must convert to for the attribute a, as
// Terraform's configschema gives it: in a nested attribute, the attributes that
// are Optional or Computed may be omitted, and are then null.
func specType(a *schema.Attribute) cty.Type {
	if a.Nested == nil {
		return a.ImpliedType()
	}
	attrs := make(map[string]cty.Type, len(a.Nested.Attributes))
	var optional []string
	for name, na := range a.Nested.Attributes {
		attrs[name] = specType(na)
		if na.Optional || na.Computed {
			optional = append(optional, name)
		}
	}
	obj := cty.ObjectWithOptionalAttrs(attrs, optional)
	switch a.Nested.Nesting {
	case nestingList:
		return cty.List(obj)
	case nestingSet:
		return cty.Set(obj)
	}
	return obj
}

// planShape makes v, a value of block b decoded from configuration, what a
// plan would show of it: a Computed attribute left null and a write-only
// attribute are unknown, in b and in every nested block and nested attribute,
// and, when planned is set, so is an Optional attribute left null, whose
// provider may plan a default the schema does not record; but not one nulls,
// when not nil, says its provider plans null, given its attribute names from
// the instance, under at, and the object that holds it (facts.Table.Nulls).
// planned is false for what Terraform plans itself, which plans an omitted
// attribute null, and for a data source Terraform reads at apply.
func planShape(v cty.Value, b *schema.Block, at []string, planned bool, nulls func(at []string, obj func() cty.Value) bool) cty.Value {
	if !v.IsKnown() || v.IsNull() || !v.Type().IsObjectType() {
		return v
	}
	return shapeAttrs(v, attributes(v), b, at, planned, nulls)
}

// shapeAttrs is planShape of the object v whose attributes are now attrs,
// which it changes in place.
func shapeAttrs(v cty.Value, attrs map[string]cty.Value, b *schema.Block, at []string, planned bool,
	nulls func(at []string, obj func() cty.Value) bool) cty.Value {
	null := plannedNull(attrs, b, at, nulls)
	for name, a := range b.Attributes {
		av, ok := attrs[name]
		switch {
		case !ok || null[name]:
		case a.WriteOnly || (a.Computed || a.Optional && planned) && av.IsNull():
			attrs[name] = cty.UnknownVal(av.Type())
		case a.Nested != nil:
			nested := &schema.Block{Attributes: a.Nested.Attributes}
			in := append(slices.Clip(at), name)
			attrs[name] = eachElement(av, func(e cty.Value) cty.Value { return planShape(e, nested, in, planned, nulls) })
		}
	}
	for name, nb := range b.Blocks {
		if bv, ok := attrs[name]; ok {
			in := append(slices.Clip(at), name)
			attrs[name] = eachElement(bv, func(e cty.Value) cty.Value { return planShape(e, nb.Block, in, planned, nulls) })
		}
	}
	if len(attrs) == 0 {
		return v
	}
	return cty.ObjectVal(attrs)
}

// plannedNull returns the names of the Computed or Optional attributes of b
// that attrs has null, under at, which nulls says the provider plans null. Its
// rows read the object as the facts left it, before any of them is made
// unknown, which it builds once, for the first row with a condition.
func plannedNull(
	attrs map[string]cty.Value, b *schema.Block, at []string, nulls func(at []string, obj func() cty.Value) bool,
) map[string]bool {
	if nulls == nil {
		return nil
	}
	var null map[string]bool
	var held cty.Value
	obj := func() cty.Value {
		if held == cty.NilVal {
			held = cty.ObjectVal(maps.Clone(attrs))
		}
		return held
	}
	for name, a := range b.Attributes {
		if av, ok := attrs[name]; !ok || !a.Computed && !a.Optional || a.WriteOnly || !av.IsNull() {
			continue
		}
		if nulls(append(slices.Clip(at), name), obj) {
			if null == nil {
				null = map[string]bool{}
			}
			null[name] = true
		}
	}
	return null
}

// eachElement applies f to v when it is an object, or to each element of v
// when it is a known list, set or tuple, and rebuilds it.
func eachElement(v cty.Value, f func(cty.Value) cty.Value) cty.Value {
	t := v.Type()
	if !v.IsKnown() || v.IsNull() || t.IsObjectType() {
		return f(v)
	}
	if v.LengthInt() == 0 {
		return v
	}
	var elems []cty.Value
	for it := v.ElementIterator(); it.Next(); {
		_, e := it.Element()
		elems = append(elems, f(e))
	}
	switch {
	case t.IsListType():
		return cty.ListVal(elems)
	case t.IsSetType():
		return cty.SetVal(elems)
	case t.IsTupleType():
		return cty.TupleVal(elems)
	}
	return v
}
