/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"sort"
	"sync"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/hashicorp/hcl/v2/hclwrite"
	"github.com/zclconf/go-cty/cty"
	ctyjson "github.com/zclconf/go-cty/cty/json"

	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/schema"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/unit"
	"github.com/DataDog/datadog-iac-scanner/pkg/tfpath"
)

// Edit is a change of one file: the bytes of Range, from Start.Byte to
// End.Byte, are replaced with Text. Its lines and columns count from 1, and
// its columns count bytes.
type Edit struct {
	Range hcl.Range
	Text  string
}

// ErrNoFix is the error of a fix Fix refuses. It wraps the reason.
var ErrNoFix = errors.New("no fix")

// Fix returns the edit that applies fix, a fix of data.datadog.output, at
// path, a payload path of inst, an instance of u that Decode built: set
// writes the value at path, in place of what writes it or as a new attribute
// of the block that holds it; remove deletes the attribute, block, item or
// element that writes it; add_block adds the block path names to the block
// that holds it. Values have the type of the schema at their path, and
// hclwrite renders them, so strings are quoted and escaped and numbers are
// exact. files are the files of the unit (NewFiles).
//
// Fix refuses, with ErrNoFix and the reason, what it cannot fix exactly: an
// instance whose type is a gap of u, whose values may not be what Terraform
// plans; a path in or over a sensitive path of inst; a range that is not
// exact (unit.Written); a value set where an expression reads other values,
// such as a variable or each.key, which the fix would replace for every value
// it gives; a path the configuration writes inside an attribute it does not
// write as a literal; the removal of an argument or a nested block an
// override file writes; a JSON file or a file the scan does not have; and a
// path that is not an attribute or a block of the schema.
//
// So it also refuses: a type with no schema; a block set by its attributes;
// a set or remove of a value the configuration does not write exactly, as
// one written by more than one range or not written at all; the removal of
// a required attribute; an add_block of a block the configuration already
// writes, or into a block it does not write; and a file that does not parse.
// The finding is reported all the same. The fix of a merged plan finding is
// its root's; a plan read alone has none.
func Fix(u *unit.Unit, inst *unit.Instance, path []any, fix any, files *Files) (Edit, error) {
	typ := inst.Addr.TypeKey()
	if u.Gaps.Types["*"] || u.Gaps.Types[typ] {
		return Edit{}, refused("the values of %s may not be what Terraform plans", typ)
	}
	if sensitive(inst, path) {
		return Edit{}, refused("the path is sensitive")
	}
	res, ok := schema.LookupType(typ, inst.Major)
	if !ok || len(path) == 0 {
		return Edit{}, refused("%s has no schema", typ)
	}
	m, _ := fix.(map[string]any)
	f := fixer{inst: inst, path: path, files: files, block: res.Block}
	switch m["op"] {
	case "set":
		return f.set(m["value"])
	case "remove":
		return f.remove()
	case "add_block":
		body, ok := m["body"].(map[string]any)
		if !ok {
			return Edit{}, refused("the body of add_block is not an object")
		}
		return f.addBlock(body)
	}
	return Edit{}, refused("%v is not a fix", fix)
}

func refused(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrNoFix, fmt.Sprintf(format, args...))
}

// fixer applies one fix at path of inst, whose type's schema is block.
type fixer struct {
	inst  *unit.Instance
	path  []any
	files *Files
	block *schema.Block
	// data is the content of the file the fix edits, once read.
	data []byte
}

// set writes value at the path.
func (f *fixer) set(value any) (Edit, error) {
	// The type at the path of a value of the instance's type.
	t, ok := f.inst.Value.Type(), true
	for _, step := range f.path {
		if t, ok = stepType(t, step); !ok {
			break
		}
	}
	if !ok {
		return Edit{}, refused("the path is not in the schema of %s", f.inst.Addr.TypeKey())
	}
	v, err := valueOf(value, t)
	if err != nil {
		return Edit{}, err
	}
	if w, ok := f.inst.Origin.Ranges[unit.PathKey(f.path)]; ok {
		n, err := f.written(w)
		if err != nil {
			return Edit{}, err
		}
		if n.expr == nil {
			return Edit{}, refused("a block is set by its attributes")
		}
		if len(n.expr.Variables()) > 0 {
			return Edit{}, refused("the value is read from other values")
		}
		return f.edit(n.expr.Range(), string(hclwrite.TokensForValue(v).Bytes()))
	}
	name, ok := f.path[len(f.path)-1].(string)
	a := f.parentSchema().Attributes[name]
	if !ok || a == nil || !a.Required && !a.Optional {
		return Edit{}, refused("%s is not an attribute the configuration writes", unit.PathKey(f.path))
	}
	file := hclwrite.NewEmptyFile()
	file.Body().SetAttributeValue(name, v)
	return f.insert(file.Bytes())
}

// remove deletes what writes the path.
func (f *fixer) remove() (Edit, error) {
	w, ok := f.inst.Origin.Ranges[unit.PathKey(f.path)]
	if !ok {
		return Edit{}, refused("the configuration does not write %s", unit.PathKey(f.path))
	}
	if a := attributeAt(f.block, f.path); a != nil && a.Required {
		return Edit{}, refused("%s is required", unit.PathKey(f.path))
	}
	n, err := f.written(w)
	if err != nil {
		return Edit{}, err
	}
	// An argument or a nested block of the instance's block that an override
	// file writes replaces what the files before it write, which deleting it
	// would bring back.
	if top := n.attr != nil && len(f.path) == 1 || n.block != nil && len(f.path) == 2; top && tfpath.IsOverrideFile(w.Range.Filename) {
		return Edit{}, refused("an override file writes %v", f.path[0])
	}
	switch {
	case n.attr != nil:
		return f.edit(lines(f.data, n.attr.SrcRange), "")
	case n.block != nil:
		return f.edit(lines(f.data, n.block.Range()), "")
	}
	// An item or an element is deleted up to the next, or from the one
	// before when it is the last, so their separators stay as they were.
	r := n.items[n.at]
	switch {
	case n.at+1 < len(n.items):
		r.End = n.items[n.at+1].Start
	case n.at > 0:
		r.Start = n.items[n.at-1].End
	default:
		r.End = n.close
	}
	return f.edit(r, "")
}

// addBlock adds a block, of the type the last step of the path names, with
// body to the block that holds the path.
func (f *fixer) addBlock(body map[string]any) (Edit, error) {
	name, _ := f.path[len(f.path)-1].(string)
	nb := f.parentSchema().Blocks[name]
	if nb == nil {
		return Edit{}, refused("%s is not a block of the schema", unit.PathKey(f.path))
	}
	if _, ok := f.inst.Origin.Ranges[unit.PathKey(append(slices.Clip(f.path), 0))]; ok {
		return Edit{}, refused("the configuration writes %s", unit.PathKey(f.path))
	}
	file := hclwrite.NewEmptyFile()
	if err := writeBody(file.Body().AppendNewBlock(name, nil).Body(), nb.Block, body); err != nil {
		return Edit{}, err
	}
	return f.insert(file.Bytes())
}

// writeBody writes body, an object of the attributes and nested blocks of b,
// into out. It refuses a body that omits a Required attribute of b, which
// Terraform refuses: the embedded schemas do not record the nested blocks a
// block requires (min_items), so a body that omits one is written.
func writeBody(out *hclwrite.Body, b *schema.Block, body map[string]any) error {
	names := make([]string, 0, len(body))
	for name := range body {
		names = append(names, name)
	}
	sort.Strings(names)
	if required := omitted(b, body); len(required) > 0 {
		return refused("the body of the block omits %v, which it requires", required)
	}
	// The attributes come first, then the blocks.
	var blocks []string
	for _, name := range names {
		a := b.Attributes[name]
		if a == nil || !a.Required && !a.Optional {
			blocks = append(blocks, name)
			continue
		}
		v, err := valueOf(body[name], a.ImpliedType())
		if err != nil {
			return err
		}
		out.SetAttributeValue(name, v)
	}
	for _, name := range blocks {
		nb := b.Blocks[name]
		if nb == nil {
			return refused("%s is not an attribute or a block of the schema", name)
		}
		elems, ok := body[name].([]any)
		if !ok {
			elems = []any{body[name]}
		}
		for _, e := range elems {
			m, ok := e.(map[string]any)
			if !ok {
				return refused("the body of the block %s is not an object", name)
			}
			if err := writeBody(out.AppendNewBlock(name, nil).Body(), nb.Block, m); err != nil {
				return err
			}
		}
	}
	return nil
}

// omitted returns the Required attributes of b that body does not write,
// sorted.
func omitted(b *schema.Block, body map[string]any) []string {
	var out []string
	for name, a := range b.Attributes {
		if v, ok := body[name]; a.Required && (!ok || v == nil) {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// parentSchema is the schema of the block that holds the path.
func (f *fixer) parentSchema() *schema.Block {
	b := f.block
	for _, step := range f.path[:len(f.path)-1] {
		name, ok := step.(string)
		if !ok {
			continue
		}
		nb := b.Blocks[name]
		if nb == nil {
			return &schema.Block{}
		}
		b = nb.Block
	}
	return b
}

// attributeAt is the schema attribute of b at path, a payload path of a
// value of b, through its nested blocks and nested attributes; nil when path
// ends in a block, an item of an attribute's value or no attribute of b.
func attributeAt(b *schema.Block, path []any) *schema.Attribute {
	attrs := map[string]*schema.Attribute{}
	if b != nil {
		attrs = b.Attributes
	}
	var a *schema.Attribute
	for _, step := range path {
		name, ok := step.(string)
		if !ok {
			continue
		}
		if a != nil && a.Nested == nil {
			return nil
		}
		if a = attrs[name]; a != nil {
			attrs = nil
			if a.Nested != nil {
				attrs = a.Nested.Attributes
			}
			continue
		}
		if b == nil || b.Blocks[name] == nil {
			return nil
		}
		b = b.Blocks[name].Block
		attrs = b.Attributes
	}
	return a
}

// insert inserts text, attributes or blocks hclwrite wrote, at the end of the
// block that holds the path: the block of the instance, or the nested block
// the parent of the path names, which the configuration must write exactly.
func (f *fixer) insert(text []byte) (Edit, error) {
	var blk *hclsyntax.Block
	if parent := f.path[:len(f.path)-1]; len(parent) == 0 {
		p, err := f.parse(f.inst.Origin.Range.Filename)
		if err != nil {
			return Edit{}, err
		}
		blk = instanceBlock(p.body, f.inst, f.inst.Origin.Range.Start.Line)
	} else if w, ok := f.inst.Origin.Ranges[unit.PathKey(parent)]; ok {
		n, err := f.written(w)
		if err != nil {
			return Edit{}, err
		}
		blk = n.block
	}
	if blk == nil {
		return Edit{}, refused("the configuration writes no block that holds %s", unit.PathKey(f.path))
	}
	// The text goes on lines of its own, before the line of the closing
	// brace, indented one level deeper than the block. A block written on
	// one line is broken after its opening brace and before its closing one,
	// and its argument, if any, goes on a line of its own: Terraform refuses
	// an argument on the line of the opening brace of a block of more lines.
	first := f.data[lineStart(f.data, blk.TypeRange.Start.Byte):]
	indent := string(first[:len(first)-len(bytes.TrimLeft(first, " \t"))])
	var out bytes.Buffer
	open, closing := blk.OpenBraceRange.End.Byte, blk.CloseBraceRange.Start.Byte
	start := lineStart(f.data, closing)
	end := start
	oneLine := lineStart(f.data, open) == start
	if oneLine {
		start, end = open, closing
		out.WriteByte('\n')
		if arg := bytes.TrimSpace(f.data[open:closing]); len(arg) > 0 {
			out.WriteString(indent + "  ")
			out.Write(arg)
			out.WriteByte('\n')
		}
	}
	for _, line := range bytes.SplitAfter(bytes.TrimSuffix(text, []byte("\n")), []byte("\n")) {
		out.WriteString(indent + "  ")
		out.Write(line)
	}
	out.WriteByte('\n')
	if oneLine {
		out.WriteString(indent)
	}
	return f.edit(hcl.Range{Filename: blk.TypeRange.Filename, Start: hcl.Pos{Byte: start}, End: hcl.Pos{Byte: end}}, out.String())
}

// instanceBlock is the resource or data block of body that declares inst, on
// line.
func instanceBlock(body *hclsyntax.Body, inst *unit.Instance, line int) *hclsyntax.Block {
	kind := resourceBlock
	if inst.Addr.Mode == unit.Data {
		kind = dataVariable
	}
	for _, blk := range body.Blocks {
		if blk.Type == kind && slices.Equal(blk.Labels, []string{inst.Addr.Type, inst.Addr.Name}) && blk.TypeRange.Start.Line == line {
			return blk
		}
	}
	return nil
}

// node is what writes a value: an attribute, a block, or an item of an
// object or an element of a tuple, the item or element at of items, whose
// constructor's closing brace or bracket is at close.
type node struct {
	attr  *hclsyntax.Attribute
	block *hclsyntax.Block
	expr  hclsyntax.Expression
	items []hcl.Range
	at    int
	close hcl.Pos
}

// written returns the node of the file of w whose range is w's, which must be
// exact.
func (f *fixer) written(w unit.Written) (node, error) {
	if !w.Exact {
		return node{}, refused("%s is not the only range that writes the value", w.Range)
	}
	p, err := f.parse(w.Range.Filename)
	if err != nil {
		return node{}, err
	}
	n, found := p.nodes[[2]int{w.Range.Start.Byte, w.Range.End.Byte}]
	if !found {
		return node{}, refused("nothing at %s writes the value", w.Range)
	}
	return n, nil
}

// nodesOf indexes the nodes of body that write a value by the start and end
// bytes of their range: an attribute, a block by its definition, an item of
// an object or an element of a tuple. A range keeps its first node in
// depth-first order. The index is built once per file, so each fix finds its
// node without walking the file again.
func nodesOf(body *hclsyntax.Body) map[[2]int]node {
	nodes := map[[2]int]node{}
	add := func(r hcl.Range, n node) {
		k := [2]int{r.Start.Byte, r.End.Byte}
		if _, ok := nodes[k]; !ok {
			nodes[k] = n
		}
	}
	_ = hclsyntax.VisitAll(body, func(x hclsyntax.Node) hcl.Diagnostics {
		switch x := x.(type) {
		case *hclsyntax.Attribute:
			add(x.SrcRange, node{attr: x, expr: x.Expr})
		case *hclsyntax.Block:
			add(x.DefRange(), node{block: x})
		case *hclsyntax.ObjectConsExpr:
			items := make([]hcl.Range, len(x.Items))
			for i, item := range x.Items {
				items[i] = hcl.RangeBetween(item.KeyExpr.Range(), item.ValueExpr.Range())
			}
			for i, r := range items {
				add(r, node{expr: x.Items[i].ValueExpr, items: items, at: i, close: closeOf(x.SrcRange)})
			}
		case *hclsyntax.TupleConsExpr:
			items := make([]hcl.Range, len(x.Exprs))
			for i, e := range x.Exprs {
				items[i] = e.Range()
			}
			for i, r := range items {
				add(r, node{expr: x.Exprs[i], items: items, at: i, close: closeOf(x.SrcRange)})
			}
		}
		return nil
	})
	return nodes
}

// closeOf is the position of the closing brace or bracket of a constructor
// whose range is r.
func closeOf(r hcl.Range) hcl.Pos {
	return hcl.Pos{Byte: r.End.Byte - 1}
}

// parse reads and parses the file the fix edits.
func (f *fixer) parse(file string) (parsedFile, error) {
	if tfpath.IsJSONConfig(file) {
		return parsedFile{}, refused("%s is a JSON file", file)
	}
	p := f.files.parse(file)
	if p.err != nil {
		return parsedFile{}, p.err
	}
	f.data = p.data
	return p, nil
}

// Files are the files of a unit its fixes edit: each is read and parsed once,
// for every fix in it, since a fix reads its syntax and changes none of it.
type Files struct {
	src    func(file string) ([]byte, bool)
	mu     sync.Mutex
	parsed map[string]parsedFile
}

// parsedFile is a file of Files, parsed, or why a fix cannot edit it.
type parsedFile struct {
	body  *hclsyntax.Body
	nodes map[[2]int]node
	data  []byte
	err   error
}

// NewFiles returns the Files src reads: the content of a file of the unit, or
// false for a file the scan does not have.
func NewFiles(src func(file string) ([]byte, bool)) *Files {
	return &Files{src: src, parsed: map[string]parsedFile{}}
}

func (fs *Files) parse(file string) parsedFile {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	if p, ok := fs.parsed[file]; ok {
		return p
	}
	var p parsedFile
	if data, ok := fs.src(file); !ok {
		p.err = refused("the scan does not have %s", file)
	} else if parsed, diags := hclsyntax.ParseConfig(data, file, hcl.InitialPos); diags.HasErrors() {
		p.err = refused("%s does not parse", file)
	} else {
		p.body, _ = parsed.Body.(*hclsyntax.Body)
		p.nodes = nodesOf(p.body)
		p.data = data
	}
	fs.parsed[file] = p
	return p
}

// edit is the edit that replaces the bytes of r in the file with text, with
// the lines and columns of r.
func (f *fixer) edit(r hcl.Range, text string) (Edit, error) {
	r.Start, r.End = position(f.data, r.Start.Byte), position(f.data, r.End.Byte)
	return Edit{Range: r, Text: text}, nil
}

// lines is r with the whole lines it is on when nothing else is on them, so
// deleting it leaves no empty line.
func lines(data []byte, r hcl.Range) hcl.Range {
	start := lineStart(data, r.Start.Byte)
	end := r.End.Byte
	for end < len(data) && (data[end] == ' ' || data[end] == '\t' || data[end] == '\r') {
		end++
	}
	if len(bytes.TrimSpace(data[start:r.Start.Byte])) > 0 || end < len(data) && data[end] != '\n' {
		return r
	}
	if end < len(data) {
		end++
	}
	return hcl.Range{Filename: r.Filename, Start: hcl.Pos{Byte: start}, End: hcl.Pos{Byte: end}}
}

// lineStart is the offset of the line of data offset is on.
func lineStart(data []byte, offset int) int {
	return bytes.LastIndexByte(data[:offset], '\n') + 1
}

// position is the line and the column, in bytes, of offset in data.
func position(data []byte, offset int) hcl.Pos {
	start := lineStart(data, offset)
	return hcl.Pos{Line: bytes.Count(data[:start], []byte("\n")) + 1, Column: offset - start + 1, Byte: offset}
}

// stepType is the type of what step, a step of a payload path, names in a
// value of type t.
func stepType(t cty.Type, step any) (cty.Type, bool) {
	if name, ok := step.(string); ok {
		switch {
		case t.IsObjectType() && t.HasAttribute(name):
			return t.AttributeType(name), true
		case t.IsMapType():
			return t.ElementType(), true
		}
		return cty.NilType, false
	}
	i, ok := unit.StepIndex(step)
	switch {
	case !ok:
	case t.IsListType() || t.IsSetType():
		return t.ElementType(), true
	case t.IsTupleType() && i >= 0 && i < t.Length():
		return t.TupleElementType(i), true
	case i == 0 && t.IsObjectType():
		// The payload writes a single block as a list of one.
		return t, true
	}
	return cty.NilType, false
}

// valueOf is value, as a rule gives it, of type t, which Terraform would
// convert it to.
func valueOf(value any, t cty.Type) (cty.Value, error) {
	data, err := json.Marshal(value)
	if err == nil && t == cty.DynamicPseudoType {
		t, err = ctyjson.ImpliedType(data)
	}
	if err != nil {
		return cty.NilVal, refused("the value %v is not a value of Terraform", value)
	}
	v, err := ctyjson.Unmarshal(data, t)
	if err != nil {
		return cty.NilVal, refused("the value %s is not a %s", data, t.FriendlyName())
	}
	return v, nil
}

// sensitive reports whether path, a payload path of inst, is in or over a
// sensitive path of inst.
func sensitive(inst *unit.Instance, path []any) bool {
	return slices.ContainsFunc(inst.Sensitive, func(s cty.Path) bool {
		for i := range min(len(s), len(path)) {
			if !sameStep(s[i], path[i]) {
				return false
			}
		}
		return true
	})
}

// sameStep reports whether a step of a cty path and one of a payload path
// name the same attribute, key or index.
func sameStep(step cty.PathStep, p any) bool {
	switch s := step.(type) {
	case cty.GetAttrStep:
		return s.Name == p
	case cty.IndexStep:
		if s.Key.Type() == cty.String {
			return s.Key.AsString() == p
		}
		i, ok := unit.StepIndex(p)
		return ok && s.Key.Type() == cty.Number && s.Key.AsBigFloat().Cmp(new(big.Float).SetInt64(int64(i))) == 0
	}
	return false
}
