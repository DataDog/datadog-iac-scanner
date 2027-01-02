/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package config

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	hcljson "github.com/hashicorp/hcl/v2/json"
	"github.com/zclconf/go-cty/cty"
	"github.com/zclconf/go-cty/cty/convert"

	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/tfeval"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/unit"
)

// hole stands in the text of a template for a part whose value is not known.
// It is a character of the private use area, which a JSON string may hold and
// JSON text may not hold anywhere else: a hole in a string makes the string
// unknown, and one elsewhere, which would write the structure of the text,
// makes the text no JSON.
const hole = "\ue000"

// holeOfMany is a hole for a part that may write JSON text when it expands,
// as join("\",\"", list) writes the elements of an array in one string: an
// array with a string it is in may have any elements (scalarPart).
const holeOfMany = "\ue001"

// holeIn reports whether s holds a hole of either kind.
func holeIn(s string) bool {
	return strings.Contains(s, hole) || strings.Contains(s, holeOfMany)
}

// scalarPart reports whether expr, a part of a template whose value is not
// known, writes one string of a JSON document when it expands: a reference
// to an attribute of a resource or a data source, as an ARN, or a choice
// between such parts. A function, as join or formatlist, a directive, or a
// variable, a local value or a module output, which may be one, is not
// proven to.
func scalarPart(expr hclsyntax.Expression) bool {
	switch e := expr.(type) {
	case *hclsyntax.LiteralValueExpr:
		return true
	case *hclsyntax.ScopeTraversalExpr:
		switch e.Traversal.RootName() {
		case "var", "local", "module", "each", countAttr, "self", "terraform", "path":
			return false
		}
		return true
	case *hclsyntax.RelativeTraversalExpr:
		return scalarPart(e.Source)
	case *hclsyntax.IndexExpr:
		return scalarPart(e.Collection)
	case *hclsyntax.ParenthesesExpr:
		return scalarPart(e.Expression)
	case *hclsyntax.ConditionalExpr:
		return scalarPart(e.TrueResult) && scalarPart(e.FalseResult)
	}
	return false
}

// templateText is the text a template evaluates to, with a hole for each part
// that does not evaluate to a known string, and the parts it is made of, in
// order, so that an offset of the text is a position of the source.
type templateText struct {
	text  []byte
	parts []textPart
}

// textPart is a part of a template: the offset of its text in the text of the
// template, and its range in the source. A literal part maps each offset of
// its text to a line of its range; any other part is at its start. skip is
// the number of lines of white space the source of a literal part starts with
// that its text does not, which a strip marker (~) of the part before it
// strips, lead the bytes of the source before its text then and col the
// column of its text.
type textPart struct {
	at              int
	rng             hcl.Range
	literal         string
	skip, lead, col int
}

// templateOf returns the text of expr when it is a template, in either
// syntax, evaluated in ctx: a heredoc or a quoted string of the native
// syntax, or a string of the JSON syntax, which hcl reads as a template. A
// part is a hole when it does not evaluate, is not wholly known, is
// sensitive, does not convert to a string or holds a path of root, as
// fromExpressions leaves such a value out. src, when not nil, is the source of
// the file of expr, which places the text of a literal part past the white
// space a strip marker strips from it. ok is false for any other expression,
// a template that is one interpolation alone, and a literal that holds a
// hole.
func templateOf(expr hcl.Expression, ctx *hcl.EvalContext, root string, src []byte) (*templateText, bool) {
	if expr == nil {
		return nil, false
	}
	tmpl, _ := expr.(*hclsyntax.TemplateExpr)
	inJSON := false
	if _, native := expr.(hclsyntax.Expression); !native {
		// A string of the JSON syntax, verbatim with a nil context.
		v, diags := expr.Value(nil)
		if diags.HasErrors() || !v.IsKnown() || v.IsNull() || v.Type() != cty.String {
			return nil, false
		}
		parsed, diags := hclsyntax.ParseTemplate([]byte(v.AsString()), expr.Range().Filename, expr.Range().Start)
		if diags.HasErrors() {
			return nil, false
		}
		tmpl, _ = parsed.(*hclsyntax.TemplateExpr)
		// The template is parsed from the value of the string, not the file.
		inJSON, src = true, nil
	}
	if tmpl == nil {
		return nil, false
	}
	var t templateText
	for _, part := range tmpl.Parts {
		p := textPart{at: len(t.text), rng: part.Range()}
		if inJSON {
			// The positions of a string of the JSON syntax are those of its
			// text without escapes: its line alone is right.
			p.rng = expr.Range()
		}
		var s string
		if lit, ok := part.(*hclsyntax.LiteralValueExpr); ok && lit.Val.Type() == cty.String {
			s, p.literal = lit.Val.AsString(), lit.Val.AsString()
			if holeIn(s) {
				return nil, false
			}
			p.skip, p.lead, p.col = stripped(src, p.rng, p.literal)
		} else {
			s = partText(part, ctx, root)
		}
		t.text = append(t.text, s...)
		t.parts = append(t.parts, p)
	}
	return &t, true
}

// partText is the text of expr, a part of a template that is no literal: its
// string when it is known (knownText), and otherwise a hole, of many when it
// may write more than one string of a JSON document (scalarPart).
func partText(expr hclsyntax.Expression, ctx *hcl.EvalContext, root string) string {
	if v, ok := knownText(expr, ctx, root); ok {
		return v
	}
	if !scalarPart(expr) {
		return holeOfMany
	}
	return hole
}

// knownText is the string expr, a part of a template, evaluates to in ctx,
// when it is known, not sensitive and holds no path of root.
func knownText(expr hclsyntax.Expression, ctx *hcl.EvalContext, root string) (string, bool) {
	v, diags := expr.Value(ctx)
	if diags.HasErrors() || !v.IsWhollyKnown() {
		return "", false
	}
	v, marks := v.UnmarkDeep()
	if marks.Has(tfeval.SensitiveMark) {
		return "", false
	}
	s, err := convert.Convert(v, cty.String)
	if err != nil || s.IsNull() || root != "" && strings.Contains(s.AsString(), root) {
		return "", false
	}
	return s.AsString(), true
}

// pos is the position of the source that writes the byte at offset off of the
// text of t: on the line of a literal part that writes it, else at the start
// of the part.
func (t *templateText) pos(off int) hcl.Pos {
	// The last part that starts at or before off.
	i, _ := slices.BinarySearchFunc(t.parts, off+1, func(p textPart, target int) int { return p.at - target })
	if i == 0 {
		return hcl.Pos{}
	}
	p := t.parts[i-1]
	start := p.rng.Start
	if p.literal == "" || p.rng.Start.Line == p.rng.End.Line {
		return start
	}
	n := min(off-p.at, len(p.literal))
	before := p.literal[:n]
	lines := strings.Count(before, "\n")
	switch {
	case lines == 0 && p.skip == 0:
		return hcl.Pos{Line: start.Line, Column: start.Column + n, Byte: start.Byte + n}
	case lines == 0:
		// On the line the stripped white space ends, past it.
		return hcl.Pos{Line: start.Line + p.skip, Column: p.col + n, Byte: start.Byte + p.lead + n}
	}
	return hcl.Pos{Line: start.Line + p.skip + lines, Column: n - strings.LastIndexByte(before, '\n'), Byte: start.Byte + p.lead + n}
}

// stripped returns the number of lines of white space the source of a literal
// part, at rng of src, starts with that its text, literal, does not, and the
// bytes of the source before its text and the column of its text then: the
// white space a strip marker of the part before strips. A heredoc that
// strips indentation keeps the lines. skip is 0 when src does not hold rng.
func stripped(src []byte, rng hcl.Range, literal string) (skip, lead, col int) {
	if rng.Start.Byte < 0 || rng.End.Byte < rng.Start.Byte || rng.End.Byte > len(src) {
		return 0, 0, 0
	}
	source := src[rng.Start.Byte:rng.End.Byte]
	white := func(r rune) bool { return r == ' ' || r == '\t' || r == '\r' || r == '\n' }
	srcText, litText := bytes.TrimLeftFunc(source, white), strings.TrimLeftFunc(literal, white)
	if litText != "" && (len(srcText) == 0 || srcText[0] != litText[0]) {
		// src is not the source expr was parsed from.
		return 0, 0, 0
	}
	srcLead := source[:len(source)-len(srcText)]
	litLead := literal[:len(literal)-len(litText)]
	skip = bytes.Count(srcLead, []byte("\n")) - strings.Count(litLead, "\n")
	if skip <= 0 {
		return 0, 0, 0
	}
	return skip, len(srcLead) - len(litLead), len(srcLead) - bytes.LastIndexByte(srcLead, '\n') - len(litLead)
}

// templateDocument returns the JSON document the template expr writes, as
// templateOf reads it in ctx, with an unknown string for each string a hole is
// in, and an unknown array for each array a string with a hole of many is an
// element of: the document an attribute that interpolates unknown values into
// JSON text will hold. ok is false when expr is no template, or its text, holes
// aside, is not one JSON object: a hole outside a string, in a key among
// them, may change what the document is.
func templateDocument(expr hcl.Expression, ctx *hcl.EvalContext, root string) (cty.Value, bool) {
	t, ok := templateOf(expr, ctx, root, nil)
	if !ok || !bytes.HasPrefix(bytes.TrimSpace(t.text), []byte("{")) {
		return cty.NilVal, false
	}
	dec := json.NewDecoder(bytes.NewReader(t.text))
	dec.UseNumber()
	var doc any
	if dec.Decode(&doc) != nil || dec.More() {
		return cty.NilVal, false
	}
	return documentValue(doc)
}

// documentValue is the value of v, a value encoding/json decoded with exact
// numbers, with a string that holds a hole unknown, and an array with an
// element that is a string with a hole of many unknown: the hole may write
// any number of elements. ok is false when a key of an object holds a hole.
func documentValue(v any) (cty.Value, bool) {
	switch v := v.(type) {
	case nil:
		return cty.NullVal(cty.DynamicPseudoType), true
	case bool:
		return cty.BoolVal(v), true
	case string:
		if holeIn(v) {
			return cty.UnknownVal(cty.String), true
		}
		return cty.StringVal(v), true
	case json.Number:
		n, err := cty.ParseNumberVal(v.String())
		return n, err == nil
	case []any:
		elems := make([]cty.Value, len(v))
		for i, e := range v {
			if s, ok := e.(string); ok && strings.Contains(s, holeOfMany) {
				return cty.DynamicVal, true
			}
			var ok bool
			if elems[i], ok = documentValue(e); !ok {
				return cty.NilVal, false
			}
		}
		return cty.TupleVal(elems), true
	case map[string]any:
		attrs := make(map[string]cty.Value, len(v))
		for k, e := range v {
			var ok bool
			if attrs[k], ok = documentValue(e); !ok || holeIn(k) {
				return cty.NilVal, false
			}
		}
		return cty.ObjectVal(attrs), true
	}
	return cty.NilVal, false
}

// documentOrigin returns where expr, the expression of an attribute in the
// native syntax, writes the values of the JSON document it evaluates to, in
// ctx: jsonencode of a constructor, whose items and elements have their
// ranges, or a template whose text, as templateOf reads it, is a JSON object
// or array, each key and element of which is on the line of the source that
// writes it. It is nil for any other expression, and for a template of the
// JSON syntax, whose positions hcl does not know but for its line. A heredoc
// or a string that does not start as a JSON object or array is not read.
// source gives the source of the file of a template.
func documentOrigin(expr hcl.Expression, ctx *hcl.EvalContext, root string, source func(file string) []byte) *unit.Document {
	switch e := expr.(type) {
	case *hclsyntax.FunctionCallExpr:
		if e.Name != jsonencode || len(e.Args) != 1 || e.ExpandFinal {
			return nil
		}
		d := documentNode(e.Args[0], ctx, func(r hcl.Range) hcl.Range { return r })
		if d.Items == nil && d.Elems == nil {
			return nil
		}
		return d
	case *hclsyntax.TemplateExpr:
		if !startsDocument(e) {
			return nil
		}
		t, ok := templateOf(e, ctx, root, source(e.Range().Filename))
		if !ok {
			return nil
		}
		jx, diags := hcljson.ParseExpression(t.text, e.Range().Filename)
		if diags.HasErrors() {
			return nil
		}
		return documentNode(jx, nil, func(r hcl.Range) hcl.Range {
			return hcl.Range{Filename: e.Range().Filename, Start: t.pos(r.Start.Byte), End: t.pos(max(r.Start.Byte, r.End.Byte-1))}
		})
	}
	return nil
}

// startsDocument reports whether the first part of tmpl is literal text that
// starts, past white space, as a JSON object or array, which most templates,
// a string of a name for one, are not.
func startsDocument(tmpl *hclsyntax.TemplateExpr) bool {
	if len(tmpl.Parts) == 0 {
		return false
	}
	lit, ok := tmpl.Parts[0].(*hclsyntax.LiteralValueExpr)
	if !ok || lit.Val.Type() != cty.String || !lit.Val.IsKnown() {
		return false
	}
	s := strings.TrimLeft(lit.Val.AsString(), " \t\r\n")
	return strings.HasPrefix(s, "{") || strings.HasPrefix(s, "[")
}

// documentNode is where expr, an object or tuple constructor evaluated in ctx
// or a value of JSON, writes its value and the values in it, its ranges
// mapped by rng. A key that does not evaluate to a known string is left out.
func documentNode(expr hcl.Expression, ctx *hcl.EvalContext, rng func(hcl.Range) hcl.Range) *unit.Document {
	d := &unit.Document{Range: rng(expr.Range())}
	item := func(k, v hcl.Expression) {
		key, diags := k.Value(ctx)
		if diags.HasErrors() || !key.IsWhollyKnown() || key.IsNull() || key.Type() != cty.String {
			return
		}
		key, _ = key.Unmark()
		child := documentNode(v, ctx, rng)
		child.Range = rng(hcl.RangeBetween(k.Range(), v.Range()))
		d.Items[key.AsString()] = child
	}
	elems := func(xs []hcl.Expression) {
		d.Elems = make([]*unit.Document, 0, len(xs))
		for _, x := range xs {
			d.Elems = append(d.Elems, documentNode(x, ctx, rng))
		}
	}
	// A value of JSON, which hcl's JSON expressions give as a map or a list.
	type jsonValue interface {
		ExprMap() []hcl.KeyValuePair
		ExprList() []hcl.Expression
	}
	switch e := hcl.UnwrapExpression(expr).(type) {
	case *hclsyntax.ObjectConsExpr:
		d.Items = make(map[string]*unit.Document, len(e.Items))
		for _, it := range e.Items {
			item(it.KeyExpr, it.ValueExpr)
		}
	case *hclsyntax.TupleConsExpr:
		exprs := make([]hcl.Expression, len(e.Exprs))
		for i, x := range e.Exprs {
			exprs[i] = x
		}
		elems(exprs)
	case hclsyntax.Expression:
	case jsonValue:
		if pairs := e.ExprMap(); pairs != nil {
			d.Items = make(map[string]*unit.Document, len(pairs))
			for _, p := range pairs {
				item(p.Key, p.Value)
			}
		} else if xs := e.ExprList(); xs != nil {
			elems(xs)
		}
	}
	return d
}

// locateDocument returns the range of the deepest step of path, a path of
// the payload of inst, that a document of inst writes (unit.Origin.Documents),
// when path goes into one and the document writes at least its first step
// in it. The path may name the attribute or its computed <name>_doc, and
// reads the document as the scanner normalizes it (policyDoc): a key not
// written in it may be written in another case, as the keys of a condition
// are lower-case; and a value that is no array is the one element of the
// list it is read as.
func locateDocument(inst *unit.Instance, path []any) (hcl.Range, bool) {
	if len(inst.Origin.Documents) == 0 {
		return hcl.Range{}, false
	}
	for n := len(path); n > 0; n-- {
		d := inst.Origin.Documents[unit.PathKey(path[:n])]
		if d == nil && n == 1 {
			d = inst.Origin.Documents[unit.PathKey(attributeOfDocument(inst, path[:1]))]
		}
		if d == nil {
			continue
		}
		moved := false
		for _, step := range path[n:] {
			next := documentStep(d, step)
			if next == nil {
				break
			}
			moved = moved || next != d
			d = next
		}
		return d.Range, moved
	}
	return hcl.Range{}, false
}

// documentStep is the value step of d names, nil for none: the value of a
// key, else of the one key that is it in another case, or an element. The
// first element of a value that is no array is the value.
func documentStep(d *unit.Document, step any) *unit.Document {
	if key, ok := step.(string); ok {
		if c := d.Items[key]; c != nil {
			return c
		}
		var found *unit.Document
		for k, c := range d.Items {
			if strings.EqualFold(k, key) {
				if found != nil {
					return nil
				}
				found = c
			}
		}
		return found
	}
	i, ok := unit.StepIndex(step)
	switch {
	case !ok:
		return nil
	case d.Elems == nil && i == 0:
		return d
	case i < 0 || i >= len(d.Elems):
		return nil
	}
	return d.Elems[i]
}

// attributeOfDocument is path with its first step, <name>_doc, the computed
// key that holds the document of the attribute name, renamed name, when the
// configuration writes name and no attribute named <name>_doc.
func attributeOfDocument(inst *unit.Instance, path []any) []any {
	if len(path) == 0 {
		return path
	}
	first, ok := path[0].(string)
	name, isDoc := strings.CutSuffix(first, "_doc")
	if !ok || !isDoc {
		return path
	}
	if _, written := inst.Origin.Ranges[unit.PathKey(path[:1])]; written {
		return path
	}
	if _, written := inst.Origin.Ranges[unit.PathKey([]any{name})]; !written {
		return path
	}
	return append([]any{name}, path[1:]...)
}
