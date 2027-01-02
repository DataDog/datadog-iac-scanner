/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package config

import (
	"maps"
	"slices"

	"github.com/hashicorp/hcl/v2"
	"github.com/zclconf/go-cty/cty"
)

// dynamicType is the type of a dynamic block.
const dynamicType = "dynamic"

// representativeMark marks the value of the iteration of a representative
// block. No value keeps it: the iterator of such a block is rebound as
// unknown wherever its content reads it.
type representativeMark struct{}

// repBody wraps a body for ext/dynblock so that a dynamic block whose
// for_each is unknown, at any depth, gives one representative block instead
// of a block whose whole value is unknown: its content, with its iterator's
// key and value unknown. Terraform plans such a block as wholly unknown, which
// hides what is known in it. The DefRange of each dynamic block that gave a
// representative is set in represented, and that of each dynamic block in
// dynamic: the blocks dynblock generates have it. A dynamic block with labels,
// whose labels would be unknown, keeps dynblock's unknown block. iterators
// are the iterators of the dynamic blocks it is the content of, outermost
// first, which its expressions rebind as unknown in the iteration of a
// representative.
type repBody struct {
	hcl.Body
	represented map[hcl.Range]bool
	dynamic     map[hcl.Range]bool
	iterators   []string
}

func (b repBody) Content(s *hcl.BodySchema) (*hcl.BodyContent, hcl.Diagnostics) {
	c, diags := b.Body.Content(s)
	return b.wrap(c), diags
}

func (b repBody) PartialContent(s *hcl.BodySchema) (*hcl.BodyContent, hcl.Body, hcl.Diagnostics) {
	c, rest, diags := b.Body.PartialContent(s)
	return b.wrap(c), repBody{Body: rest, represented: b.represented, dynamic: b.dynamic, iterators: b.iterators}, diags
}

func (b repBody) JustAttributes() (hcl.Attributes, hcl.Diagnostics) {
	attrs, diags := b.Body.JustAttributes()
	return b.attributes(attrs), diags
}

// wrap wraps the expressions and the bodies of the blocks of c.
func (b repBody) wrap(c *hcl.BodyContent) *hcl.BodyContent {
	if c == nil {
		return nil
	}
	out := *c
	out.Attributes = b.attributes(c.Attributes)
	out.Blocks = make(hcl.Blocks, len(c.Blocks))
	for i, blk := range c.Blocks {
		wrapped := *blk
		inner := repBody{Body: blk.Body, represented: b.represented, dynamic: b.dynamic, iterators: b.iterators}
		if blk.Type == dynamicType && len(blk.Labels) == 1 {
			b.dynamic[blk.DefRange] = true
			wrapped.Body = &dynamicBody{repBody: inner, label: blk.Labels[0], def: blk.DefRange}
		} else {
			wrapped.Body = inner
		}
		out.Blocks[i] = &wrapped
	}
	return &out
}

// attributes wraps each expression of attrs so that it reads the iterators of
// b's representatives as unknown.
func (b repBody) attributes(attrs hcl.Attributes) hcl.Attributes {
	if len(b.iterators) == 0 || len(attrs) == 0 {
		return attrs
	}
	out := make(hcl.Attributes, len(attrs))
	for name, a := range attrs {
		wrapped := *a
		wrapped.Expr = iterExpr{Expression: a.Expr, iterators: b.iterators}
		out[name] = &wrapped
	}
	return out
}

// dynamicBody is the body of a dynamic block, of the block type label, whose
// DefRange is def. Its for_each gives one representative iteration when it is
// unknown, and its content is the content of a block of its iterator.
type dynamicBody struct {
	repBody
	label string
	def   hcl.Range
}

func (b *dynamicBody) Content(s *hcl.BodySchema) (*hcl.BodyContent, hcl.Diagnostics) {
	c, diags := b.Body.Content(s)
	if c == nil {
		return nil, diags
	}
	out := *c
	out.Attributes = b.attributes(c.Attributes)
	iterator := b.label
	if a, ok := c.Attributes["iterator"]; ok {
		if t, diags := hcl.AbsTraversalForExpr(a.Expr); !diags.HasErrors() && len(t) == 1 {
			iterator = t.RootName()
		}
	}
	if a, ok := out.Attributes["for_each"]; ok && c.Attributes["labels"] == nil {
		out.Attributes = maps.Clone(out.Attributes)
		wrapped := *a
		wrapped.Expr = &forEachExpr{Expression: a.Expr, represented: b.represented, def: b.def}
		out.Attributes["for_each"] = &wrapped
	}
	// The content reads the iterators of b and this block's.
	iterators := append(slices.Clip(b.iterators), iterator)
	out.Blocks = make(hcl.Blocks, len(c.Blocks))
	for i, blk := range c.Blocks {
		wrapped := *blk
		wrapped.Body = repBody{Body: blk.Body, represented: b.represented, dynamic: b.dynamic, iterators: iterators}
		out.Blocks[i] = &wrapped
	}
	return &out, diags
}

// forEachExpr is the for_each of a dynamic block whose DefRange is def. An
// unknown value is one iteration, whose value has representativeMark, and
// the marks of the value Terraform would iterate on.
type forEachExpr struct {
	hcl.Expression
	represented map[hcl.Range]bool
	def         hcl.Range
}

func (e *forEachExpr) Value(ctx *hcl.EvalContext) (cty.Value, hcl.Diagnostics) {
	v, diags := e.Expression.Value(ctx)
	if diags.HasErrors() {
		return v, diags
	}
	if u, marks := v.Unmark(); !u.IsKnown() {
		e.represented[e.def] = true
		return cty.TupleVal([]cty.Value{cty.DynamicVal.Mark(representativeMark{})}).WithMarks(marks), diags
	}
	return v, diags
}

func (e *forEachExpr) UnwrapExpression() hcl.Expression { return e.Expression }

// iterExpr is an expression in the content of dynamic blocks whose iterators
// are iterators. In the iteration of a representative, it reads the
// iterator's key and value as unknown.
type iterExpr struct {
	hcl.Expression
	iterators []string
}

func (e iterExpr) Value(ctx *hcl.EvalContext) (cty.Value, hcl.Diagnostics) {
	unknown := cty.ObjectVal(map[string]cty.Value{"key": cty.DynamicVal, "value": cty.DynamicVal})
	child := ctx.NewChild()
	child.Variables = map[string]cty.Value{}
	for _, name := range e.iterators {
		it := variable(ctx, name)
		if it != cty.NilVal && it.Type().IsObjectType() && it.Type().HasAttribute("value") &&
			it.GetAttr("value").HasMark(representativeMark{}) {
			child.Variables[name] = unknown
		}
	}
	return e.Expression.Value(child)
}

func (e iterExpr) UnwrapExpression() hcl.Expression { return e.Expression }
