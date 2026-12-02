/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

// Package jsonhcl reads a .tf.json configuration as an hclsyntax body, so the
// evaluator and the plain document path share one expression model for JSON
// and HCL.
package jsonhcl

import (
	"strconv"
	"strings"

	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/unknownval"
	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	hcljson "github.com/hashicorp/hcl/v2/json"
	"github.com/zclconf/go-cty/cty"
)

// Schema lists the top-level blocks of a Terraform .tf.json file the evaluator
// reads.
var Schema = &hcl.BodySchema{
	Blocks: []hcl.BlockHeaderSchema{
		{Type: "terraform"},
		{Type: "locals"},
		{Type: "variable", LabelNames: []string{"name"}},
		{Type: "output", LabelNames: []string{"name"}},
		{Type: "module", LabelNames: []string{"name"}},
		{Type: "resource", LabelNames: []string{"type", "name"}},
		{Type: "data", LabelNames: []string{"type", "name"}},
	},
}

// ParseBody reads a .tf.json file as an hclsyntax body with the top-level blocks
// the evaluator reads. ok is false when the file is not valid JSON.
func ParseBody(src []byte, filename string) (*hclsyntax.Body, bool) {
	src = unknownval.SanitizeSource(src)
	file, diags := hcljson.Parse(src, filename)
	if diags.HasErrors() {
		return nil, false
	}
	content, _, _ := file.Body.PartialContent(Schema)
	if content == nil {
		return nil, false
	}
	body := &hclsyntax.Body{
		Attributes: make(hclsyntax.Attributes),
		SrcRange:   hcl.Range{Filename: filename, Start: hcl.Pos{Line: 1, Column: 1, Byte: 0}},
	}
	for _, block := range content.Blocks {
		body.Blocks = append(body.Blocks, Block(block, src))
	}
	return body, true
}

// Block converts a JSON block to an hclsyntax block.
func Block(block *hcl.Block, src []byte) *hclsyntax.Block {
	return &hclsyntax.Block{
		Type:            block.Type,
		Labels:          block.Labels,
		Body:            Body(block.Body, src, block.DefRange),
		TypeRange:       block.TypeRange,
		LabelRanges:     block.LabelRanges,
		OpenBraceRange:  block.DefRange,
		CloseBraceRange: block.DefRange,
	}
}

// Body converts the attributes of a JSON body; src is the file source.
func Body(body hcl.Body, src []byte, defRange hcl.Range) *hclsyntax.Body {
	attrs, _ := body.JustAttributes()
	out := &hclsyntax.Body{
		Attributes: make(hclsyntax.Attributes, len(attrs)),
		SrcRange:   defRange,
	}
	for name, attr := range attrs {
		out.Attributes[name] = &hclsyntax.Attribute{
			Name:      name,
			Expr:      Expr(attr.Expr, src),
			NameRange: attr.NameRange,
			SrcRange:  attr.Range,
		}
	}
	return out
}

// Expr converts a JSON expression, keeping its interpolations as templates.
func Expr(expr hcl.Expression, src []byte) hclsyntax.Expression {
	if obj, ok := objectExprToHCL(expr, src); ok {
		return obj
	}
	if list, ok := listExprToHCL(expr, src); ok {
		return list
	}
	val, diags := expr.Value(&hcl.EvalContext{})
	if !diags.HasErrors() && val.IsWhollyKnown() {
		return &hclsyntax.LiteralValueExpr{Val: val, SrcRange: expr.Range()}
	}
	if parsed := interpolation(expr, src); parsed != nil {
		return parsed
	}
	return &hclsyntax.LiteralValueExpr{Val: cty.UnknownVal(cty.DynamicPseudoType), SrcRange: expr.Range()}
}

func objectExprToHCL(expr hcl.Expression, src []byte) (hclsyntax.Expression, bool) {
	pairs, diags := hcl.ExprMap(expr)
	if diags.HasErrors() || len(pairs) == 0 {
		return nil, false
	}
	items := make([]hclsyntax.ObjectConsItem, 0, len(pairs))
	for _, pair := range pairs {
		items = append(items, hclsyntax.ObjectConsItem{
			KeyExpr:   Expr(pair.Key, src),
			ValueExpr: Expr(pair.Value, src),
		})
	}
	return &hclsyntax.ObjectConsExpr{Items: items, SrcRange: expr.Range()}, true
}

func listExprToHCL(expr hcl.Expression, src []byte) (hclsyntax.Expression, bool) {
	items, diags := hcl.ExprList(expr)
	if diags.HasErrors() || len(items) == 0 {
		return nil, false
	}
	exprs := make([]hclsyntax.Expression, 0, len(items))
	for _, item := range items {
		exprs = append(exprs, Expr(item, src))
	}
	return &hclsyntax.TupleConsExpr{Exprs: exprs, SrcRange: expr.Range()}, true
}

func interpolation(expr hcl.Expression, src []byte) hclsyntax.Expression {
	raw := exprSource(expr, src)
	if raw == "" {
		return nil
	}
	if raw == "null" {
		return &hclsyntax.LiteralValueExpr{Val: cty.NullVal(cty.DynamicPseudoType), SrcRange: expr.Range()}
	}
	unquoted, err := strconv.Unquote(raw)
	if err != nil {
		unquoted = strings.TrimSpace(raw)
	}
	// JSON has already escaped the surrounding string. Parse its decoded
	// template directly: quoting it again also escapes string literals inside
	// interpolations, making expressions such as condition ? "a" : "b" invalid.
	parsed, diags := hclsyntax.ParseTemplate([]byte(unquoted), expr.Range().Filename, expr.Range().Start)
	if diags.HasErrors() {
		return nil
	}
	return parsed
}

func exprSource(expr hcl.Expression, src []byte) string {
	r := expr.Range()
	if r.Start.Byte < 0 || r.End.Byte > len(src) || r.Start.Byte >= r.End.Byte {
		return ""
	}
	return strings.TrimSpace(string(src[r.Start.Byte:r.End.Byte]))
}
