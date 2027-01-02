/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package tfeval

import (
	"bytes"
	"context"
	"encoding/json"
	"strconv"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	hcljson "github.com/hashicorp/hcl/v2/json"
	"github.com/zclconf/go-cty/cty"

	tfaddress "github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/address"
	"github.com/DataDog/datadog-iac-scanner/pkg/tfpath"
)

var jsonConfigSchema = &hcl.BodySchema{
	Blocks: []hcl.BlockHeaderSchema{
		{Type: "terraform"},
		{Type: "locals"},
		{Type: "variable", LabelNames: []string{"name"}},
		{Type: "output", LabelNames: []string{"name"}},
		{Type: blockTypeModule, LabelNames: []string{"name"}},
		{Type: tfaddress.KindProvider, LabelNames: []string{"name"}},
		{Type: "resource", LabelNames: []string{"type", "name"}},
		{Type: "data", LabelNames: []string{"type", "name"}},
	},
}

func parseJSONAsHCLBody(src []byte, filename string) (*hclsyntax.Body, bool) {
	file, diags := hcljson.Parse(src, filename)
	if diags.HasErrors() {
		return nil, false
	}
	content, _, _ := file.Body.PartialContent(jsonConfigSchema)
	if content == nil {
		return nil, false
	}
	body := &hclsyntax.Body{
		Attributes: make(hclsyntax.Attributes),
		SrcRange:   hcl.Range{Filename: filename, Start: hcl.Pos{Line: 1, Column: 1, Byte: 0}},
	}
	for _, block := range content.Blocks {
		body.Blocks = append(body.Blocks, jsonBlockToHCL(block, src))
	}
	return body, true
}

func jsonBlockToHCL(block *hcl.Block, src []byte) *hclsyntax.Block {
	return &hclsyntax.Block{
		Type:            block.Type,
		Labels:          block.Labels,
		Body:            jsonBodyToHCL(block.Body, src, block.DefRange),
		TypeRange:       block.TypeRange,
		LabelRanges:     block.LabelRanges,
		OpenBraceRange:  block.DefRange,
		CloseBraceRange: block.DefRange,
	}
}

func jsonBodyToHCL(body hcl.Body, src []byte, defRange hcl.Range) *hclsyntax.Body {
	attrs, _ := body.JustAttributes()
	out := &hclsyntax.Body{
		Attributes: make(hclsyntax.Attributes, len(attrs)),
		SrcRange:   defRange,
	}
	for name, attr := range attrs {
		out.Attributes[name] = &hclsyntax.Attribute{
			Name:      name,
			Expr:      jsonExprToHCL(attr.Expr, src),
			NameRange: attr.NameRange,
			SrcRange:  attr.Range,
		}
	}
	return out
}

func jsonExprToHCL(expr hcl.Expression, src []byte) hclsyntax.Expression {
	if obj, ok := jsonObjectExprToHCL(expr, src); ok {
		return obj
	}
	if list, ok := jsonListExprToHCL(expr, src); ok {
		return list
	}
	val, diags := expr.Value(&hcl.EvalContext{})
	if !diags.HasErrors() && val.IsWhollyKnown() {
		return &hclsyntax.LiteralValueExpr{Val: val, SrcRange: expr.Range()}
	}
	if parsed := parseJSONInterpolation(expr, src); parsed != nil {
		return parsed
	}
	return &hclsyntax.LiteralValueExpr{Val: cty.UnknownVal(cty.DynamicPseudoType), SrcRange: expr.Range()}
}

func jsonObjectExprToHCL(expr hcl.Expression, src []byte) (hclsyntax.Expression, bool) {
	pairs, diags := hcl.ExprMap(expr)
	if diags.HasErrors() || len(pairs) == 0 {
		return nil, false
	}
	items := make([]hclsyntax.ObjectConsItem, 0, len(pairs))
	for _, pair := range pairs {
		items = append(items, hclsyntax.ObjectConsItem{
			KeyExpr:   jsonExprToHCL(pair.Key, src),
			ValueExpr: jsonExprToHCL(pair.Value, src),
		})
	}
	return &hclsyntax.ObjectConsExpr{Items: items, SrcRange: expr.Range()}, true
}

func jsonListExprToHCL(expr hcl.Expression, src []byte) (hclsyntax.Expression, bool) {
	items, diags := hcl.ExprList(expr)
	if diags.HasErrors() || len(items) == 0 {
		return nil, false
	}
	exprs := make([]hclsyntax.Expression, 0, len(items))
	for _, item := range items {
		exprs = append(exprs, jsonExprToHCL(item, src))
	}
	return &hclsyntax.TupleConsExpr{Exprs: exprs, SrcRange: expr.Range()}, true
}

func parseJSONInterpolation(expr hcl.Expression, src []byte) hclsyntax.Expression {
	raw := jsonExprSource(expr, src)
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

func jsonExprSource(expr hcl.Expression, src []byte) string {
	r := expr.Range()
	if r.Start.Byte < 0 || r.End.Byte > len(src) || r.Start.Byte >= r.End.Byte {
		return ""
	}
	return strings.TrimSpace(string(src[r.Start.Byte:r.End.Byte]))
}

// Literal is the value of the argument a of a block of dir, which
// Declarations returned, as Terraform reads an argument it evaluates without
// a context, such as a description: in a JSON file a string is the string it
// writes, where tfeval reads a template.
func (e *Evaluator) Literal(ctx context.Context, dir string, a *hclsyntax.Attribute) (cty.Value, hcl.Diagnostics) {
	rng := a.Expr.Range()
	if !tfpath.IsJSONConfig(rng.Filename) {
		return a.Expr.Value(nil)
	}
	src := e.parseDir(ctx, dir, "").sources[rng.Filename]
	if rng.Start.Byte < 0 || rng.Start.Byte >= len(src) {
		return cty.DynamicVal, nil
	}
	var raw json.RawMessage
	if err := json.NewDecoder(bytes.NewReader(src[rng.Start.Byte:])).Decode(&raw); err != nil {
		return cty.DynamicVal, nil
	}
	expr, diags := hcljson.ParseExpressionWithStartPos(raw, rng.Filename, rng.Start)
	if diags.HasErrors() {
		return cty.DynamicVal, diags
	}
	return expr.Value(nil)
}
