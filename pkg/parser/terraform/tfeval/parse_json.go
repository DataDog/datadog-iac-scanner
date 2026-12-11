/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package tfeval

import (
	"sort"
	"strconv"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	hcljson "github.com/hashicorp/hcl/v2/json"
	"github.com/zclconf/go-cty/cty"

	tfaddress "github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/address"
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
	content, _, contentDiags := file.Body.PartialContent(jsonConfigSchema)
	if content == nil || contentDiags.HasErrors() {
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
	var schema *schemaBlock
	switch {
	case block.Type == scheduledResource && len(block.Labels) == 2:
		schema = providerSchema(block.Labels[0])
	case block.Type == "data" && len(block.Labels) == 2:
		schema = providerSchema(tfaddress.KindData + "." + block.Labels[0])
	}
	return &hclsyntax.Block{
		Type:            block.Type,
		Labels:          block.Labels,
		Body:            jsonSchemaBlocksToHCL(block.Body, src, block.DefRange, schema),
		TypeRange:       block.TypeRange,
		LabelRanges:     block.LabelRanges,
		OpenBraceRange:  block.DefRange,
		CloseBraceRange: block.DefRange,
	}
}

// jsonSchemaBodyToHCL converts a JSON body whose provider schema is known:
// the keys the schema declares as nested blocks become blocks, one per object
// (a JSON object, or each object of an array), as Terraform reads them, so
// expressions index them as in HCL (`x.metadata.0.name`). Without a schema,
// or when a nested block is not written as objects, the body is converted as
// attributes only (jsonBodyToHCL).
// liftJSONDynamicTree returns a copy of body, a JSON body converted against
// schema, with its `dynamic` attributes at every level lifted into dynamic
// blocks (liftJSONDynamicBlocks). changed reports whether any was. The
// evaluation of the legacy document reads the body as converted; only the
// scoped view reads the lifted copy.
func liftJSONDynamicTree(body *hclsyntax.Body, schema *schemaBlock) (lifted *hclsyntax.Body, changed bool) {
	if body == nil {
		return nil, false
	}
	out := &hclsyntax.Body{Attributes: make(hclsyntax.Attributes, len(body.Attributes)), SrcRange: body.SrcRange, EndRange: body.EndRange}
	for name, attr := range body.Attributes {
		if name == blockTypeDynamic {
			if obj, ok := attr.Expr.(*hclsyntax.ObjectConsExpr); ok {
				changed = true
				for _, item := range obj.Items {
					gen, ok := jsonLiteralString(item.KeyExpr)
					if !ok {
						continue
					}
					for _, decl := range jsonObjectElems(item.ValueExpr) {
						out.Blocks = append(out.Blocks, jsonDynamicBlock(gen, decl, schema))
					}
				}
				continue
			}
		}
		out.Attributes[name] = attr
	}
	for _, b := range body.Blocks {
		child, childChanged := liftJSONDynamicTree(b.Body, jsonChildSchema(schema, b.Type))
		changed = changed || childChanged
		nb := *b
		nb.Body = child
		out.Blocks = append(out.Blocks, &nb)
	}
	return out, changed
}

func jsonSchemaBlocksToHCL(body hcl.Body, src []byte, defRange hcl.Range, schema *schemaBlock) *hclsyntax.Body {
	if schema == nil || len(schema.Blocks) == 0 {
		return jsonBodyToHCL(body, src, defRange)
	}
	names := make([]string, 0, len(schema.Blocks))
	for name := range schema.Blocks {
		names = append(names, name)
	}
	sort.Strings(names)
	headers := &hcl.BodySchema{}
	for _, name := range names {
		headers.Blocks = append(headers.Blocks, hcl.BlockHeaderSchema{Type: name})
	}
	content, rest, diags := body.PartialContent(headers)
	if diags.HasErrors() {
		return jsonBodyToHCL(body, src, defRange)
	}
	out := jsonBodyToHCL(rest, src, defRange)
	for _, child := range content.Blocks {
		out.Blocks = append(out.Blocks, &hclsyntax.Block{
			Type:            child.Type,
			Body:            jsonSchemaBlocksToHCL(child.Body, src, child.DefRange, schema.Blocks[child.Type]),
			TypeRange:       child.TypeRange,
			OpenBraceRange:  child.DefRange,
			CloseBraceRange: child.DefRange,
		})
	}
	return out
}

// liftJSONDynamicBlocks turns the `dynamic` key of a JSON body into dynamic
// blocks, as HCL writes them, so both syntaxes expand through the same path:
// `"dynamic": {"<type>": {"for_each": ..., "iterator": "<name>", "labels": ...,
// "content": {...}}}`, with one block per object of an array. The content is
// read against the schema of the type it generates. A `dynamic` key that is not
// an object stays an attribute.
func liftJSONDynamicBlocks(body *hclsyntax.Body, schema *schemaBlock) {
	attr, ok := body.Attributes[blockTypeDynamic]
	if !ok {
		return
	}
	dyn, ok := attr.Expr.(*hclsyntax.ObjectConsExpr)
	if !ok {
		return
	}
	delete(body.Attributes, blockTypeDynamic)
	for _, item := range dyn.Items {
		gen, ok := jsonLiteralString(item.KeyExpr)
		if !ok {
			continue
		}
		for _, obj := range jsonObjectElems(item.ValueExpr) {
			body.Blocks = append(body.Blocks, jsonDynamicBlock(gen, obj, schema))
		}
	}
}

// jsonDynamicBlock is the dynamic block generating gen from its JSON object.
func jsonDynamicBlock(gen string, obj *hclsyntax.ObjectConsExpr, schema *schemaBlock) *hclsyntax.Block {
	inner := &hclsyntax.Body{Attributes: make(hclsyntax.Attributes), SrcRange: obj.SrcRange}
	for _, item := range obj.Items {
		key, ok := jsonLiteralString(item.KeyExpr)
		if !ok {
			continue
		}
		switch key {
		case scopedBlockContent:
			for _, content := range jsonObjectElems(item.ValueExpr) {
				inner.Blocks = append(inner.Blocks, &hclsyntax.Block{
					Type:            scopedBlockContent,
					Body:            jsonObjectBlockBody(content, jsonChildSchema(schema, gen)),
					TypeRange:       content.SrcRange,
					OpenBraceRange:  content.SrcRange,
					CloseBraceRange: content.SrcRange,
				})
			}
		case "iterator":
			// A JSON iterator is a bare name written as a string.
			if name, ok := jsonLiteralString(item.ValueExpr); ok {
				inner.Attributes[key] = &hclsyntax.Attribute{
					Name: key,
					Expr: &hclsyntax.ScopeTraversalExpr{Traversal: hcl.Traversal{hcl.TraverseRoot{Name: name}}, SrcRange: item.ValueExpr.Range()},
				}
			}
		default:
			inner.Attributes[key] = &hclsyntax.Attribute{Name: key, Expr: item.ValueExpr, SrcRange: item.ValueExpr.Range()}
		}
	}
	return &hclsyntax.Block{
		Type:            blockTypeDynamic,
		Labels:          []string{gen},
		Body:            inner,
		TypeRange:       obj.SrcRange,
		OpenBraceRange:  obj.SrcRange,
		CloseBraceRange: obj.SrcRange,
	}
}

// jsonObjectBlockBody converts the JSON object of a block whose schema is
// schema (nil when unknown) to a body: the keys the schema declares as nested
// blocks become blocks, one per object, and the other keys attributes.
func jsonObjectBlockBody(obj *hclsyntax.ObjectConsExpr, schema *schemaBlock) *hclsyntax.Body {
	body := &hclsyntax.Body{Attributes: make(hclsyntax.Attributes), SrcRange: obj.SrcRange}
	for _, item := range obj.Items {
		name, ok := jsonLiteralString(item.KeyExpr)
		if !ok || name == "//" {
			continue
		}
		if _, isBlock := jsonChildSchemaOK(schema, name); isBlock {
			if elems := jsonObjectElems(item.ValueExpr); len(elems) > 0 {
				child := jsonChildSchema(schema, name)
				for _, elem := range elems {
					body.Blocks = append(body.Blocks, &hclsyntax.Block{
						Type:            name,
						Body:            jsonObjectBlockBody(elem, child),
						TypeRange:       elem.SrcRange,
						OpenBraceRange:  elem.SrcRange,
						CloseBraceRange: elem.SrcRange,
					})
				}
				continue
			}
		}
		body.Attributes[name] = &hclsyntax.Attribute{Name: name, Expr: item.ValueExpr, SrcRange: item.ValueExpr.Range()}
	}
	liftJSONDynamicBlocks(body, schema)
	return body
}

// jsonChildSchema is the schema of the nested block name of schema, or nil.
func jsonChildSchema(schema *schemaBlock, name string) *schemaBlock {
	child, _ := jsonChildSchemaOK(schema, name)
	return child
}

func jsonChildSchemaOK(schema *schemaBlock, name string) (*schemaBlock, bool) {
	if schema == nil {
		return nil, false
	}
	child, ok := schema.Blocks[name]
	return child, ok
}

// jsonObjectElems returns the JSON objects an expression holds: the object
// itself, each object of an array, or an empty object (kept as a literal, so
// it stands for one empty block).
func jsonObjectElems(expr hclsyntax.Expression) []*hclsyntax.ObjectConsExpr {
	switch e := expr.(type) {
	case *hclsyntax.ObjectConsExpr:
		return []*hclsyntax.ObjectConsExpr{e}
	case *hclsyntax.LiteralValueExpr:
		if e.Val.IsKnown() && !e.Val.IsNull() && e.Val.Type().IsObjectType() && len(e.Val.Type().AttributeTypes()) == 0 {
			return []*hclsyntax.ObjectConsExpr{{SrcRange: e.SrcRange}}
		}
	case *hclsyntax.TupleConsExpr:
		var out []*hclsyntax.ObjectConsExpr
		for _, elem := range e.Exprs {
			if obj, ok := elem.(*hclsyntax.ObjectConsExpr); ok {
				out = append(out, obj)
			}
		}
		return out
	}
	return nil
}

// jsonLiteralString is the string a literal expression holds.
func jsonLiteralString(expr hclsyntax.Expression) (string, bool) {
	lit, ok := expr.(*hclsyntax.LiteralValueExpr)
	if !ok || lit.Val.IsNull() || !lit.Val.IsKnown() || lit.Val.Type() != cty.String {
		return "", false
	}
	return lit.Val.AsString(), true
}

func jsonBodyToHCL(body hcl.Body, src []byte, defRange hcl.Range) *hclsyntax.Body {
	attrs, _ := body.JustAttributes()
	out := &hclsyntax.Body{
		Attributes: make(hclsyntax.Attributes, len(attrs)),
		SrcRange:   defRange,
	}
	for name, attr := range attrs {
		if name == "//" {
			// Skip CDKTF metadata comment keys (`"//": {...}`).
			continue
		}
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
