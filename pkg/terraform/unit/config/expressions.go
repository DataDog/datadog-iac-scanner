/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package config

import (
	"context"
	"maps"
	"slices"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
	"github.com/zclconf/go-cty/cty/convert"

	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/localdata"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/tfeval"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/schema"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/unit"
)

// fromExpressions returns unit.Instance.Encoded and Partial for v, the value of an
// instance decoded from body, before its dynamic blocks expand, in ctx, whose
// marks are marks: what the expressions of its unknown string attributes say
// of them. Encoded holds the
// argument of each that body writes as jsonencode of one value, in either
// syntax: jsonencode of a partly unknown value is wholly unknown, though most
// of the document it encodes is known. It holds too the document of each
// that body writes as a template of a JSON object, a heredoc for one, whose
// interpolations are unknown (templateDocument): each string one is in is
// unknown, and the rest of the document known. Partial holds the start of each that
// the refinements of cty know, and the end of each that body writes as a
// template whose last parts are known, in the native syntax: hcl writes the
// parts of a JSON string in one expression. A sensitive attribute or argument
// is left out, so its value reaches no document, and so is a value that holds
// a path of root, the directory tfeval binds path.root to, as v has it
// unknown.
func fromExpressions(body hcl.Body, v cty.Value, marks []cty.PathValueMarks, b *schema.Block, ctx *hcl.EvalContext,
	root string) (encoded map[string]cty.Value, partial []unit.Partial) {
	attrs := writtenStrings(v, b, marks, writtenNames(body))
	if len(attrs) == 0 {
		return nil, nil
	}
	content, _, _ := body.PartialContent(&hcl.BodySchema{Attributes: attrs})
	for _, a := range attrs {
		var expr hcl.Expression
		if attr := content.Attributes[a.Name]; attr != nil {
			expr = attr.Expr
		}
		arg, ok := jsonencoded(expr, ctx)
		if ok {
			arg = withoutDir(arg, root)
		} else {
			arg, ok = templateDocument(expr, ctx, root)
		}
		if ok {
			if encoded == nil {
				encoded = map[string]cty.Value{}
			}
			encoded[a.Name] = arg
		}
		p := unit.Partial{Name: a.Name, Suffix: suffix(expr, ctx)}
		if rng := v.GetAttr(a.Name).Range(); !rng.CouldBeNull() {
			p.Prefix = rng.StringPrefix()
		}
		if (p.Prefix != "" || p.Suffix != "") && (root == "" || !strings.Contains(p.Prefix+"\x00"+p.Suffix, root)) {
			partial = append(partial, p)
		}
	}
	return encoded, partial
}

// withDocuments adds to encoded the documents localdata renders for a data
// source, of the type lookup names, from body, its body with its dynamic blocks, evaluated
// in ctx (documentContext): the provider renders them at plan time, from the
// configuration alone. A document that reads a value that does not evaluate,
// is not wholly known, is sensitive or holds a path of root is left out.
func withDocuments(encoded map[string]cty.Value, lookup string, body hcl.Body, ctx *hcl.EvalContext,
	root string) map[string]cty.Value {
	typ, ok := strings.CutPrefix(lookup, "data.")
	if !ok {
		return encoded
	}
	docs := localdata.Documents(context.Background(), typ, body, func(expr hcl.Expression) (cty.Value, bool) {
		v, diags := expr.Value(ctx)
		v, marks := withoutDir(v, root).UnmarkDeepWithPaths()
		return v, !diags.HasErrors() && !slices.ContainsFunc(marks, func(m cty.PathValueMarks) bool {
			return m.Marks.Has(tfeval.SensitiveMark)
		})
	})
	for name, doc := range docs {
		if !doc.IsKnown() {
			continue
		}
		if encoded == nil {
			encoded = map[string]cty.Value{}
		}
		encoded[name] = doc
	}
	return encoded
}

// documentContext is a child of ctx, the context the decoder evaluates a
// body in, that binds data as tfeval does, data the variable of its own
// context: with the attributes main's localdata computes, which a document a
// data source renders reads as the provider reads them, in the unit's
// documents (unit.Instance.Encoded) of the data sources it reads.
func documentContext(ctx, data *hcl.EvalContext) *hcl.EvalContext {
	child := ctx.NewChild()
	child.Variables = map[string]cty.Value{}
	if v := variable(data, dataVariable); v != cty.NilVal {
		child.Variables[dataVariable] = v
	}
	return child
}

// dataVariable is the variable that binds the data sources of a module, the
// one documentContext binds anew.
const dataVariable = "data"

// writtenNames are the names of the attributes body may write: those of the
// native syntax body writes, and otherwise, for a body of the JSON syntax or
// one an override file merges, the names JustAttributes gives, which include
// those of its blocks and leave out the meta-arguments the decoder took from
// it. Most unknown strings of an instance are Computed attributes a body
// omits, and reading them alone costs as much as decoding it.
func writtenNames(body hcl.Body) []string {
	if native, ok := body.(*hclsyntax.Body); ok {
		return slices.Collect(maps.Keys(native.Attributes))
	}
	// A body with blocks, as a native one an override merges, gives its
	// attributes with an error.
	attrs, _ := body.JustAttributes()
	return slices.Collect(maps.Keys(attrs))
}

// writtenStrings are the attributes of v named in names, of the schema b,
// whose marks are marks, that fromExpressions reads: the unknown strings the
// configuration may write, sensitive ones aside.
func writtenStrings(v cty.Value, b *schema.Block, marks []cty.PathValueMarks, names []string) []hcl.AttributeSchema {
	if !v.IsKnown() || v.IsNull() || !v.Type().IsObjectType() {
		return nil
	}
	var attrs []hcl.AttributeSchema
	for _, name := range names {
		if a := b.Attributes[name]; a != nil && (a.Optional || a.Required) && !a.Sensitive &&
			v.Type().HasAttribute(name) && v.Type().AttributeType(name) == cty.String && !v.GetAttr(name).IsKnown() &&
			!slices.ContainsFunc(marks, func(m cty.PathValueMarks) bool { return sensitiveAt(m, name) }) {
			attrs = append(attrs, hcl.AttributeSchema{Name: name})
		}
	}
	return attrs
}

// sensitiveAt reports whether m marks the attribute name, or a value in it,
// sensitive.
func sensitiveAt(m cty.PathValueMarks, name string) bool {
	if !m.Marks.Has(tfeval.SensitiveMark) {
		return false
	}
	if len(m.Path) == 0 {
		return true
	}
	step, ok := m.Path[0].(cty.GetAttrStep)
	return ok && step.Name == name
}

// jsonencode is the function that encodes a value as JSON.
const jsonencode = "jsonencode"

// jsonencoded is the argument of expr, a call of jsonencode, evaluated in ctx.
// It is not ok for any other expression, and for an argument that does not
// evaluate or holds a sensitive value.
func jsonencoded(expr hcl.Expression, ctx *hcl.EvalContext) (cty.Value, bool) {
	if expr == nil {
		return cty.NilVal, false
	}
	call, diags := hcl.ExprCall(expr)
	if diags.HasErrors() || call.Name != jsonencode || len(call.Arguments) != 1 {
		return cty.NilVal, false
	}
	arg, diags := call.Arguments[0].Value(ctx)
	if diags.HasErrors() {
		return cty.NilVal, false
	}
	arg, marks := arg.UnmarkDeepWithPaths()
	if slices.ContainsFunc(marks, func(m cty.PathValueMarks) bool { return m.Marks.Has(tfeval.SensitiveMark) }) {
		return cty.NilVal, false
	}
	return arg, true
}

// suffix is the text the last parts of expr, a template, evaluate to in ctx,
// up to the last part that is not known, or "". A string of the JSON syntax
// is its template: hcl/json gives it unparsed without a context.
func suffix(expr hcl.Expression, ctx *hcl.EvalContext) string {
	tmpl, ok := expr.(*hclsyntax.TemplateExpr)
	if !ok && expr != nil {
		raw, diags := expr.Value(nil)
		if diags.HasErrors() || raw.Type() != cty.String || !raw.IsKnown() || raw.IsNull() {
			return ""
		}
		parsed, diags := hclsyntax.ParseTemplate([]byte(raw.AsString()), expr.Range().Filename, expr.Range().Start)
		tmpl, ok = parsed.(*hclsyntax.TemplateExpr)
		if diags.HasErrors() || !ok {
			return ""
		}
	}
	if !ok {
		return ""
	}
	out := ""
	for i := len(tmpl.Parts) - 1; i >= 0; i-- {
		v, diags := tmpl.Parts[i].Value(ctx)
		if diags.HasErrors() || !v.IsWhollyKnown() {
			break
		}
		v, marks := v.UnmarkDeep()
		s, err := convert.Convert(v, cty.String)
		if err != nil || s.IsNull() || marks.Has(tfeval.SensitiveMark) {
			break
		}
		out = s.AsString() + out
	}
	return out
}

// The meta-argument blocks of an instance that carry what its provisioners
// run and where.
const (
	blockProvisioner = "provisioner"
	blockConnection  = "connection"
)

// provisionerSchema is the block of a provisioner that is not an argument.
var provisionerSchema = &hcl.BodySchema{Blocks: []hcl.BlockHeaderSchema{{Type: "connection"}}}

// provisioners returns unit.Instance.Provisioners of the meta-arguments
// meta of an instance, evaluated in ctx with self, the instance once it is
// applied, unknown.
func provisioners(meta *hcl.BodyContent, ctx *hcl.EvalContext) []unit.Provisioner {
	if meta == nil {
		return nil
	}
	ctx = ctx.NewChild()
	ctx.Variables = map[string]cty.Value{"self": cty.DynamicVal}
	var out []unit.Provisioner
	for _, b := range meta.Blocks {
		if b.Type != blockProvisioner {
			continue
		}
		// The arguments alone, without the connection block a provisioner may
		// have, which JustAttributes reads as an argument in JSON.
		_, rest, _ := b.Body.PartialContent(provisionerSchema)
		attrs, _ := rest.JustAttributes()
		args := make(map[string]cty.Value, len(attrs))
		for name, attr := range attrs {
			v, diags := attr.Expr.Value(ctx)
			v, marks := v.UnmarkDeepWithPaths()
			if diags.HasErrors() || slices.ContainsFunc(marks, func(m cty.PathValueMarks) bool {
				return m.Marks.Has(tfeval.SensitiveMark)
			}) {
				v = cty.DynamicVal
			}
			args[name] = v
		}
		out = append(out, unit.Provisioner{Type: b.Labels[0], Value: cty.ObjectVal(args)})
	}
	return out
}
