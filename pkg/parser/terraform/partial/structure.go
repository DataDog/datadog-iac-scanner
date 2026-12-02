/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package partial

import (
	"github.com/DataDog/datadog-iac-scanner/pkg/ctyutil"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
)

// JSONEncodeArgument returns the argument of a jsonencode call that expr is,
// looking through parentheses and template wrappers.
func JSONEncodeArgument(expr hclsyntax.Expression) (hclsyntax.Expression, bool) {
	switch e := expr.(type) {
	case *hclsyntax.TemplateWrapExpr:
		return JSONEncodeArgument(e.Wrapped)
	case *hclsyntax.ParenthesesExpr:
		return JSONEncodeArgument(e.Expression)
	case *hclsyntax.FunctionCallExpr:
		if e.Name == "jsonencode" && len(e.Args) == 1 && !e.ExpandFinal {
			return e.Args[0], true
		}
	}
	return nil, false
}

// Structure renders expr as the value a JSON encoder reads from it: objects and
// tuples keep their structure, and every leaf is rendered as RenderUnresolved
// renders it (known values, partly known strings, or the sentinel text of a
// part that does not resolve). Encoding that value writes the same keys and
// the same nesting as the expression, whatever the unresolved leaves hold, so
// the result is the document jsonencode produces with its unresolved parts
// left open.
//
// ok is false when a key of an object cannot be resolved to a string, since
// the key then decides the structure and no document can be built; the caller
// keeps the text of the whole expression.
func (r *Renderer) Structure(expr hclsyntax.Expression) (cty.Value, bool) {
	switch e := expr.(type) {
	case *hclsyntax.TemplateWrapExpr:
		return r.Structure(e.Wrapped)
	case *hclsyntax.ParenthesesExpr:
		return r.Structure(e.Expression)
	case *hclsyntax.ObjectConsExpr:
		attrs := make(map[string]cty.Value, len(e.Items))
		for _, item := range e.Items {
			key, diags := item.KeyExpr.Value(r.ctx())
			name, ok := ctyutil.ConcreteString(key)
			if diags.HasErrors() || !ok {
				return cty.NilVal, false
			}
			attrs[name] = r.structureOrPlaceholder(item.ValueExpr)
		}
		if len(attrs) == 0 {
			return cty.EmptyObjectVal, true
		}
		return cty.ObjectVal(attrs), true
	case *hclsyntax.TupleConsExpr:
		if len(e.Exprs) == 0 {
			return cty.EmptyTupleVal, true
		}
		elems := make([]cty.Value, len(e.Exprs))
		for i, elem := range e.Exprs {
			elems[i] = r.structureOrPlaceholder(elem)
		}
		return cty.TupleVal(elems), true
	}
	if v, ok := r.Render(expr); ok {
		return v, true
	}
	return r.textValue(expr)
}

// structureOrPlaceholder is Structure for a value inside a structure, where a
// value that cannot be rendered at all is an unknown leaf.
func (r *Renderer) structureOrPlaceholder(expr hclsyntax.Expression) cty.Value {
	if v, ok := r.Structure(expr); ok {
		return v
	}
	return cty.StringVal(UnknownPlaceholder)
}
