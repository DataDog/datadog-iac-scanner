/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package hclexpr

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"

	"github.com/DataDog/datadog-iac-scanner/pkg/utils"
	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
)

const (
	unresolvedPlaceholder         = utils.UnresolvedPlaceholder
	unsupportedExprPlaceholder    = "__UNSUPPORTED_EXPR__"
	unsupportedLiteralPlaceholder = "__UNSUPPORTED_LITERAL__"
)

// ParseJsonencode parses a standalone HCL jsonencode(...) (or ${jsonencode(...)})
// call into a plain Go value (map[string]any, []any, string, json.Number, bool,
// or nil) suitable for JSON/OPA AST conversion.
func ParseJsonencode(input string) (any, error) {
	input = strings.TrimSpace(input)

	if strings.HasPrefix(input, "${") {
		if !strings.HasSuffix(input, "}") {
			return nil, fmt.Errorf("invalid interpolated expression")
		}
		input = strings.TrimSuffix(strings.TrimPrefix(input, "${"), "}")
	}

	expr, diags := hclsyntax.ParseExpression([]byte(input), "inline_expr.hcl", hcl.Pos{Line: 1, Column: 1})
	if diags.HasErrors() {
		return nil, fmt.Errorf("HCL parse error: %s", diags.Error())
	}
	call, ok := expr.(*hclsyntax.FunctionCallExpr)
	if !ok || call.Name != "jsonencode" || len(call.Args) != 1 {
		return nil, fmt.Errorf("expected a standalone jsonencode call")
	}

	val, err := exprToValue(call.Args[0])
	if err != nil {
		return nil, fmt.Errorf("expression conversion failed: %w", err)
	}

	return val, nil
}

// ExprToValue converts an HCL expression into a plain Go value suitable for
// JSON or OPA AST conversion.
func ExprToValue(expr hclsyntax.Expression) (any, error) {
	return Dispatch(expr, &jsonencodeVisitor{})
}

func exprToValue(expr hclsyntax.Expression) (any, error) {
	return ExprToValue(expr)
}

type jsonencodeVisitor struct{}

func (v *jsonencodeVisitor) VisitLiteralValue(e *hclsyntax.LiteralValueExpr) (any, error) {
	return literalToValue(e)
}
func (v *jsonencodeVisitor) VisitTemplateExpr(e *hclsyntax.TemplateExpr) (any, error) {
	return templateExprToValue(e), nil
}
func (v *jsonencodeVisitor) VisitScopeTraversal(e *hclsyntax.ScopeTraversalExpr) (any, error) {
	return scopeTraversalPath(e.Traversal), nil
}
func (v *jsonencodeVisitor) VisitIndexExpr(e *hclsyntax.IndexExpr) (any, error) {
	return indexExprToValue(e), nil
}
func (v *jsonencodeVisitor) VisitRelativeTraversal(e *hclsyntax.RelativeTraversalExpr) (any, error) {
	return relativeTraversalExprToValue(e), nil
}
func (v *jsonencodeVisitor) VisitFunctionCall(e *hclsyntax.FunctionCallExpr) (any, error) {
	return functionCallExprToValue(e), nil
}
func (v *jsonencodeVisitor) VisitConditional(e *hclsyntax.ConditionalExpr) (any, error) {
	return conditionalExprToValue(e), nil
}
func (v *jsonencodeVisitor) VisitTupleCons(e *hclsyntax.TupleConsExpr) (any, error) {
	return tupleConsExprToValue(e), nil
}
func (v *jsonencodeVisitor) VisitObjectCons(e *hclsyntax.ObjectConsExpr) (any, error) {
	return objectConsExprToValue(e), nil
}
func (v *jsonencodeVisitor) VisitTemplateJoin(e *hclsyntax.TemplateJoinExpr) (any, error) {
	return exprToValue(e.Tuple)
}
func (v *jsonencodeVisitor) VisitBinaryOp(e *hclsyntax.BinaryOpExpr) (any, error) {
	return binaryOpExprToValue(e), nil
}
func (v *jsonencodeVisitor) VisitUnaryOp(e *hclsyntax.UnaryOpExpr) (any, error) {
	return unaryOpExprToValue(e), nil
}
func (v *jsonencodeVisitor) VisitForExpr(e *hclsyntax.ForExpr) (any, error) {
	return forExprToValue(e), nil
}
func (v *jsonencodeVisitor) VisitSplatExpr(e *hclsyntax.SplatExpr) (any, error) {
	return splatExprToValue(e), nil
}
func (v *jsonencodeVisitor) VisitAnonSymbol(_ *hclsyntax.AnonSymbolExpr) (any, error) {
	return "", nil
}
func (v *jsonencodeVisitor) VisitExprSyntaxError(_ *hclsyntax.ExprSyntaxError) (any, error) {
	return unsupportedExprPlaceholder, nil
}
func (v *jsonencodeVisitor) VisitDefault(_ hclsyntax.Expression) (any, error) {
	return unsupportedExprPlaceholder, nil
}

func templateExprToValue(e *hclsyntax.TemplateExpr) any {
	var result strings.Builder
	for _, part := range e.Parts {
		v, err := exprToValue(part)
		s := valueToSimpleString(v)
		if err != nil || v == nil || s == unsupportedExprPlaceholder || s == unsupportedLiteralPlaceholder {
			result.WriteString("${...}")
		} else {
			result.WriteString(s)
		}
	}
	return result.String()
}

func tupleConsExprToValue(e *hclsyntax.TupleConsExpr) any {
	items := make([]any, 0, len(e.Exprs))
	for _, item := range e.Exprs {
		v, err := exprToValue(item)
		if err != nil {
			v = unresolvedPlaceholder
		}
		items = append(items, v)
	}
	return items
}

func objectConsExprToValue(e *hclsyntax.ObjectConsExpr) any {
	obj := make(map[string]any, len(e.Items))
	for _, item := range e.Items {
		keyExpr := normalizeKeyExpr(item.KeyExpr)
		keyVal, err := exprToValue(keyExpr)
		if err != nil {
			continue
		}
		strKey, ok := keyVal.(string)
		if !ok {
			continue
		}
		valVal, err := exprToValue(item.ValueExpr)
		if err != nil {
			valVal = unresolvedPlaceholder
		}
		obj[strKey] = valVal
	}
	return obj
}

func indexExprToValue(e *hclsyntax.IndexExpr) any {
	collV, err1 := exprToValue(e.Collection)
	keyV, err2 := exprToValue(e.Key)
	if err1 != nil || err2 != nil {
		return unresolvedPlaceholder
	}
	return valueToSimpleString(collV) + "[" + valueToSimpleString(keyV) + "]"
}

func relativeTraversalExprToValue(e *hclsyntax.RelativeTraversalExpr) any {
	sourceVal, err := exprToValue(e.Source)
	if err != nil {
		return unresolvedPlaceholder
	}
	sourceStr := valueToSimpleString(sourceVal)
	for _, step := range e.Traversal {
		switch s := step.(type) {
		case hcl.TraverseAttr:
			sourceStr += "." + s.Name
		case hcl.TraverseIndex:
			switch s.Key.Type() {
			case cty.Number:
				sourceStr += "[" + s.Key.AsBigFloat().String() + "]"
			case cty.String:
				sourceStr += "[" + s.Key.AsString() + "]"
			}
		}
	}
	return sourceStr
}

func conditionalExprToValue(e *hclsyntax.ConditionalExpr) any {
	condV, _ := exprToValue(e.Condition)
	trueV, _ := exprToValue(e.TrueResult)
	falseV, _ := exprToValue(e.FalseResult)
	return valueToSimpleString(condV) + " ? " + valueToSimpleString(trueV) + " : " + valueToSimpleString(falseV)
}

func functionCallExprToValue(e *hclsyntax.FunctionCallExpr) any {
	args := make([]string, 0, len(e.Args))
	for _, arg := range e.Args {
		v, err := exprToValue(arg)
		if err != nil {
			args = append(args, unresolvedPlaceholder)
			continue
		}
		args = append(args, valueToSimpleString(v))
	}
	return e.Name + "(" + strings.Join(args, ", ") + ")"
}

func binaryOpExprToValue(e *hclsyntax.BinaryOpExpr) any {
	lhsV, _ := exprToValue(e.LHS)
	rhsV, _ := exprToValue(e.RHS)
	return valueToSimpleString(lhsV) + " " + BinaryOpSymbol(e.Op) + " " + valueToSimpleString(rhsV)
}

func unaryOpExprToValue(e *hclsyntax.UnaryOpExpr) any {
	valV, _ := exprToValue(e.Val)
	return UnaryOpSymbol(e.Op) + valueToSimpleString(valV)
}

func forExprToValue(e *hclsyntax.ForExpr) any {
	collV, _ := exprToValue(e.CollExpr)
	valV, _ := exprToValue(e.ValExpr)
	collStr := valueToSimpleString(collV)
	valStr := valueToSimpleString(valV)
	var b strings.Builder
	if e.KeyExpr != nil {
		keyV, _ := exprToValue(e.KeyExpr)
		keyStr := valueToSimpleString(keyV)
		b.WriteString("{for ")
		b.WriteString(e.KeyVar)
		b.WriteString(", ")
		b.WriteString(e.ValVar)
		b.WriteString(" in ")
		b.WriteString(collStr)
		b.WriteString(" : ")
		b.WriteString(keyStr)
		b.WriteString(" => ")
		b.WriteString(valStr)
		if e.CondExpr != nil {
			condV, _ := exprToValue(e.CondExpr)
			b.WriteString(" if ")
			b.WriteString(valueToSimpleString(condV))
		}
		b.WriteString("}")
	} else {
		b.WriteString("[for ")
		if e.KeyVar != "" {
			b.WriteString(e.KeyVar)
			b.WriteString(", ")
		}
		b.WriteString(e.ValVar)
		b.WriteString(" in ")
		b.WriteString(collStr)
		b.WriteString(" : ")
		b.WriteString(valStr)
		if e.CondExpr != nil {
			condV, _ := exprToValue(e.CondExpr)
			b.WriteString(" if ")
			b.WriteString(valueToSimpleString(condV))
		}
		b.WriteString("]")
	}
	return b.String()
}

func splatExprToValue(e *hclsyntax.SplatExpr) any {
	sourceV, _ := exprToValue(e.Source)
	base := valueToSimpleString(sourceV) + "[*]"
	if e.Each != nil && e.Each != e.Source {
		eachV, err := exprToValue(e.Each)
		if err == nil {
			return base + valueToSimpleString(eachV)
		}
	}
	return base
}

func scopeTraversalPath(t hcl.Traversal) string {
	items := make([]string, 0, len(t))
	for _, part := range t {
		switch step := part.(type) {
		case hcl.TraverseAttr:
			items = append(items, step.Name)
		case hcl.TraverseRoot:
			items = append(items, step.Name)
		case hcl.TraverseIndex:
			if len(items) == 0 {
				items = append(items, "")
			}
			switch step.Key.Type() {
			case cty.Number:
				items[len(items)-1] += "[" + step.Key.AsBigFloat().String() + "]"
			case cty.String:
				items[len(items)-1] += "[" + step.Key.AsString() + "]"
			}
		}
	}
	return strings.Join(items, ".")
}

func valueToSimpleString(v any) string {
	if v == nil {
		return unresolvedPlaceholder
	}
	if s, ok := v.(string); ok {
		return s
	}
	if b, err := json.Marshal(v); err == nil {
		return string(b)
	}
	return fmt.Sprint(v)
}

func literalToValue(expr *hclsyntax.LiteralValueExpr) (any, error) {
	val := expr.Val
	switch {
	case val.Type().Equals(cty.String):
		return val.AsString(), nil
	case val.Type().Equals(cty.Number):
		bf := val.AsBigFloat()
		f64, _ := bf.Float64()
		return json.Number(fmt.Sprintf("%v", f64)), nil
	case val.Type().Equals(cty.Bool):
		return val.True(), nil
	case val.IsNull():
		return nil, nil
	default:
		return unsupportedLiteralPlaceholder, nil
	}
}

func normalizeKeyExpr(expr hclsyntax.Expression) hclsyntax.Expression {
	expr = Unwrap(expr)

	v := reflect.ValueOf(expr)
	if v.Kind() == reflect.Pointer && !v.IsNil() {
		elem := v.Elem()
		if elem.Kind() == reflect.Struct {
			field := elem.FieldByName("KeyExpr")
			if field.IsValid() && field.CanInterface() {
				if unwrapped, ok := field.Interface().(hclsyntax.Expression); ok {
					return normalizeKeyExpr(unwrapped)
				}
			}
		}
	}

	return expr
}
