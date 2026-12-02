/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package engine

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"

	"github.com/DataDog/datadog-iac-scanner/pkg/hclexpr"
	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/zclconf/go-cty/cty"
)

func parseJsonencodeHCL(input string) (ast.Value, error) {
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

	val, err := expressionToAST(call.Args[0])
	if err != nil {
		return nil, fmt.Errorf("expression to AST failed: %w", err)
	}

	return val, nil
}

// expressionToAST converts HCL expression to OPA ast.Value
func expressionToAST(expr hclsyntax.Expression) (ast.Value, error) {
	return hclexpr.Dispatch(expr, &inspectorExprVisitor{})
}

// inspectorExprVisitor implements hclexpr.Visitor[ast.Value] for expressionToAST.
type inspectorExprVisitor struct{}

func (v *inspectorExprVisitor) VisitLiteralValue(e *hclsyntax.LiteralValueExpr) (ast.Value, error) {
	return literalToAst(e)
}
func (v *inspectorExprVisitor) VisitTemplateExpr(e *hclsyntax.TemplateExpr) (ast.Value, error) {
	return expressionToASTTemplateExpr(e), nil
}
func (v *inspectorExprVisitor) VisitScopeTraversal(e *hclsyntax.ScopeTraversalExpr) (ast.Value, error) {
	return ast.String(scopeTraversalPath(e.Traversal)), nil
}
func (v *inspectorExprVisitor) VisitIndexExpr(e *hclsyntax.IndexExpr) (ast.Value, error) {
	return expressionToASTIndexExpr(e), nil
}
func (v *inspectorExprVisitor) VisitRelativeTraversal(e *hclsyntax.RelativeTraversalExpr) (ast.Value, error) {
	return expressionToASTRelativeTraversalExpr(e), nil
}
func (v *inspectorExprVisitor) VisitFunctionCall(e *hclsyntax.FunctionCallExpr) (ast.Value, error) {
	return expressionToASTFunctionCallExpr(e), nil
}
func (v *inspectorExprVisitor) VisitConditional(e *hclsyntax.ConditionalExpr) (ast.Value, error) {
	return expressionToASTConditionalExpr(e), nil
}
func (v *inspectorExprVisitor) VisitTupleCons(e *hclsyntax.TupleConsExpr) (ast.Value, error) {
	return expressionToASTTupleConsExpr(e), nil
}
func (v *inspectorExprVisitor) VisitObjectCons(e *hclsyntax.ObjectConsExpr) (ast.Value, error) {
	return expressionToASTObjectConsExpr(e), nil
}
func (v *inspectorExprVisitor) VisitTemplateJoin(e *hclsyntax.TemplateJoinExpr) (ast.Value, error) {
	// A template join wraps the for-loop of a %{for}...%{endfor} template
	// directive; render the underlying for-expression.
	return expressionToAST(e.Tuple)
}
func (v *inspectorExprVisitor) VisitBinaryOp(e *hclsyntax.BinaryOpExpr) (ast.Value, error) {
	return expressionToASTBinaryOpExpr(e), nil
}
func (v *inspectorExprVisitor) VisitUnaryOp(e *hclsyntax.UnaryOpExpr) (ast.Value, error) {
	return expressionToASTUnaryOpExpr(e), nil
}
func (v *inspectorExprVisitor) VisitForExpr(e *hclsyntax.ForExpr) (ast.Value, error) {
	return expressionToASTForExpr(e), nil
}
func (v *inspectorExprVisitor) VisitSplatExpr(e *hclsyntax.SplatExpr) (ast.Value, error) {
	return expressionToASTSplatExpr(e), nil
}
func (v *inspectorExprVisitor) VisitAnonSymbol(_ *hclsyntax.AnonSymbolExpr) (ast.Value, error) {
	// The anonymous splat item renders as an empty string so that a trailing
	// traversal (e.g. .id) composes onto the splat base in VisitSplatExpr.
	return ast.String(""), nil
}
func (v *inspectorExprVisitor) VisitExprSyntaxError(_ *hclsyntax.ExprSyntaxError) (ast.Value, error) {
	return ast.String("__UNSUPPORTED_EXPR__"), nil
}
func (v *inspectorExprVisitor) VisitDefault(e hclsyntax.Expression) (ast.Value, error) {
	return ast.String("__UNSUPPORTED_EXPR__"), nil
}

func expressionToASTTemplateExpr(e *hclsyntax.TemplateExpr) ast.Value {
	result := ""
	for _, part := range e.Parts {
		v, err := expressionToAST(part)
		s := astValueToSimpleString(v)
		if err != nil || v == nil || s == "__UNSUPPORTED_EXPR__" || s == "__UNSUPPORTED_LITERAL__" {
			result += "${...}"
		} else {
			result += s
		}
	}
	return ast.String(result)
}

func expressionToASTTupleConsExpr(e *hclsyntax.TupleConsExpr) ast.Value {
	terms := make([]*ast.Term, 0, len(e.Exprs))
	for _, item := range e.Exprs {
		v, err := expressionToAST(item)
		if err != nil {
			v = ast.String(unresolvedPlaceholder)
		}
		terms = append(terms, ast.NewTerm(v))
	}
	return ast.NewArray(terms...)
}

func expressionToASTObjectConsExpr(e *hclsyntax.ObjectConsExpr) ast.Value {
	obj := ast.NewObject()
	for _, item := range e.Items {
		keyExpr := normalizeKeyExpr(item.KeyExpr)
		keyVal, err := expressionToAST(keyExpr)
		if err != nil {
			continue
		}
		strKey, ok := keyVal.(ast.String)
		if !ok {
			continue
		}
		valVal, err := expressionToAST(item.ValueExpr)
		if err != nil {
			valVal = ast.String(unresolvedPlaceholder)
		}
		obj.Insert(ast.NewTerm(strKey), ast.NewTerm(valVal))
	}
	return obj
}

func expressionToASTIndexExpr(e *hclsyntax.IndexExpr) ast.Value {
	collV, err1 := expressionToAST(e.Collection)
	keyV, err2 := expressionToAST(e.Key)
	if err1 != nil || err2 != nil {
		return ast.String(unresolvedPlaceholder)
	}
	collStr := astValueToSimpleString(collV)
	keyStr := astValueToSimpleString(keyV)
	return ast.String(collStr + "[" + keyStr + "]")
}

func expressionToASTRelativeTraversalExpr(e *hclsyntax.RelativeTraversalExpr) ast.Value {
	sourceVal, err := expressionToAST(e.Source)
	if err != nil {
		return ast.String(unresolvedPlaceholder)
	}
	sourceStr := astValueToSimpleString(sourceVal)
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
	return ast.String(sourceStr)
}

func expressionToASTConditionalExpr(e *hclsyntax.ConditionalExpr) ast.Value {
	condV, _ := expressionToAST(e.Condition)
	trueV, _ := expressionToAST(e.TrueResult)
	falseV, _ := expressionToAST(e.FalseResult)
	return ast.String(astValueToSimpleString(condV) + " ? " + astValueToSimpleString(trueV) + " : " + astValueToSimpleString(falseV))
}

func expressionToASTFunctionCallExpr(e *hclsyntax.FunctionCallExpr) ast.Value {
	args := make([]string, 0, len(e.Args))
	for _, arg := range e.Args {
		v, err := expressionToAST(arg)
		if err != nil {
			args = append(args, unresolvedPlaceholder)
			continue
		}
		args = append(args, astValueToSimpleString(v))
	}
	return ast.String(e.Name + "(" + strings.Join(args, ", ") + ")")
}

func expressionToASTBinaryOpExpr(e *hclsyntax.BinaryOpExpr) ast.Value {
	lhsV, _ := expressionToAST(e.LHS)
	rhsV, _ := expressionToAST(e.RHS)
	return ast.String(astValueToSimpleString(lhsV) + " " + hclexpr.BinaryOpSymbol(e.Op) + " " + astValueToSimpleString(rhsV))
}

func expressionToASTUnaryOpExpr(e *hclsyntax.UnaryOpExpr) ast.Value {
	valV, _ := expressionToAST(e.Val)
	return ast.String(hclexpr.UnaryOpSymbol(e.Op) + astValueToSimpleString(valV))
}

func expressionToASTForExpr(e *hclsyntax.ForExpr) ast.Value {
	collV, _ := expressionToAST(e.CollExpr)
	valV, _ := expressionToAST(e.ValExpr)
	collStr := astValueToSimpleString(collV)
	valStr := astValueToSimpleString(valV)
	var b strings.Builder
	if e.KeyExpr != nil {
		keyV, _ := expressionToAST(e.KeyExpr)
		keyStr := astValueToSimpleString(keyV)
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
			condV, _ := expressionToAST(e.CondExpr)
			b.WriteString(" if ")
			b.WriteString(astValueToSimpleString(condV))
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
			condV, _ := expressionToAST(e.CondExpr)
			b.WriteString(" if ")
			b.WriteString(astValueToSimpleString(condV))
		}
		b.WriteString("]")
	}
	return ast.String(b.String())
}

func expressionToASTSplatExpr(e *hclsyntax.SplatExpr) ast.Value {
	sourceV, _ := expressionToAST(e.Source)
	base := astValueToSimpleString(sourceV) + "[*]"
	// e.Each is a traversal rooted at the anonymous item symbol (which renders
	// as an empty string), so rendering it yields just the trailing traversal
	// (e.g. ".id" for var.list[*].id, or "" for a bare var.list[*]).
	if e.Each != nil && e.Each != e.Source {
		eachV, err := expressionToAST(e.Each)
		if err == nil {
			return ast.String(base + astValueToSimpleString(eachV))
		}
	}
	return ast.String(base)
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

func astValueToSimpleString(v ast.Value) string {
	if v == nil {
		return unresolvedPlaceholder
	}
	if s, ok := v.(ast.String); ok {
		return string(s)
	}
	return v.String()
}

// Converts HCL literal values to ast.Value
func literalToAst(expr *hclsyntax.LiteralValueExpr) (ast.Value, error) {
	val := expr.Val
	switch {
	case val.Type().Equals(cty.String):
		return ast.String(val.AsString()), nil

	case val.Type().Equals(cty.Number):
		bf := val.AsBigFloat()
		f64, _ := bf.Float64()
		return ast.NumberTerm(json.Number(fmt.Sprintf("%v", f64))).Value, nil

	case val.Type().Equals(cty.Bool):
		return ast.Boolean(val.True()), nil

	case val.IsNull():
		return ast.Null{}, nil

	default:
		return ast.String("__UNSUPPORTED_LITERAL__"), nil
	}
}

func normalizeKeyExpr(expr hclsyntax.Expression) hclsyntax.Expression {
	expr = hclexpr.Unwrap(expr)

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
