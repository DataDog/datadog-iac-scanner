/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package jsonfilter

import (
	"encoding/json"

	"github.com/DataDog/datadog-iac-scanner/pkg/parser/jsonfilter/parser"
	"github.com/antlr4-go/antlr/v4"
)

// Resolve parses an AWS CloudWatch Logs JSON filter pattern string into its
// canonical JSON AST representation, returning the original string unchanged
// if it is not a valid JSON filter pattern.
func Resolve(jsonFilter string) string {
	parsed, ok := parse(jsonFilter)
	if !ok {
		return jsonFilter
	}
	parsedByte, err := json.Marshal(parsed)
	if err != nil {
		return jsonFilter
	}
	return string(parsedByte)
}

// ParseExpr parses an AWS CloudWatch Logs JSON filter pattern into the tree
// Resolve writes under _dd_filter_expr, as JSON values a results rule reads,
// so its keys have no leading _, which names the payload's internal fields:
// an object with op, left and right joins two patterns, and one with
// selector, op and value compares a selector with a value, and has kind
// "regex" when the value is a regular expression between percent signs, as
// %Create.*Gateway%, which value holds with them. ok is false when
// jsonFilter is not a JSON filter pattern.
func ParseExpr(jsonFilter string) (expr any, ok bool) {
	parsed, ok := parse(jsonFilter)
	if !ok || parsed.FilterExpression == nil {
		return nil, false
	}
	return node(parsed.FilterExpression), true
}

// node is the JSON value of a node of the tree of the visitor.
func node(n any) any {
	switch n := n.(type) {
	case parser.FilterExp:
		return map[string]any{"op": n.Op, "left": node(n.Left), "right": node(n.Right)}
	case parser.FilterSelector:
		out := map[string]any{"selector": n.Selector, "op": n.Op, "value": n.Value}
		if n.Kind != "" {
			out["kind"] = n.Kind
		}
		return out
	}
	return n
}

// parse parses jsonFilter, and is not ok when it is not a JSON filter pattern.
func parse(jsonFilter string) (parser.AWSJSONFilter, bool) {
	is := antlr.NewInputStream(jsonFilter)

	lexer := parser.NewJSONFilterLexer(is)
	lexer.RemoveErrorListeners()
	stream := antlr.NewCommonTokenStream(lexer, antlr.TokenDefaultChannel)
	errorListener := parser.NewCustomErrorListener()
	lexer.AddErrorListener(errorListener)

	p := parser.NewJSONFilterParser(stream)
	p.RemoveErrorListeners()
	p.AddErrorListener(errorListener)
	p.BuildParseTrees = true
	tree := p.Awsjsonfilter()

	if errorListener.HasErrors() {
		return parser.AWSJSONFilter{}, false
	}
	return parser.NewJSONFilterPrinterVisitor().VisitAll(tree), true
}
