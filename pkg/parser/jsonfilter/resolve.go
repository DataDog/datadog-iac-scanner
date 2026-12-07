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

// ParseExpr parses an AWS CloudWatch Logs JSON filter pattern string into a
// plain JSON-decoded AST value (`map[string]any` with `_op`, `_left`, `_right`,
// `_selector`, `_value`) without any legacy wrapper keys. Returns (nil, false)
// if jsonFilter is not a valid JSON filter pattern.
func ParseExpr(jsonFilter string) (any, bool) {
	parsed, ok := parseFilter(jsonFilter)
	if !ok || parsed.FilterExpression == nil {
		return nil, false
	}
	raw, err := json.Marshal(parsed.FilterExpression)
	if err != nil {
		return nil, false
	}
	var out any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, false
	}
	return out, true
}

// Resolve parses an AWS CloudWatch Logs JSON filter pattern string into its
// canonical JSON AST representation, returning the original string unchanged
// if it is not a valid JSON filter pattern.
func Resolve(jsonFilter string) string {
	parsed, ok := parseFilter(jsonFilter)
	if !ok {
		return jsonFilter
	}
	parsedByte, err := json.Marshal(parsed)
	if err != nil {
		return jsonFilter
	}
	return string(parsedByte)
}

func parseFilter(jsonFilter string) (parser.AWSJSONFilter, bool) {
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

	visitor := parser.NewJSONFilterPrinterVisitor()
	if errorListener.HasErrors() {
		return parser.AWSJSONFilter{}, false
	}
	return visitor.VisitAll(tree), true
}
