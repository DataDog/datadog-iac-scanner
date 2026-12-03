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
		return jsonFilter
	}

	parsed := visitor.VisitAll(tree)
	parsedByte, err := json.Marshal(parsed)
	if err != nil {
		return jsonFilter
	}
	return string(parsedByte)
}
