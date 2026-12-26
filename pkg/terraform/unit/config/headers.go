/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package config

import (
	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"

	"github.com/DataDog/datadog-iac-scanner/pkg/tfpath"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
)

// headerTypes returns the types a configuration file that does not parse may
// declare, as the gaps of the unit key them, from the headers of its top-level
// blocks, read lexically: the type of each resource block, "data." and the
// type of each data block, and terraform.output for an output block. A locals,
// moved, import, removed or check block declares no type, a data block in a
// check block being scoped to it, which nothing outside reads; what reads one
// of them
// does not evaluate, and its type is
// a gap of its own. Any other block may change any type: a variable, which
// terraform.tfvars, the scan's inputs or a caller may still set, a module
// call, a provider or a terraform block, and in an override file any block
// but a resource or data block, since what it overrides still evaluates. So
// may a file whose top-level blocks cannot all be read: a JSON file, one that
// cannot be read, and one with a token outside a block or a bracket, quote or
// heredoc that does not close. The types are then "*".
func headerTypes(fsys vfs.FS, path string) []string {
	src, err := fsys.ReadFile(path)
	if err != nil || tfpath.IsJSONConfig(path) {
		return []string{"*"}
	}
	override := tfpath.IsOverrideFile(path)
	tokens, _ := hclsyntax.LexConfig(src, path, hcl.InitialPos)
	var types []string
	depth := 0
	for i := 0; i < len(tokens); i++ {
		switch t := tokens[i].Type; {
		case depth == 0 && t == hclsyntax.TokenIdent:
			labels, brace := headerLabels(tokens, i+1)
			typ, ok := blockType(string(tokens[i].Bytes), labels, override)
			if brace < 0 || !ok {
				return []string{"*"}
			}
			if typ != "" {
				types = append(types, typ)
			}
			i = brace
			depth++
		case opens[t]:
			depth++
		case closes[t]:
			depth--
			if depth < 0 {
				return []string{"*"}
			}
		case unreadable(t, depth):
			return []string{"*"}
		}
	}
	if depth != 0 {
		return []string{"*"}
	}
	return types
}

// blockType is the type a top-level block of type block with labels declares,
// "" for none, and ok is false when it may change any type, as any block of an
// override file but a resource, data or output block may. An output declares
// a declaration of type terraform.output (unit.NewOutput).
func blockType(block string, labels []string, override bool) (typ string, ok bool) {
	switch {
	case block == resourceBlock && len(labels) > 0:
		return labels[0], true
	case block == dataVariable && len(labels) > 0:
		return "data." + labels[0], true
	case block == outputBlock && len(labels) > 0:
		return "terraform.output", true
	}
	return "", noTypeBlocks[block] && !override
}

// unreadable reports whether a token of type t at depth hides what blocks a
// file declares: a token outside a block, a quoted string a newline cuts, or
// one the lexer cannot read.
func unreadable(t hclsyntax.TokenType, depth int) bool {
	switch t {
	case hclsyntax.TokenQuotedNewline, hclsyntax.TokenInvalid, hclsyntax.TokenBadUTF8:
		return true
	case hclsyntax.TokenNewline, hclsyntax.TokenComment, hclsyntax.TokenEOF:
		return false
	}
	return depth == 0
}

// headerLabels reads the labels of a block header from tokens[i], each a quoted
// string with no template or an identifier, and returns them with the index of
// the brace that opens the block, or -1 when the header has no such brace.
func headerLabels(tokens hclsyntax.Tokens, i int) (labels []string, brace int) {
	for ; i < len(tokens); i++ {
		switch tokens[i].Type {
		case hclsyntax.TokenOBrace:
			return labels, i
		case hclsyntax.TokenIdent:
			labels = append(labels, string(tokens[i].Bytes))
		case hclsyntax.TokenOQuote:
			label := ""
			if i+1 < len(tokens) && tokens[i+1].Type == hclsyntax.TokenQuotedLit {
				label = string(tokens[i+1].Bytes)
				i++
			}
			if i+1 >= len(tokens) || tokens[i+1].Type != hclsyntax.TokenCQuote {
				return nil, -1
			}
			labels = append(labels, label)
			i++
		default:
			return nil, -1
		}
	}
	return nil, -1
}

// resourceBlock and outputBlock are the types of the blocks that declare a
// managed resource and an output.
const (
	resourceBlock = "resource"
	outputBlock   = "output"
)

// noTypeBlocks are the top-level blocks that declare no type of the unit.
var noTypeBlocks = map[string]bool{
	"locals": true, "moved": true, "import": true, "removed": true, "check": true,
}

// opens and closes are the tokens that open and close a bracket, a quote, a
// heredoc or a template sequence.
var (
	opens = map[hclsyntax.TokenType]bool{
		hclsyntax.TokenOBrace: true, hclsyntax.TokenOBrack: true, hclsyntax.TokenOParen: true,
		hclsyntax.TokenOQuote: true, hclsyntax.TokenOHeredoc: true,
		hclsyntax.TokenTemplateInterp: true, hclsyntax.TokenTemplateControl: true,
	}
	closes = map[hclsyntax.TokenType]bool{
		hclsyntax.TokenCBrace: true, hclsyntax.TokenCBrack: true, hclsyntax.TokenCParen: true,
		hclsyntax.TokenCQuote: true, hclsyntax.TokenCHeredoc: true, hclsyntax.TokenTemplateSeqEnd: true,
	}
)
