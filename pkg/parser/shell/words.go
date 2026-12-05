/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package shell

import (
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// Literal performs only quote removal for a single grammar-delimited word.
// Expansion, globbing, ANSI-C quoting and command substitution remain unknown.
func Literal(raw string) Value {
	if len(raw) > maxScriptBytes {
		return Value{Raw: raw}
	}
	var parsed *syntax.Word
	count := 0
	err := syntax.NewParser().Words(strings.NewReader(raw), func(w *syntax.Word) bool {
		count++
		if count == 1 {
			parsed = w
		}
		return count == 1
	})
	if err != nil || count != 1 || parsed == nil {
		return Value{Raw: raw}
	}
	if int(parsed.Pos().Offset()) != 0 || int(parsed.End().Offset()) != len(raw) {
		return Value{Raw: raw}
	}
	return wordValue(parsed, raw)
}

func wordValue(word *syntax.Word, raw string) Value {
	result := Value{Raw: raw}
	vars := collectWordVars(word)
	if len(vars) > 0 {
		result.Vars = vars
	}
	if exact := exactWordVar(word); exact != "" {
		result.ExactVar = exact
	}
	var text strings.Builder
	pattern := false
	for _, part := range word.Parts {
		switch p := part.(type) {
		case *syntax.SglQuoted:
			if p.Dollar {
				result.StaticText, result.HasStaticText = staticWordText(word, raw)
				return result
			}
			text.WriteString(p.Value)
		case *syntax.DblQuoted:
			if p.Dollar || !appendDoubleQuoted(&text, p.Parts) {
				result.StaticText, result.HasStaticText = staticWordText(word, raw)
				return result
			}
		case *syntax.Lit:
			if !appendUnquotedLit(&text, p.Value, &pattern) {
				result.StaticText, result.HasStaticText = staticWordText(word, raw)
				return result
			}
		default:
			result.StaticText, result.HasStaticText = staticWordText(word, raw)
			return result
		}
	}
	if pattern {
		result.Pattern = text.String()
		return result
	}
	result.Text = text.String()
	if result.Raw == result.Text {
		result.Raw = ""
	}
	result.Known = true
	return result
}

// staticWordText returns the unquoted text of a word with active command and
// process substitution bodies omitted (since those are analyzed as their own
// Calls), while preserving literal text and parameter expansions.
func staticWordText(word *syntax.Word, raw string) (string, bool) {
	if word == nil {
		return "", false
	}
	base := int(word.Pos().Offset())
	var out strings.Builder
	appendStaticParts(&out, word.Parts, raw, base)
	return out.String(), true
}

func appendStaticParts(out *strings.Builder, parts []syntax.WordPart, raw string, base int) {
	for _, part := range parts {
		switch p := part.(type) {
		case *syntax.CmdSubst, *syntax.ProcSubst:
			// Already walked into Facts.Calls; omit raw body.
		case *syntax.SglQuoted:
			out.WriteString(p.Value)
		case *syntax.DblQuoted:
			appendStaticParts(out, p.Parts, raw, base)
		case *syntax.Lit:
			out.WriteString(p.Value)
		default:
			start := int(part.Pos().Offset()) - base
			end := int(part.End().Offset()) - base
			if start >= 0 && end <= len(raw) && start <= end {
				out.WriteString(raw[start:end])
			}
		}
	}
}

func collectWordVars(word *syntax.Word) []string {
	if word == nil {
		return nil
	}
	var vars []string
	seen := make(map[string]struct{})
	addVar := func(name string) {
		if name == "" {
			return
		}
		if _, ok := seen[name]; ok {
			return
		}
		seen[name] = struct{}{}
		vars = append(vars, name)
	}
	syntax.Walk(word, func(node syntax.Node) bool {
		if p, ok := node.(*syntax.ParamExp); ok && p.Param != nil {
			addVar(p.Param.Value)
		}
		return true
	})
	return vars
}

// exactWordVar returns the variable name when word is strictly a single
// parameter expansion (e.g. $VAR, ${VAR}, "$VAR", "${VAR}") with no extra
// literal prefix/suffix or expansion operators.
func exactWordVar(word *syntax.Word) string {
	if word == nil || len(word.Parts) != 1 {
		return ""
	}
	part := word.Parts[0]
	if dq, ok := part.(*syntax.DblQuoted); ok {
		if dq.Dollar || len(dq.Parts) != 1 {
			return ""
		}
		part = dq.Parts[0]
	}
	p, ok := part.(*syntax.ParamExp)
	if !ok || p.Param == nil || p.Length || p.Width || p.Excl || p.Index != nil || p.Slice != nil || p.Repl != nil || p.Exp != nil {
		return ""
	}
	return p.Param.Value
}

// hdocValue extracts a heredoc body value without applying unquoted-word
// globbing, tilde expansion, or unquoted backslash removal.
func hdocValue(word *syntax.Word, raw string, quoted bool) Value {
	result := Value{Raw: raw}
	if !quoted {
		if vars := collectWordVars(word); len(vars) > 0 {
			result.Vars = vars
		}
	}
	var text strings.Builder
	for _, part := range word.Parts {
		lit, ok := part.(*syntax.Lit)
		if !ok {
			return result
		}
		if quoted {
			text.WriteString(lit.Value)
		} else if !appendHdocLit(&text, lit.Value) {
			return result
		}
	}
	result.Text = text.String()
	if result.Raw == result.Text {
		result.Raw = ""
	}
	result.Known = true
	return result
}

func appendHdocLit(text *strings.Builder, value string) bool {
	escaped := false
	for _, r := range value {
		if escaped {
			if !strings.ContainsRune("$`\\\n", r) {
				text.WriteByte('\\')
			}
			if r != '\n' {
				text.WriteRune(r)
			}
			escaped = false
			continue
		}
		if r == '\\' {
			escaped = true
			continue
		}
		text.WriteRune(r)
	}
	return !escaped
}

func wordHasQuotesOrEscapes(word *syntax.Word) bool {
	if word == nil {
		return false
	}
	for _, part := range word.Parts {
		switch p := part.(type) {
		case *syntax.SglQuoted, *syntax.DblQuoted:
			return true
		case *syntax.Lit:
			if strings.ContainsRune(p.Value, '\\') {
				return true
			}
		}
	}
	return false
}

func appendDoubleQuoted(text *strings.Builder, parts []syntax.WordPart) bool {
	for _, part := range parts {
		lit, ok := part.(*syntax.Lit)
		if !ok {
			return false
		}
		escaped := false
		for _, r := range lit.Value {
			if escaped {
				if !strings.ContainsRune("$`\"\\\n", r) {
					text.WriteByte('\\')
				}
				if r != '\n' {
					text.WriteRune(r)
				}
				escaped = false
				continue
			}
			if r == '\\' {
				escaped = true
				continue
			}
			text.WriteRune(r)
		}
		if escaped {
			return false
		}
	}
	return true
}

func appendUnquotedLit(text *strings.Builder, value string, pattern *bool) bool {
	escaped := false
	var previous rune
	for _, r := range value {
		if escaped {
			if r != '\n' {
				text.WriteRune(r)
				previous = r
			}
			escaped = false
			continue
		}
		if r == '\\' {
			escaped = true
			continue
		}
		if r == '~' && (text.Len() == 0 || previous == '=' || previous == ':') {
			return false
		}
		if r == '(' || r == ')' {
			return false
		}
		if strings.ContainsRune("*?[]{}", r) {
			*pattern = true
		}
		text.WriteRune(r)
		previous = r
	}
	return !escaped
}
