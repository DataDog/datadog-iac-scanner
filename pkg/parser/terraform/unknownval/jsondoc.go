/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package unknownval

import (
	"encoding/json"
	"errors"
	"io"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
)

const (
	openRune  = ''
	closeRune = ''
)

// IsJSONSource reports whether an attribute expression is one whose text a rule
// reads as a JSON document, and so whose decoded value is worth giving the
// rules: a jsonencode call, a template with interpolation (a heredoc or a quoted
// string with "${...}" in it) and a data source's json or minified_json
// attribute. Every other expression keeps its text, so no rule that reads text
// sees a change from a literal string or an ordinary reference.
func IsJSONSource(expr hcl.Expression) bool {
	switch e := expr.(type) {
	case *hclsyntax.TemplateWrapExpr:
		// A template that is one interpolation: "${...}".
		return true
	case *hclsyntax.ParenthesesExpr:
		return IsJSONSource(e.Expression)
	case *hclsyntax.FunctionCallExpr:
		return e.Name == "jsonencode"
	case *hclsyntax.TemplateExpr:
		for _, part := range e.Parts {
			if _, literal := part.(*hclsyntax.LiteralValueExpr); !literal {
				return true
			}
		}
		return false
	}
	t, diags := hcl.AbsTraversalForExpr(expr)
	if diags.HasErrors() || len(t) != 4 {
		return false
	}
	root, ok := t[0].(hcl.TraverseRoot)
	if !ok || root.Name != "data" {
		return false
	}
	attr, ok := t[3].(hcl.TraverseAttr)
	return ok && (attr.Name == "json" || attr.Name == "minified_json")
}

// DecodeDocument decodes a string attribute value that is a JSON object or
// array document holding unknown parts, when Enabled. Only such a value is
// decoded: a JSON document without unknown parts keeps its text, which rules
// read with json.unmarshal (or json_unmarshal, which passes objects through),
// and some read as text (a GCP policy_data checked with is_string, a batch job's
// container_properties decoded with json.unmarshal). Sentinel groups inside JSON string literals
// survive: each group's reference is escaped for the literal and decoded back,
// so a leaf that is one group becomes a marker and a leaf with literal text
// around a group becomes a partly known string, as Finalize makes them. A group
// spliced outside a string literal leaves the JSON broken, so the value stays
// a string, and so does any text that is not a single JSON document. Keys are
// escaped the way EscapeKey escapes them, so user JSON cannot forge a marker.
func DecodeDocument(s string) (interface{}, bool) {
	if !Enabled.Load() {
		return nil, false
	}
	t := strings.TrimSpace(s)
	if t == "" || (t[0] != '{' && t[0] != '[') || !hasSentinel(t) {
		return nil, false
	}
	text, ok := escapeGroupsForJSON(t)
	if !ok {
		return nil, false
	}
	dec := json.NewDecoder(strings.NewReader(text))
	dec.UseNumber()
	var v interface{}
	if err := dec.Decode(&v); err != nil {
		return nil, false
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, false
	}
	return escapeDecodedKeys(v), true
}

// escapeGroupsForJSON rewrites each sentinel group inside a string literal so
// that the literal reads the same after decoding: the reference is written with
// the escapes a JSON string needs. A group outside a string literal, or a
// sentinel rune that is not part of a group, makes the text not decodable.
func escapeGroupsForJSON(t string) (string, bool) {
	var b strings.Builder
	b.Grow(len(t))
	inString, escaped := false, false
	rs := []rune(t)
	for i := 0; i < len(rs); i++ {
		r := rs[i]
		switch {
		case r == openRune:
			if !inString || escaped {
				return "", false
			}
			j := i + 1
			for j < len(rs) && rs[j] != closeRune {
				if rs[j] == openRune {
					return "", false
				}
				j++
			}
			if j == len(rs) {
				return "", false
			}
			ref, _ := json.Marshal(string(rs[i+1 : j]))
			b.WriteRune(openRune)
			b.Write(ref[1 : len(ref)-1])
			b.WriteRune(closeRune)
			i = j
			continue
		case r == closeRune:
			return "", false
		case inString:
			switch {
			case escaped:
				escaped = false
			case r == '\\':
				escaped = true
			case r == '"':
				inString = false
			}
		case r == '"':
			inString = true
		}
		b.WriteRune(r)
	}
	return b.String(), !inString
}

// escapeDecodedKeys escapes every key of a decoded document (see EscapeKey),
// in place.
func escapeDecodedKeys(v interface{}) interface{} {
	switch x := v.(type) {
	case map[string]interface{}:
		out := make(map[string]interface{}, len(x))
		for k, e := range x {
			out[EscapeKey(k)] = escapeDecodedKeys(e)
		}
		return out
	case []interface{}:
		for i := range x {
			x[i] = escapeDecodedKeys(x[i])
		}
	}
	return v
}
