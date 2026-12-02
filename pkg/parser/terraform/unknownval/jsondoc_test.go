/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package unknownval

import (
	"encoding/json"
	"testing"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/stretchr/testify/require"
)

func TestDecodeDocumentDisabledIsText(t *testing.T) {
	setEnabled(t, false)
	_, ok := DecodeDocument(`{"a":1}`)
	require.False(t, ok)
}

// A JSON document without unknown parts keeps its text.
func TestDecodeDocumentKnownJSONStaysText(t *testing.T) {
	setEnabled(t, true)
	_, ok := DecodeDocument(` {"Statement":[{"Action":"s3:*","n":1.5}]} `)
	require.False(t, ok)
}

func TestDecodeDocumentWithUnknownNumbers(t *testing.T) {
	setEnabled(t, true)
	v, ok := DecodeDocument(`{"n":1.5,"Resource":"` + Open + "var.a" + Close + `"}`)
	require.True(t, ok)
	got, err := json.Marshal(v)
	require.NoError(t, err)
	require.JSONEq(t, `{"n":1.5,"Resource":"`+Open+"var.a"+Close+`"}`, string(got))
}

func TestDecodeDocumentNotAnObjectOrArray(t *testing.T) {
	setEnabled(t, true)
	for _, s := range []string{"", "plain", `"quoted"`, `{"a":1} trailing`, `{"a":` + Open + `x` + Close} {
		_, ok := DecodeDocument(s)
		require.False(t, ok, s)
	}
}

// A group inside a string literal is a leaf: a whole group becomes a marker
// after Finalize, and a group with text around it a partly known string.
func TestDecodeDocumentGroupsInsideStrings(t *testing.T) {
	setEnabled(t, true)
	text := `{"Resource":"` + Open + "aws_s3_bucket.b.arn" + Close + `","Other":"x` + Open + "var.a" + Close + `y"}`
	v, ok := DecodeDocument(text)
	require.True(t, ok)
	doc := map[string]interface{}{"policy": v}
	Finalize(doc)
	got, err := json.Marshal(doc["policy"])
	require.NoError(t, err)
	require.JSONEq(t, `{"Resource":{"$unknown":true},"Other":"x`+string(PartialRune)+`y"}`, string(got))
}

// A reference holding quotes and backslashes is escaped for the literal and
// comes back unchanged.
func TestDecodeDocumentGroupWithQuotes(t *testing.T) {
	setEnabled(t, true)
	text := `["` + Open + `lookup(var.m, "k\n")` + Close + `"]`
	v, ok := DecodeDocument(text)
	require.True(t, ok)
	list := v.([]interface{})
	require.Equal(t, Open+`lookup(var.m, "k\n")`+Close, list[0])
}

// A group outside a string literal is spliced raw: the value stays text.
func TestDecodeDocumentGroupOutsideStringIsText(t *testing.T) {
	setEnabled(t, true)
	for _, s := range []string{
		`{"Version": ` + Open + "var.v" + Close + `}`,
		`{"a":"x"` + Open + "var.v" + Close + `}`,
		`{"a":"` + Open + "var.v" + `"}`,
	} {
		_, ok := DecodeDocument(s)
		require.False(t, ok, s)
	}
}

// Keys written by the user that read as markers are escaped.
func TestDecodeDocumentEscapesMarkerKeys(t *testing.T) {
	setEnabled(t, true)
	v, ok := DecodeDocument(`{"$unknown":true,"_dd_meta":{},"r":"` + Open + "var.a" + Close + `"}`)
	require.True(t, ok)
	m := v.(map[string]interface{})
	_, forged := m[Key]
	require.False(t, forged)
	require.Contains(t, m, EscapeKey(Key))
	require.Contains(t, m, EscapeKey(MetaKey))
}

func TestIsJSONSource(t *testing.T) {
	// A template with interpolation, a jsonencode and a data source's json
	// count; a literal string and an ordinary reference do not.
	require.True(t, isJSONSourceSrc(t, `"${var.x}"`))
	require.True(t, isJSONSourceSrc(t, `jsonencode({a = 1})`))
	require.True(t, isJSONSourceSrc(t, `data.aws_iam_policy_document.p.json`))
	require.False(t, isJSONSourceSrc(t, `"{}"`))
	require.False(t, isJSONSourceSrc(t, `var.policy`))
	require.False(t, isJSONSourceSrc(t, `data.aws_iam_policy_document.p.id`))
}

func isJSONSourceSrc(t *testing.T, src string) bool {
	t.Helper()
	expr, diags := hclsyntax.ParseExpression([]byte(src), "t.tf", hcl.InitialPos)
	require.False(t, diags.HasErrors(), diags.Error())
	return IsJSONSource(expr)
}
