/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package unknownval

import (
	"testing"
	"unicode/utf8"

	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/partial"
	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"

	"github.com/stretchr/testify/require"
	"github.com/zclconf/go-cty/cty"
	ctyjson "github.com/zclconf/go-cty/cty/json"
)

// setEnabled turns markers on or off for one test.
func setEnabled(t *testing.T, on bool) {
	t.Helper()
	prev := Enabled.Load()
	Enabled.Store(on)
	t.Cleanup(func() { Enabled.Store(prev) })
}

// ref wraps reference text in the sentinel group partial emits for it.
func ref(s string) string { return "" + s + "" }

func wantMarker(notNull bool) map[string]interface{} {
	m := map[string]interface{}{"$unknown": true}
	if notNull {
		m["not_null"] = true
	}
	return m
}

func TestNotNullClassification(t *testing.T) {
	setEnabled(t, true)
	tests := []struct {
		name    string
		ref     string
		notNull bool
	}{
		{"resource attribute may be null", "aws_kms_key.a.arn", false},
		{"data attribute may be null", "data.aws_iam_policy_document.p.json", false},
		{"resource attribute with index may be null", "aws_s3_bucket.b[0].id", false},
		{"each value may be null", "each.value", false},
		{"each value attribute may be null", "each.value.arn", false},
		{"each key is set", "each.key", true},
		{"count index is set", "count.index", true},
		{"count index with selector is not the exact reference", "count.index.x", false},
		{"each key with selector is not the exact reference", "each.key.x", false},
		{"self may be null", "self.arn", false},
		{"function call may be null", "lower(aws_sqs_queue.q.arn)", false},
		{"jsonencode may be null", "jsonencode(local.policy)", false},
		{"variable may be null", "var.x", false},
		{"local may be null", "local.x", false},
		{"module output may be null", "module.m.arn", false},
		{"try may be null", "try(aws_x.y.z, null)", false},
		{"lookup may be null", "lookup(var.m, \"k\")", false},
		{"coalesce may be null", "coalesce(aws_x.y.z, \"d\")", false},
		{"one may be null", "one(aws_x.y.z)", false},
		{"bare name is plain", "foo", false},
		{"unresolved placeholder is plain", "", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			doc := map[string]interface{}{"v": ref(tc.ref)}
			Finalize(doc)
			require.Equal(t, wantMarker(tc.notNull), doc["v"])
		})
	}
}

// The cases TestMarker covered as text: a function call that may be set, a
// call that may be null, and policy variables beside an unknown part. A policy
// variable is literal in a Terraform value, so it never becomes a sentinel.
func TestMarkerCasesFromTextPath(t *testing.T) {
	setEnabled(t, true)
	tests := []struct {
		name string
		in   interface{}
		want interface{}
	}{
		{"jsonencode call may be null", ref("jsonencode(local.policy)"), wantMarker(false)},
		{"try call may be null", ref("try(var.a, null)"), wantMarker(false)},
		{"policy variable after an unknown part", "arn:" + ref("var.bucket") + "/${aws:username}", "arn:" + string(PartialRune) + "/${aws:username}"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			doc := map[string]interface{}{"v": tc.in}
			Finalize(doc)
			require.Equal(t, tc.want, doc["v"])
		})
	}
}

// legacy documents: what the scanner produced before markers existed, and must
// still produce while Enabled is false.
func TestDisabledRestoresLegacyText(t *testing.T) {
	setEnabled(t, false)
	tests := []struct {
		name string
		in   interface{}
		want interface{}
	}{
		{"whole unknown", ref("aws_kms_key.a.arn"), "${aws_kms_key.a.arn}"},
		{"placeholder", ref(""), "${__dd_unknown__}"},
		{"partial string with two parts", "p-" + ref("var.a") + "-" + ref("aws_x.y.id"), "p-${var.a}-${aws_x.y.id}"},
		{"nested maps and slices", map[string]interface{}{
			"a": map[string]interface{}{"b": []interface{}{"x", ref("var.x")}},
		}, map[string]interface{}{
			"a": map[string]interface{}{"b": []interface{}{"x", "${var.x}"}},
		}},
		{"literal interpolation without sentinel", "${x}", "${x}"},
		{"policy variable literal", "arn:${aws:username}", "arn:${aws:username}"},
		{"pseudo parameter literal", "${AWS::AccountId}", "${AWS::AccountId}"},
		{"escaped dollar literal", "$${x}", "$${x}"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			doc := map[string]interface{}{"v": tc.in}
			Finalize(doc)
			require.Equal(t, tc.want, doc["v"])
		})
	}
}

func TestEnabledMarkersAndPartialStrings(t *testing.T) {
	setEnabled(t, true)
	tests := []struct {
		name string
		in   interface{}
		want interface{}
	}{
		{"whole unknown is a marker", ref("aws_kms_key.a.arn"), wantMarker(false)},
		{"whole unknown with surrounding space", "  " + ref("var.x") + "\n", wantMarker(false)},
		{"placeholder is a plain marker", ref(""), wantMarker(false)},
		{"partial string keeps literal text", "arn:" + ref("aws_s3_bucket.b.id") + "/x", "arn:/x"},
		{"two unknown parts", "p-" + ref("var.a") + "-" + ref("aws_x.y.id"), "p--"},
		{"literal interpolation is untouched", "${x}", "${x}"},
		{"policy variable is untouched", "arn:${aws:username}", "arn:${aws:username}"},
		{"pseudo parameter is untouched", "${AWS::AccountId}", "${AWS::AccountId}"},
		{"escaped dollar is untouched", "$${x}", "$${x}"},
		{"nested maps and slices", map[string]interface{}{
			"a": map[string]interface{}{"b": []interface{}{"x", ref("each.value"), "y" + ref("var.x")}},
		}, map[string]interface{}{
			"a": map[string]interface{}{"b": []interface{}{"x", wantMarker(false), "y"}},
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			doc := map[string]interface{}{"v": tc.in}
			Finalize(doc)
			require.Equal(t, tc.want, doc["v"])
		})
	}
}

// A document value that is a named map type is rewritten too.
func TestFinalizeNamedMapType(t *testing.T) {
	setEnabled(t, true)
	type doc map[string]interface{}
	inner := doc{"n": ref("var.n")}
	outer := map[string]interface{}{"inner": inner}
	Finalize(outer)
	require.Equal(t, wantMarker(false), inner["n"])
}

// Known cty values the converter wraps in SimpleJSONValue are rewritten.
// marshalValue encodes the cty value inside a SimpleJSONValue with its own type,
// which Finalize may have changed.
func marshalValue(v interface{}) ([]byte, error) {
	cv := v.(ctyjson.SimpleJSONValue).Value
	return ctyjson.Marshal(cv, cv.Type())
}

func TestFinalizeSimpleJSONValue(t *testing.T) {
	obj := cty.ObjectVal(map[string]cty.Value{
		"arn":  cty.StringVal(ref("aws_kms_key.a.arn")),
		"name": cty.StringVal("plain"),
	})
	build := func() map[string]interface{} {
		return map[string]interface{}{"v": ctyjson.SimpleJSONValue{Value: obj}}
	}

	setEnabled(t, false)
	doc := build()
	Finalize(doc)
	got, err := marshalValue(doc["v"])
	require.NoError(t, err)
	require.JSONEq(t, `{"arn":"${aws_kms_key.a.arn}","name":"plain"}`, string(got))

	Enabled.Store(true)
	doc = build()
	Finalize(doc)
	got, err = marshalValue(doc["v"])
	require.NoError(t, err)
	require.JSONEq(t, `{"arn":{"$unknown":true},"name":"plain"}`, string(got))
}

// Documents without sentinel text are not rebuilt, so their strings keep their
// exact value.
func TestFinalizeLeavesPlainValuesAlone(t *testing.T) {
	setEnabled(t, false)
	v := cty.StringVal("plain")
	doc := map[string]interface{}{"v": ctyjson.SimpleJSONValue{Value: v}, "s": "x"}
	Finalize(doc)
	require.Equal(t, ctyjson.SimpleJSONValue{Value: v}, doc["v"])
	require.Equal(t, "x", doc["s"])
}

// Keys with sentinel text are finalized too: legacy text, or PartialRune.
func TestFinalizeRenamesKeys(t *testing.T) {
	setEnabled(t, false)
	doc := map[string]interface{}{ref("local.test3"): 4, "plain": 1}
	Finalize(doc)
	require.Equal(t, map[string]interface{}{"${local.test3}": 4, "plain": 1}, doc)

	Enabled.Store(true)
	doc = map[string]interface{}{ref("local.test3"): 4}
	Finalize(doc)
	require.Equal(t, map[string]interface{}{"\uE000": 4}, doc)
}

// Legacy is the legacy text while markers are off, and the sentinel when on.
func TestLegacy(t *testing.T) {
	setEnabled(t, false)
	require.Equal(t, "x ${var.a}", Legacy("x "+ref("var.a")))
	require.Equal(t, "plain", Legacy("plain"))
	Enabled.Store(true)
	require.Equal(t, "x "+ref("var.a"), Legacy("x "+ref("var.a")))
}

// EscapeKey applies whether or not markers are enabled.
func TestEscapeKey(t *testing.T) {
	for _, on := range []bool{false, true} {
		setEnabled(t, on)
		require.Equal(t, "\uFFFD$unknown", EscapeKey("$unknown"))
		require.Equal(t, "\uFFFD_dd_meta", EscapeKey("_dd_meta"))
		require.Equal(t, "name", EscapeKey("name"))
		require.Equal(t, "_dd_lines", EscapeKey("_dd_lines"))
	}
}

// The delimiters are repeated here; they must match partial's.
func TestSentinelsMatchPartial(t *testing.T) {
	require.Equal(t, partial.Open, Open)
	require.Equal(t, partial.Close, Close)
}

func TestSanitizeSourceReplacesSentinelRunes(t *testing.T) {
	src := []byte("a\uE000b\uE001c\uE002d")
	require.Equal(t, "a\uFFFDb\uFFFDc\uFFFDd", string(SanitizeSource(src)))
}

// Every replacement keeps the length, so offsets and hcl ranges do not move.
func TestSanitizeSourcePreservesOffsets(t *testing.T) {
	src := "x = \"\uE001var.a\uE002-\uE000\" # \uE002\nmore = \"\\uE001 kept\"\n"
	want := "x = \"\uFFFDvar.a\uFFFD-\uFFFD\" # \uFFFD\nmore = \"\\uFFFD kept\"\n"
	out := SanitizeSource([]byte(src))
	require.Len(t, out, len(src))
	require.Equal(t, want, string(out))
	require.True(t, utf8.Valid(out))

	f, diags := hclsyntax.ParseConfig(out, "t.tf", hcl.InitialPos)
	require.False(t, diags.HasErrors(), diags.Error())
	attr := f.Body.(*hclsyntax.Body).Attributes["x"]
	require.Equal(t, 5, attr.Expr.Range().Start.Column)
	require.Equal(t, "\uFFFDvar.a\uFFFD-\uFFFD", evalString(t, attr.Expr))
}

func evalString(t *testing.T, e hclsyntax.Expression) string {
	t.Helper()
	v, diags := e.Value(nil)
	require.False(t, diags.HasErrors(), diags.Error())
	return v.AsString()
}

// Source without the runes is returned as the same slice, without a copy.
func TestSanitizeSourceNoCopyWhenClean(t *testing.T) {
	src := []byte("resource \"a\" \"b\" { x = \"\\u0041 café\" }")
	out := SanitizeSource(src)
	require.Equal(t, &src[0], &out[0])
}

// A backslash that is itself escaped does not start an escape.
func TestSanitizeSourceEscapedBackslash(t *testing.T) {
	src := []byte(`x = "\\uE001"`)
	require.Equal(t, string(src), string(SanitizeSource(src)))
}

// JSON escapes are replaced too.
func TestSanitizeSourceJSONEscapes(t *testing.T) {
	src := []byte(`{"a":"\ue001b","c":"\u00e9"}`)
	require.Equal(t, `{"a":"\uFFFDb","c":"\u00e9"}`, string(SanitizeSource(src)))
}

// IsUnresolved is the one check for an unresolved document value: a marker, a
// string holding PartialRune, or the legacy "${...}" text, in every form a value
// takes (plain, cty).
func TestIsUnresolved(t *testing.T) {
	object := func(m map[string]cty.Value) cty.Value { return cty.ObjectVal(m) }
	tests := []struct {
		name string
		in   interface{}
		want bool
	}{
		{"legacy text", "${aws_x.y.z}", true},
		{"partial rune", "p-" + string(PartialRune), true},
		{"marker", map[string]interface{}{Key: true}, true},
		{"marker with not_null", map[string]interface{}{Key: true, NotNullKey: true}, true},
		{"marker key false", map[string]interface{}{Key: false}, false},
		{"plain map", map[string]interface{}{"name": "x"}, false},
		{"plain string", "arn:aws:s3:::b", false},
		{"nil", nil, false},
		{"cty string with rune", ctyjson.SimpleJSONValue{Value: cty.StringVal("a" + string(PartialRune))}, true},
		{"cty plain string", ctyjson.SimpleJSONValue{Value: cty.StringVal("plain")}, false},
		{"cty marker", ctyjson.SimpleJSONValue{Value: object(map[string]cty.Value{Key: cty.True})}, true},
		{"cty object without key", ctyjson.SimpleJSONValue{Value: object(map[string]cty.Value{"a": cty.True})}, false},
		{"cty unknown string", ctyjson.SimpleJSONValue{Value: cty.UnknownVal(cty.String)}, false},
		{"cty nil", ctyjson.SimpleJSONValue{Value: cty.NilVal}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, IsUnresolved(tc.in))
		})
	}
}
