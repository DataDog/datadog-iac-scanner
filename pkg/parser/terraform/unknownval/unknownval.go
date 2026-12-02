/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

// Package unknownval turns the sentinel text partial renders for an unresolved
// value into markers at the source. A resource's attributes hold sentinel
// groups (Open, the reference text, Close) where evaluation
// could not resolve a part. Finalize rewrites them once the document is built:
//
//   - Enabled false: every group becomes its legacy "${ref}" text, so the
//     document is the one the scanner produced before markers existed.
//   - Enabled true: a string that is exactly one group becomes a marker map, and
//     a string with literal text around groups keeps its text with each group
//     replaced by PartialRune.
//
// User text never reaches the rules as a sentinel: SanitizeSource replaces the
// sentinel runes in configuration source before it is parsed, and EscapeKey
// keeps a literal key from being read as a marker.
package unknownval

import (
	"reflect"
	"strings"
	"sync/atomic"

	"github.com/zclconf/go-cty/cty"
	ctyjson "github.com/zclconf/go-cty/cty/json"
)

const (
	// Key is the marker key of an unknown value: {"$unknown": true}.
	Key = "$unknown"
	// NotNullKey marks an unknown value known to be set (not null).
	NotNullKey = "not_null"
	// TypeKey is the key of a marker's type, reserved for later use.
	TypeKey = "type"
	// PartialRune replaces a sentinel group that literal text surrounds.
	PartialRune = ''
	// MetaKey is the key reserved for document metadata.
	MetaKey = "_dd_meta"
)

// Enabled turns markers on. It is off by default, which keeps every document
// as the legacy "${...}" text.
var Enabled atomic.Bool

// Open and Close delimit the reference text of an unresolved part. They are the
// runes partial renders; partial imports nothing from here, and a test in this
// package asserts that the two agree.
const (
	Open  = "\uE001"
	Close = "\uE002"
)

// unresolvedRef is the reference text of an unresolved value with no source text.
const unresolvedRef = "__dd_unknown__"

// Finalize rewrites, in place, every sentinel group in the attribute tree attrs:
// in values and keys of maps (named map types included), in slices, and in cty
// values inside ctyjson.SimpleJSONValue. Strings without sentinel text are left
// as they are.
func Finalize(attrs map[string]interface{}) {
	finalizeMap(attrs)
}

var (
	anyType    = reflect.TypeOf((*interface{})(nil)).Elem()
	stringType = reflect.TypeOf("")
	mapType    = reflect.TypeOf(map[string]interface{}(nil))
	sliceType  = reflect.TypeOf([]interface{}(nil))
)

// finalizeMap rewrites the values and then the keys of m in place. A key that
// has sentinel text is renamed; a renamed key is never a marker.
func finalizeMap(m map[string]interface{}) {
	var renamed []string
	for k, v := range m {
		if nv, changed := finalizeValue(v); changed {
			m[k] = nv
		}
		if hasSentinel(k) {
			renamed = append(renamed, k)
		}
	}
	for _, k := range renamed {
		v := m[k]
		delete(m, k)
		m[finalizeKey(k)] = v
	}
}

func finalizeSlice(s []interface{}) {
	for i := range s {
		if nv, changed := finalizeValue(s[i]); changed {
			s[i] = nv
		}
	}
}

// finalizeValue returns v with its sentinel groups rewritten, and whether it
// changed. Maps and slices are updated in place.
func finalizeValue(v interface{}) (interface{}, bool) {
	switch x := v.(type) {
	case string:
		if !hasSentinel(x) {
			return v, false
		}
		return finalizeString(x), true
	case map[string]interface{}:
		finalizeMap(x)
		return v, false
	case []interface{}:
		finalizeSlice(x)
		return v, false
	case ctyjson.SimpleJSONValue:
		if nv, changed := mapCty(x.Value, finalizeCtyString); changed {
			return ctyjson.SimpleJSONValue{Value: nv}, true
		}
		return v, false
	case nil, bool, float64, int, int64, uint64:
		return v, false
	}
	return finalizeNamed(v)
}

// finalizeNamed handles named map and slice types (a model.Document, say),
// which a type switch on the plain types misses. Conversion shares the
// underlying data, so the rewrite happens in place.
func finalizeNamed(v interface{}) (interface{}, bool) {
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Map:
		if rv.Type().Key() == stringType && rv.Type().Elem() == anyType {
			finalizeMap(rv.Convert(mapType).Interface().(map[string]interface{}))
		}
	case reflect.Slice:
		if rv.Type().Elem() == anyType {
			finalizeSlice(rv.Convert(sliceType).Interface().([]interface{}))
		}
	}
	return v, false
}

// finalizeKey is a key with sentinel text as literal text: a key cannot be a
// marker, so it takes the legacy text or PartialRune.
func finalizeKey(k string) string {
	if !Enabled.Load() {
		return legacyText(k)
	}
	return partialText(k)
}

// Legacy returns s as the legacy documents spell it: while Enabled is false,
// each sentinel group becomes its "${ref}" text, as before markers existed.
// While Enabled is true, s is returned unchanged, so Finalize still sees the
// sentinels. Values that leave the partial renderer for a non-document consumer
// pass through here.
func Legacy(s string) string {
	if Enabled.Load() || !hasSentinel(s) {
		return s
	}
	return legacyText(s)
}

// finalizeString is the value of a string holding sentinel groups: a marker
// when Enabled and the string is one group, otherwise the string with its
// groups rewritten for the mode.
func finalizeString(s string) interface{} {
	if !Enabled.Load() {
		return legacyText(s)
	}
	if ref, ok := wholeRef(s); ok {
		return marker(ref)
	}
	return partialText(s)
}

// finalizeCtyString is finalizeString for a cty string.
func finalizeCtyString(s string) (cty.Value, bool) {
	if !hasSentinel(s) {
		return cty.NilVal, false
	}
	if !Enabled.Load() {
		return cty.StringVal(legacyText(s)), true
	}
	if ref, ok := wholeRef(s); ok {
		return markerCty(ref), true
	}
	return cty.StringVal(partialText(s)), true
}

// unknownMarker is the one marker of a value no static analysis can name. It
// is shared by every caller and must never be written to.
var unknownMarker = map[string]interface{}{Key: true}

// Unknown returns the marker of a value no static analysis can name:
// {"$unknown": true}, with no type and no not_null. The map is shared, so the
// caller must treat it as read-only.
func Unknown() map[string]interface{} {
	return unknownMarker
}

// Shared marker maps for the two kinds of unknown value. They are never
// written, so every value of a kind holds the same map.
var (
	markerNullable = map[string]interface{}{Key: true}
	markerNotNull  = map[string]interface{}{Key: true, NotNullKey: true}
)

// marker is the marker map of an unknown value with reference text ref.
func marker(ref string) map[string]interface{} {
	if notNull(ref) {
		return markerNotNull
	}
	return markerNullable
}

func markerCty(ref string) cty.Value {
	attrs := map[string]cty.Value{Key: cty.True}
	if notNull(ref) {
		attrs[NotNullKey] = cty.True
	}
	return cty.ObjectVal(attrs)
}

// notNull reports whether an unknown value with reference text ref is known to
// be set. Only the exact references count.index and each.key qualify: Terraform
// always sets them when the resource has count or for_each. Nothing else is
// inferred from the text or the reference kind. A resource attribute, a
// function result (try, lookup, one, ...) or each.value can be null, and a
// wrong not_null is never caught by substitution, because it never substitutes
// null.
func notNull(ref string) bool {
	switch strings.TrimSpace(ref) {
	case "count.index", "each.key":
		return true
	}
	return false
}

// hasSentinel reports whether s contains sentinel text.
func hasSentinel(s string) bool {
	return strings.Contains(s, Open) || strings.Contains(s, Close)
}

// wholeRef returns the reference of s when s, ignoring surrounding white space,
// is exactly one sentinel group.
func wholeRef(s string) (string, bool) {
	t := strings.TrimSpace(s)
	if strings.Count(t, Open) != 1 || strings.Count(t, Close) != 1 {
		return "", false
	}
	if !strings.HasPrefix(t, Open) || !strings.HasSuffix(t, Close) {
		return "", false
	}
	return t[len(Open) : len(t)-len(Close)], true
}

// legacyText writes every sentinel group as the "${ref}" text of the legacy
// documents. An empty reference is the legacy placeholder.
func legacyText(s string) string {
	return groups(s, func(ref string) string {
		if ref == "" {
			ref = unresolvedRef
		}
		return "${" + ref + "}"
	}, nil)
}

// partialText writes each sentinel group as PartialRune, keeping the literal
// text around it.
func partialText(s string) string {
	return groups(s, nil, func() string { return string(PartialRune) })
}

// groups rewrites each sentinel group of s: with ref, from its reference text,
// or with lit, from nothing. An unclosed opener is kept as text.
func groups(s string, ref func(string) string, lit func() string) string {
	var b strings.Builder
	for {
		i := strings.Index(s, Open)
		if i < 0 {
			b.WriteString(s)
			return b.String()
		}
		j := strings.Index(s[i+len(Open):], Close)
		if j < 0 {
			b.WriteString(s)
			return b.String()
		}
		b.WriteString(s[:i])
		if lit != nil {
			b.WriteString(lit())
		} else {
			b.WriteString(ref(s[i+len(Open) : i+len(Open)+j]))
		}
		s = s[i+len(Open)+j+len(Close):]
	}
}

// mapCty rebuilds v with f applied to each string. It reports whether anything
// changed; an unchanged value is returned as it was.
func mapCty(v cty.Value, f func(string) (cty.Value, bool)) (cty.Value, bool) {
	if v == cty.NilVal || !v.IsKnown() || v.IsNull() || v.IsMarked() {
		return v, false
	}
	t := v.Type()
	switch {
	case t == cty.String:
		nv, changed := f(v.AsString())
		if !changed {
			return v, false
		}
		return nv, true
	case t.IsTupleType() || t.IsListType() || t.IsSetType():
		elems := v.AsValueSlice()
		out := make([]cty.Value, len(elems))
		changed := false
		for i, e := range elems {
			nv, c := mapCty(e, f)
			out[i], changed = nv, changed || c
		}
		if !changed {
			return v, false
		}
		return cty.TupleVal(out), true
	case t.IsObjectType() || t.IsMapType():
		elems := v.AsValueMap()
		out := make(map[string]cty.Value, len(elems))
		changed := false
		for k, e := range elems {
			nv, c := mapCty(e, f)
			out[k], changed = nv, changed || c
		}
		if !changed {
			return v, false
		}
		return cty.ObjectVal(out), true
	}
	return v, false
}

// EscapeKey returns the map key k as literal text. A key that would read as a
// marker ("$unknown") or as the metadata key gets a leading U+FFFD. It applies
// whether or not Enabled is set: a literal key is never a marker.
func EscapeKey(k string) string {
	if k == Key || k == MetaKey {
		return "\uFFFD" + k
	}
	return k
}

// IsUnresolved reports whether a document value stands for a value the scanner
// could not resolve. It covers every form such a value takes: an unknown marker
// (a map whose Key is true), a string holding PartialRune, a cty value of either
// form, and the legacy "${...}" text that documents keep while Enabled is false.
// Any check that looked for "${" text on a document value uses this, so markers
// count the same way.
func IsUnresolved(v interface{}) bool {
	switch x := v.(type) {
	case string:
		return strings.ContainsRune(x, PartialRune) || strings.Contains(x, "${")
	case map[string]interface{}:
		b, ok := x[Key].(bool)
		return ok && b
	case ctyjson.SimpleJSONValue:
		return ctyUnresolved(x.Value)
	}
	return false
}

// ctyUnresolved is IsUnresolved for a cty value: a string with PartialRune or
// "${" text, or an object holding a true Key.
func ctyUnresolved(v cty.Value) bool {
	if v == cty.NilVal {
		return false
	}
	v, _ = v.UnmarkDeep()
	if !v.IsKnown() || v.IsNull() {
		return false
	}
	switch t := v.Type(); {
	case t == cty.String:
		s := v.AsString()
		return strings.ContainsRune(s, PartialRune) || strings.Contains(s, "${")
	case t.IsObjectType() && t.HasAttribute(Key):
		m := v.GetAttr(Key)
		return m.IsKnown() && !m.IsNull() && m.Type() == cty.Bool && m.True()
	}
	return false
}
