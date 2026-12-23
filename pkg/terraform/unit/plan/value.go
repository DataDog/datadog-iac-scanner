/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package plan

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"slices"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
	ctyjson "github.com/zclconf/go-cty/cty/json"

	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/schema"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/unit"
)

// parseAddress reads a resource address such as module.m["a.b"].data.t.n[0].
// It uses HCL's traversal parser, so quoted instance keys are read exactly.
func parseAddress(s string) (unit.Addr, error) {
	trav, diags := hclsyntax.ParseTraversalAbs([]byte(s), "", hcl.InitialPos)
	if diags.HasErrors() {
		return unit.Addr{}, diags
	}
	i := 0
	next := func() (string, bool) {
		if i >= len(trav) {
			return "", false
		}
		i++
		name := attrName(trav[i-1])
		return name, name != ""
	}
	key := func() *cty.Value {
		if i < len(trav) {
			if t, ok := trav[i].(hcl.TraverseIndex); ok {
				i++
				return &t.Key
			}
		}
		return nil
	}
	var a unit.Addr
	name, ok := next()
	for ok && name == rootModule {
		var m string
		if m, ok = next(); !ok {
			break
		}
		a.Module = append(a.Module, unit.Step{Name: m, Key: key()})
		name, ok = next()
	}
	if !ok {
		return a, fmt.Errorf("address %q has no resource", s)
	}
	a.Mode = unit.Managed
	if name == rootData {
		a.Mode = unit.Data
		if name, ok = next(); !ok {
			return a, fmt.Errorf("address %q has no type", s)
		}
	}
	a.Type = name
	if a.Name, ok = next(); !ok {
		return a, fmt.Errorf("address %q has no name", s)
	}
	a.Key = key()
	if i != len(trav) {
		return a, fmt.Errorf("address %q has trailing steps", s)
	}
	return a, nil
}

// PlannedValue decodes v, a value of a plan as encoding/json reads it, with
// mask, its after_unknown tree, with the types the plan's values have.
func PlannedValue(v, mask any) (cty.Value, error) {
	return decodeValue(v, cty.DynamicPseudoType, mask)
}

// decodeValue decodes v, a value of the plan as encoding/json reads it, with
// numbers as json.Number, as type t. mask is a tree of after_unknown shape:
// true marks an unknown value, and a map or array descends into an object or a
// list, keeping indexes. Where a value disagrees with its schema type, that
// subtree takes the plan's own type. It reads each value once, so its cost is
// the size of v, however deep v nests.
func decodeValue(v any, t cty.Type, mask any) (cty.Value, error) {
	switch {
	case mask == true:
		return cty.UnknownVal(t), nil
	case v == nil:
		return cty.NullVal(t), nil
	case t == cty.DynamicPseudoType, !kindFits(v, t):
		// The type the plan's own values have.
		own, err := ownType(v, mask)
		if err != nil {
			return cty.NilVal, err
		}
		return typedValue(v, own, mask)
	}
	return typedValue(v, t, mask)
}

// jsonValue decodes raw JSON with the type the JSON implies.
func jsonValue(raw []byte) (cty.Value, error) {
	var v ctyjson.SimpleJSONValue
	err := v.UnmarshalJSON(raw)
	return v.Value, err
}

// ownType is the type of the plan's values in v, with the attributes that
// after_unknown marks unknown included: Terraform omits an unknown attribute
// from after, so the JSON alone does not have it.
func ownType(v, mask any) (cty.Type, error) {
	if mask == true || v == nil {
		return cty.DynamicPseudoType, nil
	}
	switch x := v.(type) {
	case map[string]any:
		m, _ := mask.(map[string]any)
		attrs := map[string]cty.Type{}
		for name, f := range x {
			t, err := ownType(f, m[name])
			if err != nil {
				return cty.NilType, err
			}
			attrs[name] = t
		}
		for name, sub := range m {
			if _, ok := x[name]; ok || isFalse(sub) {
				continue
			}
			t, err := ownType(nil, sub)
			if err != nil {
				return cty.NilType, err
			}
			attrs[name] = t
		}
		return cty.Object(attrs), nil
	case []any:
		m, _ := mask.([]any)
		ts := make([]cty.Type, len(x))
		for i, e := range x {
			t, err := ownType(e, elemAt(m, i))
			if err != nil {
				return cty.NilType, err
			}
			ts[i] = t
		}
		return cty.Tuple(ts), nil
	}
	return scalarType(v)
}

// scalarType is the type of v, a string, a bool or a number.
func scalarType(v any) (cty.Type, error) {
	switch v.(type) {
	case string:
		return cty.String, nil
	case bool:
		return cty.Bool, nil
	case json.Number, float64:
		return cty.Number, nil
	}
	return cty.NilType, fmt.Errorf("a value of the plan of type %T", v)
}

func typedValue(v any, t cty.Type, mask any) (cty.Value, error) {
	switch {
	case t.IsObjectType():
		return objectValue(v, t, mask)
	case t.IsMapType():
		return mapValue(v, t, mask)
	case t.IsListType() || t.IsSetType() || t.IsTupleType():
		return collectionValue(v, t, mask)
	}
	switch x := v.(type) {
	case string:
		return cty.StringVal(x), nil
	case bool:
		return cty.BoolVal(x), nil
	case json.Number:
		return cty.ParseNumberVal(x.String())
	case float64:
		raw, err := json.Marshal(x)
		if err != nil {
			return cty.NilVal, err
		}
		return cty.ParseNumberVal(string(raw))
	}
	return cty.NilVal, fmt.Errorf("a value of the plan of type %T is no %s", v, t.FriendlyName())
}

func objectValue(v any, t cty.Type, mask any) (cty.Value, error) {
	fields, _ := v.(map[string]any)
	m, _ := mask.(map[string]any)
	// The attributes the schema has keep their schema types, drifted or not.
	vals := map[string]cty.Value{}
	for _, name := range slices.Sorted(maps.Keys(t.AttributeTypes())) {
		v, err := decodeValue(fields[name], t.AttributeType(name), m[name])
		if err != nil {
			return cty.NilVal, err
		}
		vals[name] = v
	}
	// An attribute the schema lacks, in after or marked unknown in after_unknown,
	// takes the plan's own type, and only its own subtree does.
	extra := map[string]bool{}
	for name := range fields {
		if _, ok := t.AttributeTypes()[name]; !ok {
			extra[name] = true
		}
	}
	for name, sub := range m {
		if _, ok := t.AttributeTypes()[name]; !ok && !isFalse(sub) {
			extra[name] = true
		}
	}
	for _, name := range slices.Sorted(maps.Keys(extra)) {
		at, err := ownType(fields[name], m[name])
		if err != nil {
			return cty.NilVal, err
		}
		v, err := decodeValue(fields[name], at, m[name])
		if err != nil {
			return cty.NilVal, err
		}
		vals[name] = v
	}
	return cty.ObjectVal(vals), nil
}

func mapValue(v any, t cty.Type, mask any) (cty.Value, error) {
	fields, _ := v.(map[string]any)
	m, _ := mask.(map[string]any)
	// A key after_unknown marks unknown is a key of the map that after lacks,
	// as a provider plans a tag of tags_all it cannot know yet.
	keys := map[string]bool{}
	for name := range fields {
		keys[name] = true
	}
	for name, sub := range m {
		if !isFalse(sub) {
			keys[name] = true
		}
	}
	vals := map[string]cty.Value{}
	var all []cty.Value
	for _, name := range slices.Sorted(maps.Keys(keys)) {
		v, err := decodeValue(fields[name], t.ElementType(), m[name])
		if err != nil {
			return cty.NilVal, err
		}
		vals[name] = v
		all = append(all, v)
	}
	switch {
	case len(vals) == 0:
		return cty.MapValEmpty(t.ElementType()), nil
	case !sameType(all):
		// A map of values of several types is an object of the plan's types.
		return cty.ObjectVal(vals), nil
	}
	return cty.MapVal(vals), nil
}

func collectionValue(v any, t cty.Type, mask any) (cty.Value, error) {
	elems, _ := v.([]any)
	m, _ := mask.([]any)
	vals := make([]cty.Value, len(elems))
	for i, e := range elems {
		v, err := decodeValue(e, elementType(t, i), elemAt(m, i))
		if err != nil {
			return cty.NilVal, err
		}
		vals[i] = v
	}
	return collection(t, vals)
}

// kindFits reports whether v has the outer kind of t. A nested disagreement
// is found where it sits, so only the outer kind is checked here.
func kindFits(v any, t cty.Type) bool {
	switch v.(type) {
	case string:
		return t == cty.String
	case json.Number, float64:
		return t == cty.Number
	case bool:
		return t == cty.Bool
	case map[string]any:
		return t.IsObjectType() || t.IsMapType()
	case []any:
		return t.IsListType() || t.IsSetType() || t.IsTupleType()
	}
	return false
}

// firstByte is the first byte of raw that is not white space, or 0.
func firstByte(raw []byte) byte {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return 0
	}
	return raw[0]
}

func elementType(t cty.Type, i int) cty.Type {
	if t.IsTupleType() {
		if ts := t.TupleElementTypes(); i < len(ts) {
			return ts[i]
		}
		return cty.DynamicPseudoType
	}
	return t.ElementType()
}

// collection builds the list, set or tuple of vals. A list or set whose values
// do not share one type (its element type is dynamic, or a value drifted) is a
// tuple of the plan's types, since cty cannot hold them in one list or set.
func collection(t cty.Type, vals []cty.Value) (cty.Value, error) {
	switch {
	case t.IsTupleType() || !sameType(vals):
		return cty.TupleVal(vals), nil
	case t.IsListType():
		if len(vals) == 0 {
			return cty.ListValEmpty(t.ElementType()), nil
		}
		return cty.ListVal(vals), nil
	default:
		if len(vals) == 0 {
			return cty.SetValEmpty(t.ElementType()), nil
		}
		return cty.SetVal(vals), nil
	}
}

// sameType reports whether all vals have one type.
func sameType(vals []cty.Value) bool {
	for _, v := range vals {
		if !v.Type().Equals(vals[0].Type()) {
			return false
		}
	}
	return true
}

// merge combines two masks; a true in either makes the result true.
func merge(a, b any) any {
	switch {
	case isFalse(a):
		return b
	case isFalse(b):
		return a
	case a == true || b == true:
		return true
	}
	am, okA := a.(map[string]any)
	bm, okB := b.(map[string]any)
	if okA && okB {
		out := map[string]any{}
		for k, v := range am {
			out[k] = v
		}
		for k, v := range bm {
			out[k] = merge(out[k], v)
		}
		return out
	}
	as, okA := a.([]any)
	bs, okB := b.([]any)
	if okA && okB {
		out := make([]any, max(len(as), len(bs)))
		for i := range out {
			out[i] = merge(elemAt(as, i), elemAt(bs, i))
		}
		return out
	}
	return a
}

// writeOnly is the mask of a block's write-only attributes, for the plan's value
// v of the block. Terraform writes their values as null in the plan, so they are
// unknown here. A list or set block masks each of its elements, and a single or
// group block is followed.
func writeOnly(b *schema.Block, v any) map[string]any {
	m, _ := v.(map[string]any)
	var out map[string]any
	put := func(k string, v any) {
		if out == nil {
			out = map[string]any{}
		}
		out[k] = v
	}
	for name, a := range b.Attributes {
		if a.WriteOnly {
			put(name, true)
		}
	}
	for name, nb := range b.Blocks {
		switch nb.Nesting {
		case nestingSingle, nestingGroup:
			if sub := writeOnly(nb.Block, m[name]); sub != nil {
				put(name, sub)
			}
		case nestingList, nestingSet:
			elems, _ := m[name].([]any)
			masks := make([]any, len(elems))
			found := false
			for i, e := range elems {
				if sub := writeOnly(nb.Block, e); sub != nil {
					masks[i], found = sub, true
				}
			}
			if found {
				put(name, masks)
			}
		}
	}
	return out
}

// sensitivePaths turns an after_sensitive tree into paths of t. A set is
// sensitive as a whole when any element is, because its elements have no index.
func sensitivePaths(m any, t cty.Type, p cty.Path) []cty.Path {
	switch m := m.(type) {
	case bool:
		if m {
			return []cty.Path{p}
		}
	case map[string]any:
		return sensitiveMap(m, t, p)
	case []any:
		return sensitiveArray(m, t, p)
	}
	return nil
}

func sensitiveMap(m map[string]any, t cty.Type, p cty.Path) []cty.Path {
	var out []cty.Path
	for _, k := range slices.Sorted(maps.Keys(m)) {
		switch {
		case t.IsObjectType():
			if at, ok := t.AttributeTypes()[k]; ok {
				out = append(out, sensitivePaths(m[k], at, p.GetAttr(k))...)
			}
		case t.IsMapType():
			out = append(out, sensitivePaths(m[k], t.ElementType(), p.Index(cty.StringVal(k)))...)
		}
	}
	return out
}

func sensitiveArray(m []any, t cty.Type, p cty.Path) []cty.Path {
	if t.IsSetType() {
		for _, sub := range m {
			if len(sensitivePaths(sub, t.ElementType(), p)) > 0 {
				return []cty.Path{p}
			}
		}
		return nil
	}
	if !t.IsListType() && !t.IsTupleType() {
		return nil
	}
	// A list longer than the value's tuple has no element type for its extra
	// items. The whole value is marked, so nothing that may be secret leaks. A
	// shorter list is Terraform's way of writing no marks past its end.
	if t.IsTupleType() && len(m) > len(t.TupleElementTypes()) {
		return []cty.Path{p}
	}
	var out []cty.Path
	for i, sub := range m {
		out = append(out, sensitivePaths(sub, elementType(t, i), p.IndexInt(i))...)
	}
	return out
}

// elemAt is the i-th element of s, or nil past its end.
func elemAt(s []any, i int) any {
	if i < len(s) {
		return s[i]
	}
	return nil
}

func isFalse(m any) bool {
	return m == nil || m == false
}
