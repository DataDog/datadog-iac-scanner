/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

// Package project turns a unit into the document the rules read:
// input.resources keyed by type and address, and input._incomplete. Values keep
// the plan's shape, and the schema decides which attributes are blocks.
package project

import (
	"cmp"
	"sort"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/zclconf/go-cty/cty"
)

// convert is the payload of v, the value of an attribute, and its mask, as
// convertValue gives them, in Go values: those of ast.JSON, for the Go code
// that derives computed keys from it.
func convert(v cty.Value) (out, mask any) {
	o, m, _ := convertValue(v, nil)
	return jsonOf(o), jsonOf(m)
}

// jsonOf is the Go value of t, nil for nil.
func jsonOf(t *ast.Term) any {
	if t == nil {
		return nil
	}
	// A converted value holds only objects, arrays and scalars.
	out, _ := ast.JSON(t.Value)
	return out
}

// keysOf lists the attribute names of an object, or the keys of a map, sorted.
func keysOf(v cty.Value) []string {
	var names []string
	if v.Type().IsObjectType() {
		for n := range v.Type().AttributeTypes() {
			names = append(names, n)
		}
	} else {
		for it := v.ElementIterator(); it.Next(); {
			k, _ := it.Element()
			names = append(names, k.AsString())
		}
	}
	sort.Strings(names)
	return names
}

// childOf is the value of attribute or key name of v.
func childOf(v cty.Value, name string) cty.Value {
	if v.Type().IsObjectType() {
		return v.GetAttr(name)
	}
	return v.Index(cty.StringVal(name))
}

// wrap is the mask of a single block: an array of one element, or nil.
func wrap(m any) any {
	if m == nil {
		return nil
	}
	return []any{m}
}

// wrapList is the mask of a collection, its elements' masks: an array, made by
// list, with none where an element has no unknown, or the zero mask when no
// element has one. The payload builds it as ast terms and the derived keys as
// Go values.
func wrapList[T comparable](masks []T, none T, list func(...T) T) T {
	var zero T
	out, found := make([]T, len(masks)), false
	for i, m := range masks {
		out[i], found = cmp.Or(m, none), found || m != zero
	}
	if !found {
		return zero
	}
	return list(out...)
}

// anyList is a list of Go values, as a mask of the derived keys.
func anyList(masks ...any) any { return masks }

// sensitive lists the sensitive paths of an instance as arrays of attribute
// names and indexes. The empty path, an empty array, marks the whole value.
func sensitive(paths []cty.Path) []any {
	out := []any{}
	for _, p := range paths {
		steps := []any{}
		for _, s := range p {
			switch s := s.(type) {
			case cty.GetAttrStep:
				steps = append(steps, s.Name)
			case cty.IndexStep:
				if s.Key.Type() == cty.String {
					steps = append(steps, s.Key.AsString())
				} else {
					n, _ := s.Key.AsBigFloat().Int64()
					steps = append(steps, n)
				}
			}
		}
		out = append(out, steps)
	}
	return out
}
