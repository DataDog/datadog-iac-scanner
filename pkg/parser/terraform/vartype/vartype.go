/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

// Package vartype reads the type constraint of a Terraform variable block and
// conforms values to it, as Terraform does before a module reads them. The
// plain Terraform parser conforms root-module variables with it; module
// evaluation (tfeval) still keeps its own copy of the same conversion.
package vartype

import (
	"slices"

	"github.com/DataDog/datadog-iac-scanner/pkg/ctyutil"
	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/ext/typeexpr"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
	"github.com/zclconf/go-cty/cty/convert"
)

// Constraint is a variable's type with the defaults of its optional object
// attributes.
type Constraint struct {
	// Type is cty.DynamicPseudoType when the variable accepts any value.
	Type     cty.Type
	Defaults *typeexpr.Defaults
}

// Any is the constraint of a variable without a type.
var Any = Constraint{Type: cty.DynamicPseudoType}

// Parse reads the type argument of a variable block. JSON configuration
// writes the constraint as a string, which is parsed as a native expression.
// It returns false when expr is not a valid type constraint.
func Parse(expr hcl.Expression) (Constraint, bool) {
	if text, ok := stringConstraint(expr); ok {
		rng := expr.Range()
		parsed, diags := hclsyntax.ParseExpression([]byte(text), rng.Filename, rng.Start)
		if diags.HasErrors() {
			return Any, false
		}
		expr = parsed
	}
	ty, defaults, diags := typeexpr.TypeConstraintWithDefaults(expr)
	if diags.HasErrors() {
		return Any, false
	}
	return Constraint{Type: ty, Defaults: defaults}, true
}

// stringConstraint returns the text of a JSON constraint, which a JSON
// expression reads as verbatim without an evaluation context.
func stringConstraint(expr hcl.Expression) (string, bool) {
	if _, native := expr.(hclsyntax.Expression); native {
		return "", false
	}
	v, diags := expr.Value(nil)
	if diags.HasErrors() || v.Type() != cty.String || !ctyutil.Materialized(v) {
		return "", false
	}
	return v.AsString(), true
}

// Conform applies the optional attribute defaults to v and converts it to the
// type, as Terraform does. It also returns kept, the converted value with
// each bool or number the conversion would only turn into a string kept as
// given, a collection holding one becoming a tuple or an object: the provider
// converts such a string back to its schema type, and rules compare a
// resource attribute against that type, as in encrypted == false or
// from_port == 22. When v does not convert, both are v with its defaults
// applied, with the conversion error: the root-module parser then reads the
// variable as unknown, as Terraform rejects the value, while tfeval's own
// copy of this conversion keeps the value as given.
func (c Constraint) Conform(v cty.Value) (converted, kept cty.Value, err error) {
	if c.Defaults != nil {
		v = c.Defaults.Apply(v)
	}
	converted, err = convert.Convert(v, c.Type)
	if err != nil {
		return v, v, err
	}
	kept, _ = keepGivenPrimitives(v, converted, c.Type)
	return converted, kept, nil
}

// keepGivenPrimitives returns converted with each string the conversion made
// from a bool or number of given replaced by that bool or number, and whether
// it replaced any. ty is the type converted was converted to, with the
// optional attributes of its objects, or cty.DynamicPseudoType when unknown.
// A list holding a replaced value becomes a tuple, and a map an object. A
// set is rebuilt from the elements of given (see keepGivenSetElements).
func keepGivenPrimitives(given, converted cty.Value, ty cty.Type) (cty.Value, bool) {
	if !materialized(given) || !materialized(converted) {
		return converted, false
	}
	gt, ct := given.Type(), converted.Type()
	switch {
	case ct == cty.String && (gt == cty.Bool || gt == cty.Number):
		return given, true
	case isSequence(gt) && (ct.IsListType() || ct.IsTupleType()):
		return keepGivenElements(given, converted, ty)
	case isSequence(gt) && ct.IsSetType():
		return keepGivenSetElements(given, converted, ty)
	case isMapping(gt) && isMapping(ct):
		return keepGivenAttributes(given, converted, ty)
	}
	return converted, false
}

// isSequence reports whether values of ty hold elements a conversion keeps in
// sequence: a list, a tuple or a set.
func isSequence(ty cty.Type) bool {
	return ty.IsListType() || ty.IsTupleType() || ty.IsSetType()
}

// isMapping reports whether values of ty hold elements by name: a map or an
// object.
func isMapping(ty cty.Type) bool {
	return ty.IsMapType() || ty.IsObjectType()
}

// keepGivenSetElements is keepGivenPrimitives for a set. A set orders its
// elements by value, so they cannot be paired with those of given by
// position: each distinct element of given is converted on its own to the
// element type of ty, which applies its optional attributes, then to the
// element type of converted where an any in ty makes them differ, and paired
// with that conversion. Identical elements of given, which the set holds once,
// are only looked for when given holds more elements than the set. The result
// is a set when its elements share one type, and a tuple, in the order of
// given, otherwise. When two different elements of given convert to the same
// element, such as 22 and "22", or an element does not convert on its own, the
// set is kept as converted.
func keepGivenSetElements(given, converted cty.Value, ty cty.Type) (cty.Value, bool) {
	givenElems := given.AsValueSlice()
	if len(givenElems) != converted.LengthInt() {
		givenElems = distinctElements(given)
		if len(givenElems) != converted.LengthInt() {
			return converted, false
		}
	}
	elemType := converted.Type().ElementType()
	constraintType := elemType
	if ty.IsSetType() {
		constraintType = ty.ElementType()
	}
	elems := make([]cty.Value, len(givenElems))
	changed, uniform := false, true
	for i, g := range givenElems {
		c, err := convert.Convert(g, constraintType)
		if err == nil && !c.Type().Equals(elemType) {
			c, err = convert.Convert(c, elemType)
		}
		if err != nil {
			return converted, false
		}
		var replaced bool
		elems[i], replaced = keepGivenPrimitives(g, c, constraintType)
		changed = changed || replaced
		uniform = uniform && elems[i].Type().Equals(elems[0].Type())
	}
	if !changed {
		return converted, false
	}
	if uniform {
		return cty.SetVal(elems), true
	}
	return cty.TupleVal(elems), true
}

// distinctElements returns the elements of v, without those identical to an
// earlier one, as a set holds them once. The elements are grouped by their
// syntax first, so only elements of one group are compared.
func distinctElements(v cty.Value) []cty.Value {
	var out []cty.Value
	seen := make(map[string][]cty.Value)
	for _, elem := range v.AsValueSlice() {
		key := elem.GoString()
		if !slices.ContainsFunc(seen[key], elem.RawEquals) {
			seen[key] = append(seen[key], elem)
			out = append(out, elem)
		}
	}
	return out
}

// materialized reports whether v is known, not null and not marked.
func materialized(v cty.Value) bool {
	return v.IsKnown() && !v.IsNull() && !v.IsMarked()
}

// keepGivenElements is keepGivenPrimitives for a sequence, pairing elements
// by position.
func keepGivenElements(given, converted cty.Value, ty cty.Type) (cty.Value, bool) {
	if given.LengthInt() != converted.LengthInt() {
		return converted, false
	}
	givenElems, elems := given.AsValueSlice(), converted.AsValueSlice()
	changed := false
	for i := range elems {
		var replaced bool
		elems[i], replaced = keepGivenPrimitives(givenElems[i], elems[i], sequenceElementType(ty, i))
		changed = changed || replaced
	}
	if !changed {
		return converted, false
	}
	return cty.TupleVal(elems), true
}

// sequenceElementType is the type of element i of a list or tuple of type ty.
func sequenceElementType(ty cty.Type, i int) cty.Type {
	switch {
	case ty.IsListType():
		return ty.ElementType()
	case ty.IsTupleType() && i < len(ty.TupleElementTypes()):
		return ty.TupleElementType(i)
	}
	return cty.DynamicPseudoType
}

// keepGivenAttributes is keepGivenPrimitives for a map or an object, pairing
// attributes by name. An attribute given lacks, such as an optional one, is
// kept as converted.
func keepGivenAttributes(given, converted cty.Value, ty cty.Type) (cty.Value, bool) {
	givenAttrs, attrs := given.AsValueMap(), converted.AsValueMap()
	changed := false
	for name, value := range attrs {
		g, ok := givenAttrs[name]
		if !ok {
			continue
		}
		var replaced bool
		attrs[name], replaced = keepGivenPrimitives(g, value, attributeType(ty, name))
		changed = changed || replaced
	}
	if !changed {
		return converted, false
	}
	return cty.ObjectVal(attrs), true
}

// attributeType is the type of attribute name of a map or object of type ty.
func attributeType(ty cty.Type, name string) cty.Type {
	switch {
	case ty.IsMapType():
		return ty.ElementType()
	case ty.IsObjectType() && ty.HasAttribute(name):
		return ty.AttributeType(name)
	}
	return cty.DynamicPseudoType
}
