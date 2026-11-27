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
	kept, _ = keepGivenPrimitives(v, converted)
	return converted, kept, nil
}

// keepGivenPrimitives returns converted with each string the conversion made
// from a bool or number of given replaced by that bool or number, and whether
// it replaced any. A list holding a replaced value becomes a tuple, and a map
// an object. A set is kept as converted, as its elements cannot be paired
// with those of given.
func keepGivenPrimitives(given, converted cty.Value) (cty.Value, bool) {
	if !materialized(given) || !materialized(converted) {
		return converted, false
	}
	gt, ct := given.Type(), converted.Type()
	switch {
	case ct == cty.String:
		if gt == cty.Bool || gt == cty.Number {
			return given, true
		}
	case ct.IsListType() || ct.IsTupleType():
		if gt.IsListType() || gt.IsTupleType() || gt.IsSetType() {
			return keepGivenElements(given, converted)
		}
	case ct.IsMapType() || ct.IsObjectType():
		if gt.IsMapType() || gt.IsObjectType() {
			return keepGivenAttributes(given, converted)
		}
	}
	return converted, false
}

// materialized reports whether v is known, not null and not marked.
func materialized(v cty.Value) bool {
	return v.IsKnown() && !v.IsNull() && !v.IsMarked()
}

// keepGivenElements is keepGivenPrimitives for a sequence, pairing elements
// by position.
func keepGivenElements(given, converted cty.Value) (cty.Value, bool) {
	if given.LengthInt() != converted.LengthInt() {
		return converted, false
	}
	givenElems, elems := given.AsValueSlice(), converted.AsValueSlice()
	changed := false
	for i := range elems {
		var replaced bool
		elems[i], replaced = keepGivenPrimitives(givenElems[i], elems[i])
		changed = changed || replaced
	}
	if !changed {
		return converted, false
	}
	return cty.TupleVal(elems), true
}

// keepGivenAttributes is keepGivenPrimitives for a map or an object, pairing
// attributes by name. An attribute given lacks, such as an optional one, is
// kept as converted.
func keepGivenAttributes(given, converted cty.Value) (cty.Value, bool) {
	givenAttrs, attrs := given.AsValueMap(), converted.AsValueMap()
	changed := false
	for name, value := range attrs {
		g, ok := givenAttrs[name]
		if !ok {
			continue
		}
		var replaced bool
		attrs[name], replaced = keepGivenPrimitives(g, value)
		changed = changed || replaced
	}
	if !changed {
		return converted, false
	}
	return cty.ObjectVal(attrs), true
}
