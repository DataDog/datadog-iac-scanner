/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package vartype

import (
	"fmt"
	"testing"
	"time"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	hcljson "github.com/hashicorp/hcl/v2/json"
	"github.com/stretchr/testify/require"
	"github.com/zclconf/go-cty/cty"
)

func parseNative(t *testing.T, src string) hcl.Expression {
	t.Helper()
	expr, diags := hclsyntax.ParseExpression([]byte(src), "main.tf", hcl.InitialPos)
	require.False(t, diags.HasErrors(), diags.Error())
	return expr
}

func TestConformAppliesOptionalAttributeDefaults(t *testing.T) {
	constraint, ok := Parse(parseNative(t, `object({ enabled = optional(bool, false), name = optional(string) })`))
	require.True(t, ok)
	got, kept, err := constraint.Conform(cty.EmptyObjectVal)
	require.NoError(t, err)
	require.True(t, kept.RawEquals(got), "%#v", kept)
	require.True(t, got.RawEquals(cty.ObjectVal(map[string]cty.Value{
		"enabled": cty.False,
		"name":    cty.NullVal(cty.String),
	})), "%#v", got)
}

func TestConformConvertsToTheType(t *testing.T) {
	constraint, ok := Parse(parseNative(t, `number`))
	require.True(t, ok)
	got, kept, err := constraint.Conform(cty.StringVal("5"))
	require.NoError(t, err)
	require.True(t, got.RawEquals(cty.NumberIntVal(5)))
	require.True(t, kept.RawEquals(cty.NumberIntVal(5)))

	_, _, err = constraint.Conform(cty.StringVal("five"))
	require.Error(t, err)
}

// A bool or number the conversion would only turn into a string keeps its
// type; every other conversion applies.
func TestConformKeepsPrimitivesItWouldOnlyStringify(t *testing.T) {
	obj := func(attrs map[string]cty.Value) cty.Value { return cty.ObjectVal(attrs) }
	tests := []struct {
		name, constraint string
		given, want      cty.Value
	}{
		{
			name:       "string",
			constraint: `string`,
			given:      cty.NumberIntVal(22),
			want:       cty.NumberIntVal(22),
		},
		{
			name:       "mixed map(any)",
			constraint: `map(any)`,
			given:      obj(map[string]cty.Value{"encrypted": cty.False, "name": cty.StringVal("x"), "days": cty.Zero}),
			want:       obj(map[string]cty.Value{"encrypted": cty.False, "name": cty.StringVal("x"), "days": cty.Zero}),
		},
		{
			name:       "list(string) of numbers",
			constraint: `list(string)`,
			given:      cty.TupleVal([]cty.Value{cty.NumberIntVal(22), cty.StringVal("443")}),
			want:       cty.TupleVal([]cty.Value{cty.NumberIntVal(22), cty.StringVal("443")}),
		},
		{
			name:       "string attribute of an object in a list, with an optional default",
			constraint: `list(object({ encrypted = string, size = optional(number, 8) }))`,
			given:      cty.TupleVal([]cty.Value{obj(map[string]cty.Value{"encrypted": cty.False})}),
			want:       cty.TupleVal([]cty.Value{obj(map[string]cty.Value{"encrypted": cty.False, "size": cty.NumberIntVal(8)})}),
		},
		{
			name:       "strings still convert to numbers and bools",
			constraint: `object({ days = number, on = bool, name = string })`,
			given:      obj(map[string]cty.Value{"days": cty.StringVal("30"), "on": cty.StringVal("true"), "name": cty.StringVal("x")}),
			want:       obj(map[string]cty.Value{"days": cty.NumberIntVal(30), "on": cty.True, "name": cty.StringVal("x")}),
		},
		{
			name:       "nothing to keep leaves the converted type",
			constraint: `list(string)`,
			given:      cty.TupleVal([]cty.Value{cty.StringVal("a")}),
			want:       cty.ListVal([]cty.Value{cty.StringVal("a")}),
		},
		{
			name:       "set(string) of numbers",
			constraint: `set(string)`,
			given:      cty.TupleVal([]cty.Value{cty.NumberIntVal(443), cty.NumberIntVal(22)}),
			want:       cty.SetVal([]cty.Value{cty.NumberIntVal(22), cty.NumberIntVal(443)}),
		},
		{
			name:       "a set of mixed elements becomes a tuple in the given order",
			constraint: `set(string)`,
			given:      cty.TupleVal([]cty.Value{cty.StringVal("ssh"), cty.NumberIntVal(22)}),
			want:       cty.TupleVal([]cty.Value{cty.StringVal("ssh"), cty.NumberIntVal(22)}),
		},
		{
			name:       "a set whose elements convert to the same element keeps its conversion",
			constraint: `set(string)`,
			given:      cty.TupleVal([]cty.Value{cty.NumberIntVal(22), cty.StringVal("22")}),
			want:       cty.SetVal([]cty.Value{cty.StringVal("22")}),
		},
		{
			name:       "set of objects with numeric ports, in a set, with an optional default",
			constraint: `set(set(object({ from_port = string, cidr = optional(string, "0.0.0.0/0") })))`,
			given: cty.TupleVal([]cty.Value{cty.TupleVal([]cty.Value{
				obj(map[string]cty.Value{"from_port": cty.NumberIntVal(22)}),
				obj(map[string]cty.Value{"from_port": cty.NumberIntVal(3389)}),
			})}),
			want: cty.SetVal([]cty.Value{cty.SetVal([]cty.Value{
				obj(map[string]cty.Value{"from_port": cty.NumberIntVal(22), "cidr": cty.StringVal("0.0.0.0/0")}),
				obj(map[string]cty.Value{"from_port": cty.NumberIntVal(3389), "cidr": cty.StringVal("0.0.0.0/0")}),
			})}),
		},
		{
			name:       "set of objects omitting an optional attribute without a default",
			constraint: `set(object({ from_port = string, description = optional(string) }))`,
			given:      cty.TupleVal([]cty.Value{obj(map[string]cty.Value{"from_port": cty.NumberIntVal(22)})}),
			want: cty.SetVal([]cty.Value{
				obj(map[string]cty.Value{"from_port": cty.NumberIntVal(22), "description": cty.NullVal(cty.String)}),
			}),
		},
		{
			name:       "set of objects omitting an optional(any) attribute",
			constraint: `set(object({ from_port = string, extra = optional(any) }))`,
			given:      cty.TupleVal([]cty.Value{obj(map[string]cty.Value{"from_port": cty.NumberIntVal(22)})}),
			want: cty.SetVal([]cty.Value{
				obj(map[string]cty.Value{"from_port": cty.NumberIntVal(22), "extra": cty.NullVal(cty.DynamicPseudoType)}),
			}),
		},
		{
			name:       "set of objects omitting an optional attribute, with an any sibling",
			constraint: `set(object({ from_port = string, description = optional(string), extra = any }))`,
			given: cty.TupleVal([]cty.Value{
				obj(map[string]cty.Value{"from_port": cty.NumberIntVal(22), "extra": cty.StringVal("x")}),
			}),
			want: cty.SetVal([]cty.Value{obj(map[string]cty.Value{
				"from_port": cty.NumberIntVal(22), "description": cty.NullVal(cty.String), "extra": cty.StringVal("x"),
			})}),
		},
		{
			name:       "identical numbers in a set",
			constraint: `set(string)`,
			given:      cty.TupleVal([]cty.Value{cty.NumberIntVal(22), cty.NumberIntVal(22)}),
			want:       cty.SetVal([]cty.Value{cty.NumberIntVal(22)}),
		},
		{
			name:       "identical objects in a set",
			constraint: `set(object({ from_port = string, to_port = string }))`,
			given: cty.TupleVal([]cty.Value{
				obj(map[string]cty.Value{"from_port": cty.NumberIntVal(22), "to_port": cty.NumberIntVal(22)}),
				obj(map[string]cty.Value{"from_port": cty.NumberIntVal(22), "to_port": cty.NumberIntVal(22)}),
			}),
			want: cty.SetVal([]cty.Value{
				obj(map[string]cty.Value{"from_port": cty.NumberIntVal(22), "to_port": cty.NumberIntVal(22)}),
			}),
		},
		{
			name:       "a set of strings keeps its conversion",
			constraint: `set(string)`,
			given:      cty.TupleVal([]cty.Value{cty.StringVal("b"), cty.StringVal("a")}),
			want:       cty.SetVal([]cty.Value{cty.StringVal("a"), cty.StringVal("b")}),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			constraint, ok := Parse(parseNative(t, tt.constraint))
			require.True(t, ok)
			_, got, err := constraint.Conform(tt.given)
			require.NoError(t, err)
			require.True(t, tt.want.RawEquals(got), "got %#v, want %#v", got, tt.want)
		})
	}
}

// The converted value is Terraform's, whatever kept keeps.
func TestConformConvertsBoolsAndNumbersToStringsAsTerraform(t *testing.T) {
	constraint, ok := Parse(parseNative(t, `map(any)`))
	require.True(t, ok)
	given := cty.ObjectVal(map[string]cty.Value{"on": cty.True, "days": cty.Zero, "name": cty.StringVal("x")})
	converted, kept, err := constraint.Conform(given)
	require.NoError(t, err)
	require.True(t, converted.RawEquals(cty.MapVal(map[string]cty.Value{
		"on": cty.StringVal("true"), "days": cty.StringVal("0"), "name": cty.StringVal("x"),
	})), "%#v", converted)
	require.True(t, kept.RawEquals(given), "%#v", kept)

	constraint, ok = Parse(parseNative(t, `set(string)`))
	require.True(t, ok)
	converted, kept, err = constraint.Conform(cty.TupleVal([]cty.Value{cty.NumberIntVal(22)}))
	require.NoError(t, err)
	require.True(t, converted.RawEquals(cty.SetVal([]cty.Value{cty.StringVal("22")})), "%#v", converted)
	require.True(t, kept.RawEquals(cty.SetVal([]cty.Value{cty.NumberIntVal(22)})), "%#v", kept)
}

// Conforming a large set costs time linear in its size: pairing its
// elements must not compare each with every other.
func TestConformLargeSetsInLinearTime(t *testing.T) {
	constraint, ok := Parse(parseNative(t, `set(string)`))
	require.True(t, ok)
	const n = 10000
	for name, elem := range map[string]func(int) cty.Value{
		"distinct strings":       func(i int) cty.Value { return cty.StringVal(fmt.Sprintf("10.0.%d.%d/32", i/256, i%256)) },
		"distinct numbers":       func(i int) cty.Value { return cty.NumberIntVal(int64(i)) },
		"numbers with duplicate": func(i int) cty.Value { return cty.NumberIntVal(int64(min(i, n-2))) },
	} {
		t.Run(name, func(t *testing.T) {
			elems := make([]cty.Value, n)
			for i := range elems {
				elems[i] = elem(i)
			}
			start := time.Now()
			_, kept, err := constraint.Conform(cty.TupleVal(elems))
			elapsed := time.Since(start)
			require.NoError(t, err)
			require.Positive(t, kept.LengthInt())
			// A quadratic pairing takes about 20 s here; a linear one well
			// under a second, even under the race detector.
			require.Less(t, elapsed, 5*time.Second, "Conform of %d elements took %s", n, elapsed)
		})
	}
}

func TestParseReadsJSONStringConstraints(t *testing.T) {
	file, diags := hcljson.Parse([]byte(`{"type": "list(string)"}`), "main.tf.json")
	require.False(t, diags.HasErrors(), diags.Error())
	attrs, diags := file.Body.JustAttributes()
	require.False(t, diags.HasErrors(), diags.Error())
	constraint, ok := Parse(attrs["type"].Expr)
	require.True(t, ok)
	require.Equal(t, cty.List(cty.String), constraint.Type)
}

func TestParseRejectsInvalidConstraints(t *testing.T) {
	_, ok := Parse(parseNative(t, `nope`))
	require.False(t, ok)
	constraint, ok := Parse(parseNative(t, `"list(string)"`))
	require.False(t, ok, "a quoted native constraint is not a type")
	require.Equal(t, Any, constraint)

	file, diags := hcljson.Parse([]byte(`{"type": "list(("}`), "main.tf.json")
	require.False(t, diags.HasErrors(), diags.Error())
	attrs, _ := file.Body.JustAttributes()
	_, ok = Parse(attrs["type"].Expr)
	require.False(t, ok)
}
