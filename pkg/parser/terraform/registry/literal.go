/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package registry

import (
	"strconv"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
)

// BlockLiterals returns the top-level arguments of body set to a literal scalar (a string, number
// or bool written without references or function calls), as Literal writes them, and the others as
// NonLiteral. Nil when it sets none.
func BlockLiterals(body *hclsyntax.Body) map[string]string {
	attributes := make(hcl.Attributes, len(body.Attributes))
	for name, attr := range body.Attributes {
		attributes[name] = attr.AsHCLAttribute()
	}
	return AttributeLiterals(attributes)
}

// NonLiteral stands, among a block's literals, for an argument set to anything but a literal
// scalar: it agrees with no plan value, and an override block setting it replaces the primary
// block's literal (see effectiveLiterals).
const NonLiteral = "?"

// AttributeLiterals is BlockLiterals for the arguments of any body, a Terraform JSON one included.
// An argument set to anything else is recorded as NonLiteral.
func AttributeLiterals(attributes hcl.Attributes) map[string]string {
	var out map[string]string
	for name, attr := range attributes {
		literal := NonLiteral
		if len(attr.Expr.Variables()) == 0 {
			if value, diags := attr.Expr.Value(nil); !diags.HasErrors() {
				if written, ok := Literal(value); ok {
					literal = written
				}
			}
		}
		if out == nil {
			out = make(map[string]string)
		}
		out[name] = literal
	}
	return out
}

// Literal writes a known scalar so that HCL and plan JSON values compare: "s:" and the string,
// "n:" and the number, "b:" and the bool.
func Literal(value cty.Value) (string, bool) {
	if !value.IsWhollyKnown() || value.IsNull() {
		return "", false
	}
	switch value.Type() {
	case cty.String:
		return "s:" + value.AsString(), true
	case cty.Number:
		return "n:" + value.AsBigFloat().Text('f', -1), true
	case cty.Bool:
		return "b:" + strconv.FormatBool(value.True()), true
	default:
		return "", false
	}
}

// JSONLiteral is Literal for a scalar decoded from plan JSON.
func JSONLiteral(value interface{}) (string, bool) {
	switch v := value.(type) {
	case string:
		return "s:" + v, true
	case float64:
		return "n:" + strconv.FormatFloat(v, 'f', -1, 64), true
	case bool:
		return "b:" + strconv.FormatBool(v), true
	default:
		return "", false
	}
}
