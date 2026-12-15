/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package unit

import "github.com/zclconf/go-cty/cty"

// The declarations of a unit are instances whose values have the attributes of
// the schemas of the pseudo types (package schema), with what both a plan and
// a configuration can say of them. A plan does not write the type of a
// variable nor whether it is nullable, nor the count and for_each of a module
// call but as expressions, so those are unknown when written: the
// configuration has the same, and only a configuration knows that a type is
// not written. An omitted description, version or default is null, and an
// omitted sensitive is false, as Terraform reads it. The caller sets the
// Origin of each.

// NewVariable is the declaration of variable name, declared through the module
// calls calls, with its default, as Terraform converts it to its type, its
// description and its type, unknown when written. The default of a sensitive
// variable is sensitive.
func NewVariable(calls []Step, name string, def cty.Value, description string, typ cty.Value, sensitive bool) *Instance {
	inst := &Instance{
		Addr: Addr{Module: calls, Mode: Variable, Type: "terraform.variable", Name: name},
		Value: cty.ObjectVal(map[string]cty.Value{
			"default": def, "description": optionalString(description), "type": typ,
			"sensitive": cty.BoolVal(sensitive), "nullable": cty.UnknownVal(cty.Bool),
		}),
	}
	if sensitive {
		inst.Sensitive = []cty.Path{cty.GetAttrPath("default")}
	}
	return inst
}

// NewOutput is the declaration of output name, declared through the module
// calls calls, with its value. The value of a sensitive output is sensitive.
func NewOutput(calls []Step, name string, value cty.Value, description string, sensitive bool) *Instance {
	inst := &Instance{
		Addr: Addr{Module: calls, Mode: Output, Type: "terraform.output", Name: name},
		Value: cty.ObjectVal(map[string]cty.Value{
			"value": value, "description": optionalString(description), "sensitive": cty.BoolVal(sensitive),
		}),
	}
	if sensitive {
		inst.Sensitive = []cty.Path{cty.GetAttrPath("value")}
	}
	return inst
}

// NewCall is the declaration of module call name, declared through the module
// calls calls, with its source and version, and whether it writes a count and
// a for_each.
func NewCall(calls []Step, name, source, version string, count, forEach bool) *Instance {
	n, each := cty.NullVal(cty.Number), cty.NullVal(cty.DynamicPseudoType)
	if count {
		n = cty.UnknownVal(cty.Number)
	}
	if forEach {
		each = cty.DynamicVal
	}
	return &Instance{
		Addr: Addr{Module: calls, Mode: Call, Type: "terraform.module", Name: name},
		Value: cty.ObjectVal(map[string]cty.Value{
			"source": cty.StringVal(source), "version": optionalString(version), "count": n, "for_each": each,
		}),
	}
}

// optionalString is s, or null when it is empty, as a plan omits it.
func optionalString(s string) cty.Value {
	if s == "" {
		return cty.NullVal(cty.String)
	}
	return cty.StringVal(s)
}
