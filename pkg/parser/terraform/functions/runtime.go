/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package functions

import (
	"github.com/zclconf/go-cty/cty"
	"github.com/zclconf/go-cty/cty/function"
)

// runtimeFuncs are Terraform functions whose result only exists when Terraform
// runs (time, randomness, a private key): they return an unknown string.
var runtimeFuncs = map[string]function.Function{
	"timestamp":     unknownStringFunc(nil, nil),
	"plantimestamp": unknownStringFunc(nil, nil),
	"uuid":          unknownStringFunc(nil, nil),
	"bcrypt": unknownStringFunc(
		[]function.Parameter{{Name: "str", Type: cty.String, AllowUnknown: true}},
		&function.Parameter{Name: "cost", Type: cty.Number, AllowUnknown: true},
	),
	"rsadecrypt": unknownStringFunc([]function.Parameter{
		{Name: "ciphertext", Type: cty.String, AllowUnknown: true},
		{Name: "privatekey", Type: cty.String, AllowUnknown: true},
	}, nil),
}

func unknownStringFunc(params []function.Parameter, varParam *function.Parameter) function.Function {
	return function.New(&function.Spec{
		Params:   params,
		VarParam: varParam,
		Type:     function.StaticReturnType(cty.String),
		Impl: func([]cty.Value, cty.Type) (cty.Value, error) {
			return cty.UnknownVal(cty.String), nil
		},
	})
}
