/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package functions

import (
	"github.com/hashicorp/hcl/v2/ext/customdecode"
	"github.com/hashicorp/hcl/v2/ext/tryfunc"
	"github.com/zclconf/go-cty/cty"
	"github.com/zclconf/go-cty/cty/function"
)

// TryFunc and CanFunc are hcl's try and can, but an unknown answer keeps the
// marks of the values it was decided from: hcl answers an unknown value with
// none, so the answer would lose the references a scanner tracer follows.
// With no marks, they answer as hcl's do.
var (
	TryFunc = keepMarks(tryfunc.TryFunc)
	CanFunc = keepMarks(tryfunc.CanFunc)
)

func keepMarks(f function.Function) function.Function {
	return function.New(&function.Spec{
		Description: f.Description(),
		Params:      f.Params(),
		VarParam:    f.VarParam(),
		Type:        f.ReturnTypeForValues,
		Impl: func(args []cty.Value, _ cty.Type) (cty.Value, error) {
			v, err := f.Call(args)
			if err != nil || v.IsWhollyKnown() {
				return v, err
			}
			return v.WithMarks(closureMarks(args)), nil
		},
	})
}

// closureMarks is the union of the marks in the values of args, the
// expressions try and can evaluate: an unknown answer may be any of them.
func closureMarks(args []cty.Value) cty.ValueMarks {
	marks := cty.ValueMarks{}
	for _, arg := range args {
		v, _ := customdecode.ExpressionClosureFromVal(arg).Value()
		if v == cty.NilVal {
			continue
		}
		_, pvm := v.UnmarkDeepWithPaths()
		for _, m := range pvm {
			for mark := range m.Marks {
				marks[mark] = struct{}{}
			}
		}
	}
	return marks
}
