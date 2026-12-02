/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package functions

import (
	"testing"

	"github.com/zclconf/go-cty/cty"
)

func TestRuntimeFunctionsReturnUnknownStrings(t *testing.T) {
	for name, args := range map[string][]cty.Value{
		"timestamp":     nil,
		"plantimestamp": nil,
		"uuid":          nil,
		"bcrypt":        {cty.StringVal("secret")},
		"rsadecrypt":    {cty.StringVal("ciphertext"), cty.StringVal("key")},
	} {
		fn, ok := TerraformFuncs[name]
		if !ok {
			t.Fatalf("%s is not registered", name)
		}
		got, err := fn.Call(args)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got.IsKnown() || !got.Type().Equals(cty.String) {
			t.Fatalf("%s = %#v, want an unknown string", name, got)
		}
	}
	if _, err := TerraformFuncs["bcrypt"].Call([]cty.Value{cty.StringVal("s"), cty.NumberIntVal(10)}); err != nil {
		t.Fatalf("bcrypt with a cost: %v", err)
	}
	if _, err := TerraformFuncs["uuid"].Call([]cty.Value{cty.StringVal("extra")}); err == nil {
		t.Fatal("uuid accepts no argument, as in Terraform")
	}
	if _, err := TerraformFuncs["rsadecrypt"].Call([]cty.Value{cty.StringVal("only one")}); err == nil {
		t.Fatal("rsadecrypt needs two arguments, as in Terraform")
	}
}
