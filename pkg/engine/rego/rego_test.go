/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package rego

import (
	"context"
	"testing"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/tester"
)

// TestRegoTables runs the table tests of the libraries in this directory: each
// *_test.rego file next to scoped.rego and output.rego. Every test must pass,
// and at least one must run. They run as opa test runs them, and with the
// stage CallBuiltins, as a scan compiles a results rule.
func TestRegoTables(t *testing.T) {
	for name, stages := range map[string]func(*ast.Compiler) *ast.Compiler{
		"CallBuiltins": func(c *ast.Compiler) *ast.Compiler { return c.WithStageAfter("ResolveRefs", CallBuiltins) },
	} {
		t.Run(name, func(t *testing.T) {
			mods, store, err := tester.Load([]string{"."}, nil)
			if err != nil {
				t.Fatal(err)
			}
			compiler := stages(ast.NewCompiler().WithCapabilities(ast.CapabilitiesForThisVersion()))
			ch, err := tester.NewRunner().SetStore(store).SetCompiler(compiler).Run(context.Background(), mods)
			if err != nil {
				t.Fatal(err)
			}
			n := 0
			for r := range ch {
				n++
				if r.Error != nil {
					t.Errorf("%s.%s: %v", r.Package, r.Name, r.Error)
				} else if r.Fail {
					t.Errorf("%s.%s failed at %v", r.Package, r.Name, r.FailedAt)
				}
			}
			if n == 0 {
				t.Fatal("no Rego table test ran")
			}
		})
	}
}
