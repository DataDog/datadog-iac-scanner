/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package engine

import (
	_ "embed"
	"sync"

	"github.com/open-policy-agent/opa/v1/ast"
)

// DDOutputLibraryCode is the built-in `data.datadog.output` Rego library
// (imported as `import data.datadog.output as dd_output` by scoped `results`
// rules). Embedding it in the engine ensures every scan mode (Datadog API,
// offline bundle, local `-q`, `test-rules`, `serve`, `custom`) provides
// `dd_output` without requiring a separate backend library endpoint.
//
//go:embed rego/output.rego
var DDOutputLibraryCode string

// DDScopedLibraryCode is the built-in `data.datadog.scoped` contract helper
// library embedded directly in the scanner alongside `data.datadog.output`.
// The helpers, their paths and the link rules are documented in
// docs/scoped-contract.md.
//
//go:embed rego/scoped.rego
var DDScopedLibraryCode string

// DDPolicyLibraryCode is the built-in `data.datadog.policy` shared cloud-policy
// Rego library (imported as `import data.datadog.policy as dd_policy`): IAM,
// KMS and S3 policy semantics, network exposure, TLS ciphers and taggable types
// shared by rules.
//
//go:embed rego/policy.rego
var DDPolicyLibraryCode string

// BuiltinScopedLibrarySources returns the raw Rego source for every built-in
// scoped contract module keyed by module name.
func BuiltinScopedLibrarySources() map[string]string {
	return map[string]string{
		"DatadogOutput": DDOutputLibraryCode,
		"DatadogScoped": DDScopedLibraryCode,
		"DatadogPolicy": DDPolicyLibraryCode,
	}
}

var (
	builtinScopedOnce    sync.Once
	builtinScopedModules map[string]*ast.Module
)

// BuiltinScopedModules returns the pre-parsed AST modules for every built-in
// scoped contract library (`data.datadog.output`, `data.datadog.scoped` and
// `data.datadog.policy`).
func BuiltinScopedModules() map[string]*ast.Module {
	builtinScopedOnce.Do(func() {
		sources := BuiltinScopedLibrarySources()
		builtinScopedModules = make(map[string]*ast.Module, len(sources))
		for name, code := range sources {
			mod, err := ast.ParseModuleWithOpts(name+".rego", code, ast.ParserOptions{RegoVersion: ast.RegoV1})
			if err != nil {
				panic(err)
			}
			builtinScopedModules[name] = mod
		}
	})
	return builtinScopedModules
}
