// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.

package engine

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/format"
	"github.com/open-policy-agent/opa/v1/tester"
	"github.com/stretchr/testify/require"
)

// TestScopedLibraryRegoTests runs the Rego tests of the scoped libraries
// (testdata/scoped_libraries/*_test.rego) against the libraries the scanner
// embeds, their only source.
func TestScopedLibraryRegoTests(t *testing.T) {
	modules := map[string]*ast.Module{}
	for name, code := range BuiltinScopedLibrarySources() {
		mod, err := ast.ParseModuleWithOpts(name+".rego", code, ast.ParserOptions{RegoVersion: ast.RegoV1})
		require.NoError(t, err)
		modules[name+".rego"] = mod
	}
	files, err := filepath.Glob(filepath.Join("testdata", "scoped_libraries", "*_test.rego"))
	require.NoError(t, err)
	require.NotEmpty(t, files)
	for _, f := range files {
		raw, err := os.ReadFile(f)
		require.NoError(t, err)
		mod, err := ast.ParseModuleWithOpts(f, string(raw), ast.ParserOptions{RegoVersion: ast.RegoV1})
		require.NoError(t, err)
		modules[f] = mod
	}
	// OPA's default of 5s per test is too short under -race for the
	// CloudWatch tests, which evaluate the policy library many times; speed is
	// checked by the rules repository's perf job, not here.
	ch, err := tester.NewRunner().SetModules(modules).SetTimeout(time.Minute).RunTests(context.Background(), nil)
	require.NoError(t, err)
	passed := 0
	var failed []string
	for r := range ch {
		switch {
		case r.Error != nil:
			failed = append(failed, r.Package+"."+r.Name+": "+r.Error.Error())
		case r.Fail:
			failed = append(failed, r.Package+"."+r.Name)
		default:
			passed++
		}
	}
	require.Empty(t, failed, "failing library tests:\n%s", strings.Join(failed, "\n"))
	t.Logf("%d library tests passed", passed)
}

// TestScopedLibrariesAreFormatted checks that the embedded libraries are as
// `opa fmt` writes them: the rules repo lints them, exported, with Regal.
func TestScopedLibrariesAreFormatted(t *testing.T) {
	for name, code := range map[string]string{
		"output.rego": DDOutputLibraryCode,
		"scoped.rego": DDScopedLibraryCode,
		"policy.rego": DDPolicyLibraryCode,
	} {
		formatted, err := format.SourceWithOpts(name, []byte(code), format.Opts{RegoVersion: ast.RegoV1})
		require.NoError(t, err, name)
		require.Equal(t, string(formatted), code, "%s is not formatted as opa fmt writes it", name)
	}
}
