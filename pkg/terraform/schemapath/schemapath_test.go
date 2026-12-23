/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package schemapath

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestCheckFixtures checks each module under testdata. A line marked
// "# want: schema-path" must get exactly one problem, and an unmarked line
// none, so a fixture without marks must pass.
// schemaPaths returns the paths Analyze finds in module.
func schemaPaths(module, library *ast.Module) []Problem {
	p, _ := Analyze(module, library)
	return p
}

// analyzed returns the forms and then the paths Analyze finds in module.
func analyzed(module, library *ast.Module) []Problem {
	p, f := Analyze(module, library)
	return append(f, p...)
}

func TestCheckFixtures(t *testing.T) {
	paths, err := filepath.Glob(filepath.Join("testdata", "*.rego"))
	require.NoError(t, err)
	require.NotEmpty(t, paths)
	want := regexp.MustCompile(`# want: schema-path\r?$`)
	for _, path := range paths {
		t.Run(filepath.Base(path), func(t *testing.T) {
			raw, err := os.ReadFile(path)
			require.NoError(t, err)
			module, err := ast.ParseModule(path, string(raw))
			require.NoError(t, err)
			var wanted []int
			for i, line := range strings.Split(string(raw), "\n") {
				if want.MatchString(line) {
					wanted = append(wanted, i+1)
				}
			}
			var got []int
			for _, p := range schemaPaths(module, nil) {
				if p.Code == codeUnknown {
					continue // a builtin out of the allowlist: TestFormsFixtures
				}
				got = append(got, p.Location.Row)
				t.Logf("%d: %s", p.Location.Row, p)
			}
			assert.ElementsMatch(t, wanted, got, "lines with a problem")
		})
	}
}

// TestCheckLibrary checks rules with the shared library they import as
// data.datadog.policy: its functions' reads of a parameter are checked at
// each call site, with the resource the rule passes, and its constants are
// read as the module's are. Alone, the library has only the reads that do
// not depend on a parameter.
func TestCheckLibrary(t *testing.T) {
	for _, row := range []struct {
		name, library, body string
		// want and alone are the problems of the rule, and of the library
		// validated alone.
		want, alone int
	}{
		{"a function's read of a parameter, at the call", `owned(r) if dd.value(r, "attrs", ["acll"]) == "x"`,
			`some b in input.resources.aws_s3_bucket
	dd_policy.owned(b)`, 1, 0},
		{"a function's read through another function", `owned(r) if _acl(r) == "x"

_acl(r) := dd.value(r, "attrs", ["acll"])`, `some b in input.resources.aws_s3_bucket
	dd_policy.owned(b)`, 1, 0},
		{"a constant object of the library indexed by type", `paths := {"aws_s3_bucket": ["acll"]}`,
			`some resources in input.resources
	some r in resources
	dd.value(r, "attrs", dd_policy.paths[r.type])`, 1, 0},
		{"each element of a constant object of the library indexed by type, for the type its key names", `names := {"aws_s3_bucket": ["acll", "acl"], "aws_instance": ["private_ip"]}`,
			`some t in {"aws_s3_bucket", "aws_instance"}
	some r in input.resources[t]
	some name in dd_policy.names[r.type]
	dd.value(r, "attrs", [name])`, 1, 0},
		{"a valid read through the library", `owned(r) if dd.value(r, "attrs", ["acl"]) == "x"`,
			`some b in input.resources.aws_s3_bucket
	dd_policy.owned(b)`, 0, 0},
		{"a read of the library that needs no caller", `bad contains r.id if {
	some r in input.resources.aws_s3_bucket
	dd.value(r, "attrs", ["acll"])
}`, `some b in input.resources.aws_s3_bucket`, 0, 1},
	} {
		library, err := ast.ParseModule("library.rego", "package datadog.policy\n\nimport data.datadog.scoped as dd\n\n"+row.library+"\n")
		require.NoError(t, err, row.name)
		module, err := ast.ParseModule("rule.rego", "package datadog\n\nimport data.datadog.policy as dd_policy\n"+
			"import data.datadog.scoped as dd\n\nresults contains 1 if {\n\t"+row.body+"\n}\n")
		require.NoError(t, err, row.name)
		assert.Len(t, schemaPaths(module, library), row.want, row.name)
		assert.Len(t, schemaPaths(library, nil), row.alone, row.name+": the library alone")
	}
}
