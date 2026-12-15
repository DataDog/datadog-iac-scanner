/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package schemapath

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// wantCodes is the mark a fixture line ends with when it must get problems:
// "# want: <code> <code>…".
var wantCodes = regexp.MustCompile(`# want: (.+)$`)

// TestFormsFixtures checks each module under testdata/forms, with the
// library.rego of its directory as the shared library when there is one.
// Every line marked "# want: <code>…" must get problems of exactly those
// codes from the forms and payload checks, and from the reads the checker
// cannot follow (schema_path), and an unmarked line none.
func TestFormsFixtures(t *testing.T) {
	paths, err := filepath.Glob(filepath.Join("testdata", "forms", "*", "*.rego"))
	require.NoError(t, err)
	require.NotEmpty(t, paths)
	for _, path := range paths {
		t.Run(filepath.ToSlash(path), func(t *testing.T) {
			module, raw := parseFixture(t, path)
			var library *ast.Module
			if lib := filepath.Join(filepath.Dir(path), "library.rego"); lib != path {
				if _, err := os.Stat(lib); err == nil {
					library, _ = parseFixture(t, lib)
				}
			}
			var want []string
			for i, line := range strings.Split(raw, "\n") {
				if m := wantCodes.FindStringSubmatch(line); m != nil {
					for _, code := range strings.Fields(m[1]) {
						want = append(want, fmt.Sprintf("%d %s", i+1, code))
					}
				}
			}
			var got []string
			seen := map[string]bool{}
			for _, p := range append(Forms(module, library), Check(module, library)...) {
				code := p.Code
				switch {
				case code == "" && !p.Unresolved:
					continue // a path the schema lacks: TestCheckFixtures
				case code == "":
					code = "schema_path"
				}
				t.Logf("%d: %s", p.Location.Row, p)
				if k := fmt.Sprintf("%d %s", p.Location.Row, code); !seen[k] {
					seen[k] = true
					got = append(got, k)
				}
			}
			assert.ElementsMatch(t, want, got, "problems as <line> <code>")
		})
	}
}

func parseFixture(t *testing.T, path string) (*ast.Module, string) {
	t.Helper()
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	module, err := ast.ParseModuleWithOpts(path, string(raw), ast.ParserOptions{RegoVersion: ast.RegoV1})
	require.NoError(t, err)
	return module, string(raw)
}
