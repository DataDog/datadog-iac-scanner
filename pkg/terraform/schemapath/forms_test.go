/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package schemapath

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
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

// The forms check accepts a certain operand of not, a comparison or a
// builtin because OPA evaluates the operands of a call, a comparison or a
// membership before the expression, so the expression is undefined when an
// operand is, and not of it is false: OPA lifts them. It does not lift a ref
// compared with == under not, which the check rejects when the ref may be
// undefined, the operand of not when it is a call itself,
// nor a comprehension, which is empty over an undefined domain; and every
// over an undefined domain is false. f(input.u) is undefined here.
func TestOPALiftsOperands(t *testing.T) {
	const module = `package t

f(x) := x if x.ok

s := {"a"}

inline_x if not f(input.u) in s

inline_lower if not lower(f(input.u)) in s

inline_set if not "a" in f(input.u)

cmp_eq if not f(input.u) == "a"

raw_x if not input.u.v in s

raw_sw if not startswith(input.u.v, "a")

raw_set if not "a" in input.u.v

cnt if not count(f(input.u)) > 0

neg_fn if not f(input.u)

raw_eq if not input.u.v == "a"

raw_neq if not input.u.v != "a"

cmp_comp if not "a" in {x | some x in f(input.u)}

every_undef if {
	every x in f(input.u) {
		x == 1
	}
}
`
	for _, tc := range []struct {
		name    string
		defined bool
	}{
		// a call or a ref that is an operand of a call or a membership
		{"inline_x", false}, {"inline_lower", false}, {"inline_set", false}, {"cmp_eq", false},
		{"raw_x", false}, {"raw_sw", false}, {"raw_set", false}, {"cnt", false}, {"raw_neq", false},
		// what is not lifted
		{"neg_fn", true}, {"raw_eq", true}, {"cmp_comp", true},
		// every over an undefined domain
		{"every_undef", false},
	} {
		rs, err := rego.New(rego.Query("data.t."+tc.name), rego.Module("t.rego", module),
			rego.Input(map[string]any{"u": map[string]any{"ok": false}})).Eval(context.Background())
		require.NoError(t, err, tc.name)
		assert.Equal(t, tc.defined, len(rs) > 0, tc.name)
	}
}
