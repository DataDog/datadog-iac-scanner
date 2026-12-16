package scan

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Each Regal bug rule of enabledRegalBugRules fires on a rule, on its line and nowhere
// else. The rules are written here, not under testdata/regal, as no formatted or linted
// Rego file can hold them.
func TestRegalBugRules(t *testing.T) {
	const policy = `package datadog

DatadogPolicy contains result if {
	some doc in input.document
	result := {"documentId": doc.id, "resourceType": "aws_s3_bucket", "resourceName": "n", "searchKey": "s"}
}
`
	// line is the line of body, after policy, the rule fires on.
	for _, tc := range []struct {
		code, body string
		line       int
	}{
		{"bugs/duplicate-rule", "f(x) := x + 1\n\nf(x) := x + 1\n", 8},
		{"bugs/impossible-not", "limits contains 1\n\nbounded if {\n\tnot limits\n}\n", 11},
		{"bugs/rule-shadows-builtin", "count := 1\n", 8},
		{"bugs/var-shadows-builtin", "nonempty(x) if {\n\tcount := 1\n\tx > count\n}\n", 9},
		{"bugs/zero-arity-function", "zero() := 1\n", 8},
	} {
		t.Run(tc.code, func(t *testing.T) {
			errs, err := lintWithRegal(context.Background(), policy+"\n"+tc.body)
			require.NoError(t, err)
			got := make([]string, 0, len(errs))
			for _, e := range errs {
				got = append(got, fmt.Sprintf("%d %s", e.StartLine, e.Code))
			}
			assert.Equal(t, []string{fmt.Sprintf("%d %s", tc.line, tc.code)}, got)
		})
	}
}
