// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.

package tfengine

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/engine"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/tfeval"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
	"github.com/stretchr/testify/require"
)

// TestScopedConditionalDefaults_FormatParity: the conditional defaults of the
// facts table read the same in HCL, .tf.json and the Plan Terraform makes of
// the HCL. testdata/conditional_defaults/<type>/{hcl,json,plan} hold one
// configuration each, and testdata/conditional_defaults/<type>/want the value
// of each conditionally defaulted path of each resource of <type>, "absent"
// where no default applies.
func TestScopedConditionalDefaults_FormatParity(t *testing.T) {
	root := filepath.Join("testdata", "conditional_defaults")
	dirs, err := os.ReadDir(root)
	require.NoError(t, err)
	facts := tfeval.AllProviderFacts()
	for _, d := range dirs {
		resType := d.Name()
		spec, ok := facts[resType]
		require.True(t, ok, "%s has no provider facts", resType)
		require.NotEmpty(t, spec.ConditionalDefaults, "%s has no conditional defaults", resType)
		t.Run(resType, func(t *testing.T) {
			want, err := os.ReadFile(filepath.Join(root, resType, "want"))
			require.NoError(t, err)
			for _, format := range []string{"hcl", "json", "plan"} {
				got := conditionalDefaultValues(t, filepath.Join(root, resType, format), format, resType, spec)
				// A Windows checkout may write the golden file with CRLF line ends.
				require.Equal(t, strings.ReplaceAll(string(want), "\r\n", "\n"), got, "%s %s", resType, format)
			}
		})
	}
}

// conditionalDefaultValues lists, for each resource of resType in dir, the
// value at each conditionally defaulted path of spec, one line each.
func conditionalDefaultValues(t *testing.T, dir, format, resType string, spec tfeval.ProviderFactSpec) string {
	t.Helper()
	abs, err := filepath.Abs(dir)
	require.NoError(t, err)
	plan, err := NewOrchestrator().PrepareEval(context.Background(), &engine.PlatformEvalRequest{
		Files: helperTruthFiles(t, abs, format), Platforms: []string{"Terraform"}, RepoPath: abs, FS: vfs.DiskFS{}, NeedsScoped: true,
	})
	require.NoError(t, err)
	paths := map[string]bool{}
	for _, cd := range spec.ConditionalDefaults {
		paths[cd.Path] = true
	}
	var lines []string
	require.NoError(t, plan.ProduceScopedUnits(context.Background(), func(u *engine.ScopedUnit) error {
		for _, r := range u.Resources[resType] {
			for path := range paths {
				for _, v := range valuesAtDottedPath(r.Attrs, strings.Split(path, "."), "") {
					lines = append(lines, r.ID+" "+v)
				}
			}
		}
		return nil
	}))
	sort.Strings(lines)
	return strings.Join(lines, "\n") + "\n"
}

// valuesAtDottedPath renders the value at segs in each element of the blocks
// on the way, as "<path with indices> = <JSON value>", or "absent".
func valuesAtDottedPath(attrs map[string]any, segs []string, prefix string) []string {
	val, present := attrs[segs[0]]
	name := prefix + segs[0]
	if len(segs) == 1 {
		if !present {
			return []string{name + " = absent"}
		}
		b, _ := json.Marshal(val)
		return []string{name + " = " + string(b)}
	}
	var out []string
	switch child := val.(type) {
	case map[string]any:
		out = append(out, valuesAtDottedPath(child, segs[1:], name+".")...)
	case []any:
		for i, elem := range child {
			if m, ok := elem.(map[string]any); ok {
				out = append(out, valuesAtDottedPath(m, segs[1:], fmt.Sprintf("%s[%d].", name, i))...)
			}
		}
	}
	return out
}
