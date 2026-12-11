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
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	jsonParser "github.com/DataDog/datadog-iac-scanner/pkg/parser/json"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/tfeval"
	scanUtils "github.com/DataDog/datadog-iac-scanner/pkg/utils"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
	"github.com/google/uuid"
	"github.com/open-policy-agent/opa/v1/rego"
	"github.com/stretchr/testify/require"
)

// The scoped value helpers read each state of a configuration the same way
// whether it is written as HCL, as .tf.json or as the plan Terraform makes of
// the HCL. testdata/helper_truth/<state>/{hcl,json,plan} hold one fixture per
// format the state can be in; the helpers' own answers are asserted by
// testdata/scoped_libraries/scoped_test.rego.
//
// The subject is aws_instance.s (aws_subnet.s for a provider default): its
// argument ebs_optimized (map_public_ip_on_launch) and block metadata_options.
// "undefined" is a helper that yields nothing, which `not` reads as false.

const helperTruthProbe = `package truth

import rego.v1

import data.datadog.scoped as dd

subject := r if {
	some t in ["aws_instance", "aws_subnet"]
	some r in input.resources[t]
	endswith(r.id, ".s")
}

attr := ["map_public_ip_on_launch"] if startswith(subject.id, "aws_subnet.")
else := ["ebs_optimized"]

block := ["metadata_options"]

row["is_absent"] := "true" if dd.is_absent(subject, attr)
else := "undefined"

row["attr_or_default"] := json.marshal(v) if v := dd.attr_or_default(subject, attr, "FALLBACK")
else := "undefined"

row["has_unknown"] := "true" if dd.has_unknown(subject, "attrs", attr)
else := "undefined"

row["has_unknown_under(block)"] := "true" if dd.has_unknown_under(subject, "attrs", block)
else := "undefined"

row["is_block_absent"] := "true" if dd.is_block_absent(subject, block)
else := "undefined"

row["blocks"] := json.marshal(count(dd.blocks(subject, block)))

`

func TestScopedHelperTruthFormatParity(t *testing.T) {
	root := filepath.Join("testdata", "helper_truth")
	states, err := os.ReadDir(root)
	require.NoError(t, err)
	for _, st := range states {
		if !st.IsDir() {
			continue
		}
		t.Run(st.Name(), func(t *testing.T) {
			var want string
			for _, format := range []string{"hcl", "json", "plan"} {
				dir := filepath.Join(root, st.Name(), format)
				if _, err := os.Stat(dir); err != nil {
					continue // the format cannot hold this state
				}
				got := helperTruthRow(t, dir, format)
				if want == "" {
					want = got
					continue
				}
				require.Equal(t, want, got, "%s: %s reads the helpers differently", st.Name(), format)
			}
			require.NotEmpty(t, want)
		})
	}
}

// helperTruthRow evaluates the probe on the unit holding the subject in dir.
func helperTruthRow(t *testing.T, dir, format string) string {
	t.Helper()
	abs, err := filepath.Abs(dir)
	require.NoError(t, err)
	files := helperTruthFiles(t, abs, format)
	plan, err := NewOrchestrator().PrepareEval(context.Background(), &engine.PlatformEvalRequest{
		Files: files, Platforms: []string{"Terraform"}, RepoPath: abs, FS: vfs.DiskFS{}, NeedsScoped: true,
	})
	require.NoError(t, err)
	var payload map[string]any
	require.NoError(t, plan.ProduceScopedUnits(context.Background(), func(u *engine.ScopedUnit) error {
		for _, ty := range []string{"aws_instance", "aws_subnet"} {
			for _, r := range u.Resources[ty] {
				if strings.HasSuffix(r.ID, ".s") {
					payload = engine.ScopedUnitPayload(u)
				}
			}
		}
		return nil
	}))
	require.NotNil(t, payload, "no unit holds the subject in %s", dir)
	// round-trip through JSON: the rule input is plain data
	b, err := json.Marshal(payload)
	require.NoError(t, err)
	var input map[string]any
	require.NoError(t, json.Unmarshal(b, &input))
	rs, err := rego.New(
		rego.Query("data.truth.row"),
		rego.Module("scoped.rego", engine.DDScopedLibraryCode),
		rego.Module("truth.rego", helperTruthProbe),
		rego.Input(input),
	).Eval(context.Background())
	require.NoError(t, err)
	require.Len(t, rs, 1)
	row, _ := rs[0].Expressions[0].Value.(map[string]any)
	keys := make([]string, 0, len(row))
	for k := range row {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%v", k, row[k]))
	}
	return strings.Join(parts, " ")
}

func helperTruthFiles(t *testing.T, dir, format string) model.FileMetadatas {
	t.Helper()
	var out model.FileMetadatas
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		switch {
		case format == "plan" && strings.HasSuffix(path, ".json"):
			content, rerr := os.ReadFile(path)
			require.NoError(t, rerr)
			parser := &jsonParser.Parser{}
			docs, ok := parser.ParseUnannotated(content, path)
			require.True(t, ok)
			lineDocs, ok := parser.ParseLineInfo(content, path)
			require.True(t, ok)
			out = append(out, &model.FileMetadata{
				ID: uuid.NewString(), ScanID: "test", Document: docs[0], LineInfoDocument: lineDocs[0],
				OriginalData: string(content), Kind: model.KindTerraformPlan, FilePath: path,
				LinesOriginalData: scanUtils.SplitLines(string(content)),
			})
		case format != "plan" && (strings.HasSuffix(path, ".tf") || strings.HasSuffix(path, ".tf.json")):
			out = append(out, parseTerraform(t, path)...)
		}
		return nil
	})
	require.NoError(t, err)
	return out
}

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
