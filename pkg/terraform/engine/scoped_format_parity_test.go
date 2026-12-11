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
	"github.com/stretchr/testify/require"
)

// TestScopedConditionalDefaults_FormatParity: a conditional provider default
// (the facts table) reads the same in HCL and in .tf.json. The Plan leg is the
// oracle's corpus (TestScopedDifferential_TerraformOracle), which plans the
// same resources with the real provider.
func TestScopedConditionalDefaults_FormatParity(t *testing.T) {
	const resType = "aws_elasticache_replication_group"
	const hcl = `
resource "aws_elasticache_replication_group" "redis" {
  replication_group_id = "redis"
  description          = "d"
}

resource "aws_elasticache_replication_group" "valkey" {
  replication_group_id = "valkey"
  description          = "d"
  engine               = "valkey"
}
`
	const tfJSON = `{"resource": {"aws_elasticache_replication_group": {
  "redis":  {"replication_group_id": "redis", "description": "d"},
  "valkey": {"replication_group_id": "valkey", "description": "d", "engine": "valkey"}
}}}`
	// engine defaults to redis when no global group is set; at-rest encryption
	// follows the engine.
	const want = `aws_elasticache_replication_group.redis at_rest_encryption_enabled = "false"
aws_elasticache_replication_group.redis engine = "redis"
aws_elasticache_replication_group.valkey at_rest_encryption_enabled = "true"
aws_elasticache_replication_group.valkey engine = "valkey"
`
	spec := tfeval.AllProviderFacts()[resType]
	require.NotEmpty(t, spec.ConditionalDefaults)
	for format, content := range map[string]struct{ name, body string }{
		"hcl":  {"main.tf", hcl},
		"json": {"main.tf.json", tfJSON},
	} {
		dir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(dir, content.name), []byte(content.body), 0o600))
		require.Equal(t, want, conditionalDefaultValues(t, dir, format, resType, spec), format)
	}
}

func configFiles(t *testing.T, dir, format string) model.FileMetadatas {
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

// conditionalDefaultValues lists, for each resource of resType in dir, the
// value at each conditionally defaulted path of spec, one line each.
func conditionalDefaultValues(t *testing.T, dir, format, resType string, spec tfeval.ProviderFactSpec) string {
	t.Helper()
	abs, err := filepath.Abs(dir)
	require.NoError(t, err)
	plan, err := NewOrchestrator().PrepareEval(context.Background(), &engine.PlatformEvalRequest{
		Files: configFiles(t, abs, format), Platforms: []string{"Terraform"}, RepoPath: abs, FS: vfs.DiskFS{}, NeedsScoped: true,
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
