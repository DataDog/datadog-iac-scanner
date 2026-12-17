/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package engine

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/config"
	"github.com/DataDog/datadog-iac-scanner/pkg/engine/provider"
	"github.com/DataDog/datadog-iac-scanner/pkg/featureflags"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	terraformParser "github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform"
	tfmodules "github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/modules"
	"github.com/DataDog/datadog-iac-scanner/pkg/scope"
	scanUtils "github.com/DataDog/datadog-iac-scanner/pkg/utils"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

const tgModuleBlockRule = `package datadog

DatadogPolicy contains result if {
	some name, i
	module := input.document[i].module[name]
	module.acl == "public-read"

	result := {
		"documentId": input.document[i].id,
		"resourceType": "module",
		"resourceName": name,
		"searchKey": sprintf("module[%s].acl", [name]),
	}
}
`

// tgScanUnit parses the unit and runs the module-block rule on its translation.
func tgScanUnit(t *testing.T, root, unit string) (*model.FileMetadata, []model.Vulnerability) {
	t.Helper()
	return tgScanUnitWith(t, root, unit, nil)
}

// tgScanUnitWith is tgScanUnit with a hook on the inspector before it runs.
func tgScanUnitWith(t *testing.T, root, unit string, setup func(*Inspector)) (*model.FileMetadata, []model.Vulnerability) {
	t.Helper()
	content, err := os.ReadFile(filepath.Clean(unit))
	require.NoError(t, err)
	ctx := tfmodules.WithLinkPlaceholderRoot(context.Background(), root)
	p := terraformParser.NewDefaultWithParams(vfs.DiskFS{}, model.SCIInfo{RepositoryDir: root})
	p.EnableTerragrunt()
	out, handled, err := p.ParseUnit(ctx, content, unit)
	require.NoError(t, err)
	require.True(t, handled)
	file := &model.FileMetadata{
		ID: uuid.NewString(), ScanID: "test",
		Document: out.Documents[0], LineInfoDocument: out.Documents[0],
		OriginalData: string(content), Kind: model.KindTerraform, FilePath: unit,
		LinesIgnore: out.IgnoreLines, LinesOriginalData: scanUtils.SplitLines(string(content)),
		TerragruntTranslation: out.TerragruntTranslation,
	}
	ins := newTestInspector(t, inspectorOpts{
		queries: []model.QueryMetadata{{
			Query: "module_rule", Content: tgModuleBlockRule, InputData: "{}", Platform: "terraform",
			Metadata: map[string]interface{}{"id": "module-acl"}, Aggregation: 1,
		}},
		repoPath:      root,
		vb:            DefaultVulnerabilityBuilder,
		flagEvaluator: featureflags.NewLocalEvaluator(),
	})
	if setup != nil {
		setup(ins)
	}
	vulns, err := ins.Inspect(ctx, "test", model.FileMetadatas{file}, []string{"terraform"})
	require.NoError(t, err)
	require.Empty(t, ins.GetFailedQueries())
	return file, vulns
}

func tgWrite(t *testing.T, root, rel, content string) string {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
	require.NoError(t, os.WriteFile(p, []byte(content), 0o600))
	return p
}

// A finding reported on a file the unit reads is suppressed by the comments of
// that file, not by those of the unit at the same line.
func TestTerragruntFindingOnTfvarsUsesTfvarsSuppression(t *testing.T) {
	const unitWithIgnore = "terraform {\n  # dd-iac-scan ignore-line\n  source = \"../modules/bucket\"\n}\n"
	const plainUnit = "terraform {\n  source = \"../modules/bucket\"\n}\n"
	for _, tc := range []struct {
		name, unit, tfvars string
		suppressed         bool
	}{
		{"unit ignore on the same line", unitWithIgnore, "# one\n# two\nacl = \"public-read\"\n", false},
		{"ignore in tfvars", plainUnit, "# one\n# dd-iac-scan ignore-line\nacl = \"public-read\"\n", true},
		{"disable in tfvars", plainUnit, "# dd-iac-scan disable=module-acl\n# two\nacl = \"public-read\"\n", true},
		{"reported", plainUnit, "# one\n# two\nacl = \"public-read\"\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, err := filepath.EvalSymlinks(t.TempDir())
			require.NoError(t, err)
			unit := tgWrite(t, root, "live/prod/terragrunt.hcl", tc.unit)
			tfvars := tgWrite(t, root, "live/prod/terraform.tfvars", tc.tfvars)
			file, vulns := tgScanUnit(t, root, unit)
			if tc.unit == unitWithIgnore {
				require.Contains(t, file.LinesIgnore, 3, "the unit ignores its line 3")
			}
			require.Len(t, vulns, 1)
			require.Equal(t, tfvars, vulns[0].FileName)
			require.Equal(t, 3, vulns[0].Line)
			require.Equal(t, tc.suppressed, vulns[0].IsSuppressed)
		})
	}
}

// A tfvars file that is a checkout link placeholder is read through its target,
// so the finding carries the target's line and snippet.
func TestTerragruntTfvarsLinkPlaceholder(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	unit := tgWrite(t, root, "live/prod/terragrunt.hcl", "terraform {\n  source = \"../modules/bucket\"\n}\n")
	tgWrite(t, root, "shared/prod.tfvars", "# one\n# two\nacl = \"public-read\"\n")
	tfvars := tgWrite(t, root, "live/prod/terraform.tfvars", "../../shared/prod.tfvars")

	_, vulns := tgScanUnit(t, root, unit)
	require.Len(t, vulns, 1)
	v := vulns[0]
	require.Equal(t, tfvars, v.FileName)
	require.Equal(t, 3, v.Line)
	require.NotNil(t, v.VulnLines)
	found := false
	for _, l := range *v.VulnLines {
		if l.Position == 3 {
			found = true
			require.Contains(t, l.Line, "public-read")
		}
	}
	require.True(t, found, "the snippet holds the target's line")
}

// A rule's path filters also match the file a unit's finding is reported on.
func TestTerragruntRulePathFiltersMatchTheReportedFile(t *testing.T) {
	const unit = "terraform {\n  source = \"../modules/bucket\"\n}\ninputs = {\n  acl = \"public-read\"\n}\n"
	for _, tc := range []struct {
		name   string
		tfvars string
		rc     config.IacRuleConfig
		want   string // file of the single remaining finding, "" for none
	}{
		{"ignore the tfvars", "acl = \"public-read\"\n", config.IacRuleConfig{IgnorePaths: []string{"**/terraform.tfvars"}}, ""},
		{"only the tfvars", "acl = \"public-read\"\n", config.IacRuleConfig{OnlyPaths: []string{"**/terraform.tfvars"}}, "terraform.tfvars"},
		{"unit finding, ignore the tfvars", "", config.IacRuleConfig{IgnorePaths: []string{"**/terraform.tfvars"}}, "terragrunt.hcl"},
		{"unit finding, ignore the unit", "", config.IacRuleConfig{IgnorePaths: []string{"**/terragrunt.hcl"}}, ""},
		{"unit finding, only the unit", "", config.IacRuleConfig{OnlyPaths: []string{"**/terragrunt.hcl"}}, "terragrunt.hcl"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, err := filepath.EvalSymlinks(t.TempDir())
			require.NoError(t, err)
			unitPath := tgWrite(t, root, "live/prod/terragrunt.hcl", unit)
			if tc.tfvars != "" {
				tgWrite(t, root, "live/prod/terraform.tfvars", tc.tfvars)
			}
			_, vulns := tgScanUnitWith(t, root, unitPath, func(ins *Inspector) {
				ins.ruleConfigs = map[string]config.IacRuleConfig{"module-acl": tc.rc}
			})
			if tc.want == "" {
				require.Empty(t, vulns)
				return
			}
			require.Len(t, vulns, 1)
			require.Equal(t, tc.want, filepath.Base(vulns[0].FileName))
		})
	}
}

// The scan's global path filters drop a finding reported on a file they exclude
// (Terraform still reads it), and every finding of a unit they exclude, as for a
// Terraform caller; a scan without filters is unaffected.
func TestTerragruntGlobalPathFiltersMatchTheReportedFile(t *testing.T) {
	const unit = "terraform {\n  source = \"../modules/bucket\"\n}\ninputs = {\n  acl = \"public-read\"\n}\n"
	for _, tc := range []struct {
		name, tfvars string
		ignore, only []string // patterns relative to the repository
		want         string   // file of the single remaining finding, "" for none
	}{
		{"no filter", "acl = \"public-read\"\n", nil, nil, "terraform.tfvars"},
		{"ignore the tfvars", "acl = \"public-read\"\n", []string{"**/terraform.tfvars"}, nil, ""},
		{"ignore another file", "acl = \"public-read\"\n", []string{"**/other.tfvars"}, nil, "terraform.tfvars"},
		{"only the unit", "acl = \"public-read\"\n", nil, []string{"**/terragrunt.hcl"}, ""},
		{"unit finding, ignore the tfvars", "", []string{"**/terraform.tfvars"}, nil, "terragrunt.hcl"},
		{"ignore the unit", "acl = \"public-read\"\n", []string{"**/terragrunt.hcl"}, nil, ""},
		{"only the tfvars, unit out of scope", "acl = \"public-read\"\n", nil, []string{"**/terraform.tfvars"}, ""},
		{"only the unit's folder", "acl = \"public-read\"\n", nil, []string{"live/prod"}, "terraform.tfvars"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, err := filepath.EvalSymlinks(t.TempDir())
			require.NoError(t, err)
			unitPath := tgWrite(t, root, "live/prod/terragrunt.hcl", unit)
			if tc.tfvars != "" {
				tgWrite(t, root, "live/prod/terraform.tfvars", tc.tfvars)
			}
			abs := func(patterns []string) []string {
				var out []string
				for _, p := range patterns {
					out = append(out, filepath.Join(root, filepath.FromSlash(p)))
				}
				return out
			}
			filter, err := provider.ExpandPathFilter(abs(tc.ignore), abs(tc.only))
			require.NoError(t, err)
			_, vulns := tgScanUnitWith(t, root, unitPath, func(ins *Inspector) {
				ins.SetScope(scope.New(filter, nil, filter, nil, ""))
			})
			if tc.want == "" {
				require.Empty(t, vulns)
				return
			}
			require.Len(t, vulns, 1)
			require.Equal(t, tc.want, filepath.Base(vulns[0].FileName))
		})
	}
}

// A file the discovery skipped (gitignored) drops the finding reported on it,
// as an ignore-path does; its values are still evaluated.
func TestTerragruntDiscoveryIgnoredReportedFile(t *testing.T) {
	const unit = "terraform {\n  source = \"../modules/bucket\"\n}\n"
	for _, tc := range []struct {
		name    string
		ignored []string
		want    string
	}{
		{"not ignored", nil, "terraform.tfvars"},
		{"ignored tfvars", []string{"live/prod/terraform.tfvars"}, ""},
		{"ignored directory", []string{"live"}, ""},
		{"another file ignored", []string{"live/prod/other.tfvars"}, "terraform.tfvars"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, err := filepath.EvalSymlinks(t.TempDir())
			require.NoError(t, err)
			unitPath := tgWrite(t, root, "live/prod/terragrunt.hcl", unit)
			tgWrite(t, root, "live/prod/terraform.tfvars", "acl = \"public-read\"\n")
			var ignored []string
			for _, p := range tc.ignored {
				ignored = append(ignored, filepath.Join(root, filepath.FromSlash(p)))
			}
			filter := (*provider.PathFilter)(nil).WithIgnored(ignored)
			_, vulns := tgScanUnitWith(t, root, unitPath, func(ins *Inspector) { ins.SetScope(scope.New(nil, nil, filter, nil, "")) })
			if tc.want == "" {
				require.Empty(t, vulns)
				return
			}
			require.Len(t, vulns, 1)
			require.Equal(t, tc.want, filepath.Base(vulns[0].FileName))
		})
	}
}

// A whole-file ignore at the top of a file the unit reads drops the findings
// reported on it, as for a regular file; the unit's own findings stay.
func TestTerragruntWholeFileIgnoreInIncludedFile(t *testing.T) {
	const unit = "terraform {\n  source = \"../modules/bucket\"\n}\n"
	const unitWithInput = unit + "inputs = {\n  acl = \"public-read\"\n}\n"
	for _, tc := range []struct {
		name, unit, tfvars string
		want               string
	}{
		{"ignored tfvars", unit, "# dd-iac-scan ignore\nacl = \"public-read\"\n", ""},
		{"tfvars without the directive", unit, "# one\nacl = \"public-read\"\n", "terraform.tfvars"},
		{"unit finding unaffected", unitWithInput, "# dd-iac-scan ignore\nother = 1\n", "terragrunt.hcl"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, err := filepath.EvalSymlinks(t.TempDir())
			require.NoError(t, err)
			unitPath := tgWrite(t, root, "live/prod/terragrunt.hcl", tc.unit)
			tgWrite(t, root, "live/prod/terraform.tfvars", tc.tfvars)
			_, vulns := tgScanUnit(t, root, unitPath)
			if tc.want == "" {
				require.Empty(t, vulns)
				return
			}
			require.Len(t, vulns, 1)
			require.Equal(t, tc.want, filepath.Base(vulns[0].FileName))
			require.False(t, vulns[0].IsSuppressed)
		})
	}
}

// ignore-block above inputs covers every input; above an input, that input only.
func TestTerragruntIgnoreBlockOverInputs(t *testing.T) {
	const head = "terraform {\n  source = \"../modules/bucket\"\n}\n"
	for _, tc := range []struct {
		name, unit string
		suppressed bool
	}{
		{"above inputs", head + "# dd-iac-scan ignore-block\ninputs = {\n  acl = \"public-read\"\n}\n", true},
		{"above the input", head + "inputs = {\n  # dd-iac-scan ignore-block\n  acl = \"public-read\"\n}\n", true},
		{"above a neighbor", head + "inputs = {\n  # dd-iac-scan ignore-block\n  other = {\n    x = 1\n  }\n  acl = \"public-read\"\n}\n", false},
		{"no comment", head + "inputs = {\n  acl = \"public-read\"\n}\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, err := filepath.EvalSymlinks(t.TempDir())
			require.NoError(t, err)
			unit := tgWrite(t, root, "live/prod/terragrunt.hcl", tc.unit)
			_, vulns := tgScanUnit(t, root, unit)
			require.Len(t, vulns, 1)
			require.Equal(t, tc.suppressed, vulns[0].IsSuppressed)
		})
	}
}
