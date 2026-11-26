/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package tfengine

import (
	"path/filepath"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/config"
	"github.com/DataDog/datadog-iac-scanner/pkg/engine/provider"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/stretchr/testify/require"
)

// tgModuleBlockRule reports a unit's module block, so its findings stay on the
// unit and land on the file that sets acl.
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

const (
	tgPlainUnit     = "terraform {\n  source = \"../../modules/bucket\"\n}\n"
	tgUnitWithInput = tgPlainUnit + "inputs = {\n  acl = \"public-read\"\n}\n"
)

// newModuleBlockRepo is a repository whose module raises no finding by itself.
func newModuleBlockRepo(t *testing.T) *terragruntRepo {
	t.Helper()
	return newTerragruntRepo(t, "variable \"acl\" {\n  default = \"private\"\n}\n")
}

// inspectModuleBlock runs tgModuleBlockRule on the unit at live/prod.
func (r *terragruntRepo) inspectModuleBlock(
	ruleConfigs map[string]config.IacRuleConfig, filter provider.FileFilter,
) []model.Vulnerability {
	r.t.Helper()
	return r.inspectRule(r.files("live/prod/terragrunt.hcl"), model.QueryMetadata{
		Query: "module_rule", Content: tgModuleBlockRule, InputData: "{}", Platform: "terraform",
		Metadata: map[string]interface{}{"id": "module-acl"}, Aggregation: 1,
	}, ruleConfigs, filter)
}

// requireSingleFindingOn checks that the only finding is on the file named want,
// or that there is none when want is empty.
func requireSingleFindingOn(t *testing.T, vulns []model.Vulnerability, want string) {
	t.Helper()
	if want == "" {
		require.Empty(t, vulns)
		return
	}
	require.Len(t, vulns, 1)
	require.Equal(t, want, filepath.Base(vulns[0].FileName))
}

// A finding reported on a file the unit reads is suppressed by the comments of
// that file, not by those of the unit at the same line.
func TestTerragruntFindingOnTfvarsUsesTfvarsSuppression(t *testing.T) {
	const unitWithIgnore = "terraform {\n  # dd-iac-scan ignore-line\n  source = \"../../modules/bucket\"\n}\n"
	for _, tc := range []struct {
		name, unit, tfvars string
		suppressed         bool
		justification      string
	}{
		{"unit ignore on the same line", unitWithIgnore, "# one\n# two\nacl = \"public-read\"\n", false, ""},
		{"ignore in tfvars", tgPlainUnit, "# one\n# dd-iac-scan ignore-line\nacl = \"public-read\"\n", true,
			model.SuppressionJustificationIgnoreComment},
		{"disable in tfvars", tgPlainUnit, "# dd-iac-scan disable=module-acl\n# two\nacl = \"public-read\"\n", true,
			model.SuppressionJustificationDisableInFile},
		{"reported", tgPlainUnit, "# one\n# two\nacl = \"public-read\"\n", false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newModuleBlockRepo(t)
			r.write("live/prod/terragrunt.hcl", tc.unit)
			tfvars := r.write("live/prod/terraform.tfvars", tc.tfvars)
			vulns := r.inspectModuleBlock(nil, nil)
			require.Len(t, vulns, 1)
			require.Equal(t, tfvars, vulns[0].FileName)
			require.Equal(t, 3, vulns[0].Line)
			require.Equal(t, tc.suppressed, vulns[0].IsSuppressed)
			require.Equal(t, tc.justification, vulns[0].SuppressionJustification)
		})
	}
}

// A tfvars file that is a checkout link placeholder is read through its target,
// so the finding carries the target's line and snippet.
func TestTerragruntTfvarsLinkPlaceholder(t *testing.T) {
	r := newModuleBlockRepo(t)
	r.write("live/prod/terragrunt.hcl", tgPlainUnit)
	r.write("shared/prod.tfvars", "# one\n# two\nacl = \"public-read\"\n")
	tfvars := r.write("live/prod/terraform.tfvars", "../../shared/prod.tfvars")

	vulns := r.inspectModuleBlock(nil, nil)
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

// A rule's path filters apply to the unit, where the translation is written,
// and to the file the finding is reported on, as to a module and its caller.
func TestTerragruntRulePathFiltersMatchTheReportedFile(t *testing.T) {
	for _, tc := range []struct {
		name, unit, tfvars string
		rc                 config.IacRuleConfig
		want               string // file of the single remaining finding, "" for none
	}{
		{"ignore the tfvars", tgPlainUnit, "acl = \"public-read\"\n",
			config.IacRuleConfig{IgnorePaths: []string{"**/terraform.tfvars"}}, ""},
		{"only the unit's directory", tgPlainUnit, "acl = \"public-read\"\n",
			config.IacRuleConfig{OnlyPaths: []string{"**/live/prod/**"}}, "terraform.tfvars"},
		{"only the tfvars", tgPlainUnit, "acl = \"public-read\"\n",
			config.IacRuleConfig{OnlyPaths: []string{"**/terraform.tfvars"}}, ""},
		{"unit finding, ignore the tfvars", tgUnitWithInput, "",
			config.IacRuleConfig{IgnorePaths: []string{"**/terraform.tfvars"}}, "terragrunt.hcl"},
		{"unit finding, ignore the unit", tgUnitWithInput, "",
			config.IacRuleConfig{IgnorePaths: []string{"**/terragrunt.hcl"}}, ""},
		{"unit finding, only the unit", tgUnitWithInput, "",
			config.IacRuleConfig{OnlyPaths: []string{"**/terragrunt.hcl"}}, "terragrunt.hcl"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newModuleBlockRepo(t)
			r.write("live/prod/terragrunt.hcl", tc.unit)
			if tc.tfvars != "" {
				r.write("live/prod/terraform.tfvars", tc.tfvars)
			}
			vulns := r.inspectModuleBlock(map[string]config.IacRuleConfig{"module-acl": tc.rc}, nil)
			requireSingleFindingOn(t, vulns, tc.want)
		})
	}
}

// The scan's global path filters drop a finding reported on a file they exclude
// (Terraform still reads it); the unit's own findings and a scan without
// filters are unaffected.
func TestTerragruntGlobalPathFiltersMatchTheReportedFile(t *testing.T) {
	for _, tc := range []struct {
		name, unit, tfvars string
		ignore, only       []string // patterns relative to the repository
		want               string   // file of the single remaining finding, "" for none
	}{
		{"no filter", tgPlainUnit, "acl = \"public-read\"\n", nil, nil, "terraform.tfvars"},
		{"ignore the tfvars", tgPlainUnit, "acl = \"public-read\"\n", []string{"**/terraform.tfvars"}, nil, ""},
		{"ignore another file", tgPlainUnit, "acl = \"public-read\"\n", []string{"**/other.tfvars"}, nil, "terraform.tfvars"},
		{"only the unit", tgPlainUnit, "acl = \"public-read\"\n", nil, []string{"**/terragrunt.hcl"}, ""},
		{"unit finding, ignore the tfvars", tgUnitWithInput, "", []string{"**/terraform.tfvars"}, nil, "terragrunt.hcl"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newModuleBlockRepo(t)
			r.write("live/prod/terragrunt.hcl", tc.unit)
			if tc.tfvars != "" {
				r.write("live/prod/terraform.tfvars", tc.tfvars)
			}
			abs := func(patterns []string) []string {
				var out []string
				for _, p := range patterns {
					out = append(out, filepath.Join(r.root, filepath.FromSlash(p)))
				}
				return out
			}
			filter, err := provider.ExpandPathFilter(abs(tc.ignore), abs(tc.only))
			require.NoError(t, err)
			requireSingleFindingOn(t, r.inspectModuleBlock(nil, filter), tc.want)
		})
	}
}

// A file the discovery skipped (gitignored) drops the finding reported on it,
// as an ignore-path does; its values are still evaluated.
func TestTerragruntDiscoveryIgnoredReportedFile(t *testing.T) {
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
			r := newModuleBlockRepo(t)
			r.write("live/prod/terragrunt.hcl", tgPlainUnit)
			r.write("live/prod/terraform.tfvars", "acl = \"public-read\"\n")
			var ignored []string
			for _, p := range tc.ignored {
				ignored = append(ignored, filepath.Join(r.root, filepath.FromSlash(p)))
			}
			filter := (*provider.PathFilter)(nil).WithIgnored(ignored)
			requireSingleFindingOn(t, r.inspectModuleBlock(nil, filter), tc.want)
		})
	}
}

// A whole-file ignore at the top of a file the unit reads drops the findings
// reported on it, as for a regular file; the unit's own findings stay.
func TestTerragruntWholeFileIgnoreInIncludedFile(t *testing.T) {
	for _, tc := range []struct {
		name, unit, tfvars string
		want               string
	}{
		{"ignored tfvars", tgPlainUnit, "# dd-iac-scan ignore\nacl = \"public-read\"\n", ""},
		{"tfvars without the directive", tgPlainUnit, "# one\nacl = \"public-read\"\n", "terraform.tfvars"},
		{"unit finding unaffected", tgUnitWithInput, "# dd-iac-scan ignore\nother = 1\n", "terragrunt.hcl"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newModuleBlockRepo(t)
			r.write("live/prod/terragrunt.hcl", tc.unit)
			r.write("live/prod/terraform.tfvars", tc.tfvars)
			vulns := r.inspectModuleBlock(nil, nil)
			requireSingleFindingOn(t, vulns, tc.want)
			if tc.want != "" {
				require.False(t, vulns[0].IsSuppressed)
			}
		})
	}
}

// ignore-block above inputs covers every input; above an input, that input only.
func TestTerragruntIgnoreBlockOverInputs(t *testing.T) {
	for _, tc := range []struct {
		name, unit string
		suppressed bool
	}{
		{"above inputs", tgPlainUnit + "# dd-iac-scan ignore-block\ninputs = {\n  acl = \"public-read\"\n}\n", true},
		{"above the input", tgPlainUnit + "inputs = {\n  # dd-iac-scan ignore-block\n  acl = \"public-read\"\n}\n", true},
		{"above a neighbor", tgPlainUnit + "inputs = {\n  # dd-iac-scan ignore-block\n  other = {\n    x = 1\n  }\n  acl = \"public-read\"\n}\n", false},
		{"no comment", tgUnitWithInput, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newModuleBlockRepo(t)
			r.write("live/prod/terragrunt.hcl", tc.unit)
			vulns := r.inspectModuleBlock(nil, nil)
			require.Len(t, vulns, 1)
			require.Equal(t, tc.suppressed, vulns[0].IsSuppressed)
		})
	}
}
