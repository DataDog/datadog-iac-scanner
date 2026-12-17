package model

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/internal/constants"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/utils"
	"github.com/stretchr/testify/require"
)

// stampFingerprints mirrors what model.CreateSummary does in production, since
// these tests build QueryResults directly and BuildSarifIssue only reads back
// the stored fingerprint.
func stampFingerprints(issue *model.QueryResult) {
	for i := range issue.Files {
		file := &issue.Files[i]
		path := file.FileName
		if path == "." {
			path = ""
		}
		file.Fingerprint = model.GetDatadogFingerprintHash(
			model.SCIInfo{},
			path,
			issue.Platform,
			file.ResourceType,
			file.ResourceName,
			utils.ChooseQueryID(issue.QueryID, issue.LegacyQueryID),
			file.LineWithVulnerability,
			file.ModuleCallChain,
		)
	}
}

// TestNewSarifReport tests if creates a sarif report correctly
func TestNewSarifReport(t *testing.T) {
	sarif := NewSarifReport().(*sarifReport)
	require.Equal(t, "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json", sarif.Schema)
	require.Equal(t, "2.1.0", sarif.SarifVersion)
	require.Equal(t, "Datadog IaC Scanning", sarif.Runs[0].Tool.Driver.ToolName)
	require.Equal(t, constants.URL, sarif.Runs[0].Tool.Driver.ToolURI)
	require.Equal(t, constants.Fullname, sarif.Runs[0].Tool.Driver.ToolFullName)
	require.Equal(t, constants.Version, sarif.Runs[0].Tool.Driver.ToolVersion)
}

func buildTestSarifReport(t *testing.T, queries ...model.QueryResult) *sarifReport {
	t.Helper()
	report := NewSarifReport().(*sarifReport)
	for i := range queries {
		vq := queries[i]
		stampFingerprints(&vq)
		err := report.BuildSarifIssue(context.Background(), &vq, model.SCIInfo{})
		require.NoError(t, err)
	}
	return report
}

func baseQueryResult(files ...model.VulnerableFile) model.QueryResult {
	return model.QueryResult{
		QueryName:     "test",
		QueryID:       "1",
		LegacyQueryID: "Undefined",
		Description:   "test description",
		QueryURI:      "https://www.test.com",
		Severity:      model.SeverityHigh,
		Files:         files,
	}
}

func TestBuildSarifIssueResourceID(t *testing.T) {
	finding := model.VulnerableFile{
		FileName:     "Dockerfile.prod",
		ResourceType: "dockerfile_container",
		ResourceName: "Dockerfile.prod",
		ResourceLocation: model.ResourceLocation{
			Start: model.ResourceLine{Line: 1, Col: 1},
			End:   model.ResourceLine{Line: 1, Col: 10},
		},
	}
	for _, id := range []string{"dockerfile_container.dockerfile_container", "dockerfile_container.null", "dockerfile_container. \t\n"} {
		finding.SARIFResourceID = id
		report := buildTestSarifReport(t, baseQueryResult(finding))
		tags := report.Runs[0].Results[0].ResultProperties["tags"]
		require.Contains(t, tags, "IAC_RESOURCE_NAME:Dockerfile.prod")
		require.Contains(t, tags, "IAC_RESOURCE_ID:"+id)
	}

	finding.SARIFResourceID = ""
	finding.ResourceName = "deployment-name"
	report := buildTestSarifReport(t, baseQueryResult(finding))
	require.Equal(t,
		[]string{"DATADOG_CATEGORY:", "DATADOG_SEVERITY:HIGH", "IAC_RESOURCE_TYPE:dockerfile_container", "IAC_RESOURCE_NAME:deployment-name"},
		report.Runs[0].Results[0].ResultProperties["tags"],
	)
}

func TestBuildSarifIssue(t *testing.T) {
	t.Run("Should not create any rule when files are empty", func(t *testing.T) {
		report := buildTestSarifReport(t, baseQueryResult())
		require.Empty(t, report.Runs[0].Tool.Driver.Rules)
		require.Empty(t, report.Runs[0].Results)
	})

	t.Run("Should create rule with frameworks in properties", func(t *testing.T) {
		frameworks := []model.Framework{
			{Framework: "dcsb-m-v2", FrameworkVersion: "0.0.1", Control: "aws.1.10", Requirement: "aws"},
			{Framework: "chris-test", FrameworkVersion: "0.0.1", Control: "chris.1", Requirement: "chris"},
		}
		q := baseQueryResult(model.VulnerableFile{
			FileName:     "test.tf",
			Line:         1,
			ResourceType: "aws_ami_launch_permission",
			ResourceName: "test_resource",
			ResourceLocation: model.ResourceLocation{
				Start: model.ResourceLine{Line: 1, Col: 1},
				End:   model.ResourceLine{Line: 1, Col: 10},
			},
		})
		q.Severity = model.SeverityMedium
		q.Frameworks = frameworks

		report := buildTestSarifReport(t, q)
		require.Len(t, report.Runs[0].Tool.Driver.Rules, 1)
		require.Len(t, report.Runs[0].Results, 1)

		rule := report.Runs[0].Tool.Driver.Rules[0]
		require.Equal(t, "test description", rule.RuleFullDescription.Text)
		require.Equal(t, frameworks, rule.RuleProperties["iac-frameworks"])

		res := report.Runs[0].Results[0]
		require.Equal(t, "note", res.ResultLevel)
		require.Equal(t, "test", res.ResultMessage.Text)
		require.Equal(t, "test.tf", res.ResultLocations[0].PhysicalLocation.ArtifactLocation.ArtifactURI)
		require.Equal(t, model.SarifRegion{StartLine: 1, EndLine: 1, StartColumn: 1, EndColumn: 10}, res.ResultLocations[0].PhysicalLocation.Region)
		require.Equal(t, []string{"DATADOG_CATEGORY:", "DATADOG_SEVERITY:MEDIUM", "IAC_RESOURCE_TYPE:aws_ami_launch_permission", "IAC_RESOURCE_NAME:test_resource"}, res.ResultProperties["tags"])
		require.Equal(t,
			model.GetDatadogFingerprintHash(model.SCIInfo{}, "test.tf", "Terraform", "aws_ami_launch_permission", "test_resource", "1", "", ""),
			res.PartialFingerprints.DatadogFingerprint,
		)
	})

	t.Run("Should create one occurrence with valid startLine", func(t *testing.T) {
		q := baseQueryResult(model.VulnerableFile{
			FileName:     "test.json",
			Line:         1,
			ResourceType: "test_resource_type",
			ResourceName: "test_resource_name",
			ResourceLocation: model.ResourceLocation{
				Start: model.ResourceLine{Line: 1, Col: 1},
				End:   model.ResourceLine{Line: 1, Col: 2},
			},
		})

		report := buildTestSarifReport(t, q)
		require.Len(t, report.Runs[0].Tool.Driver.Rules, 1)
		require.Len(t, report.Runs[0].Results, 1)

		res := report.Runs[0].Results[0]
		require.Equal(t, "warning", res.ResultLevel)
		require.Equal(t, "test.json", res.ResultLocations[0].PhysicalLocation.ArtifactLocation.ArtifactURI)
		require.Equal(t, model.SarifRegion{StartLine: 1, EndLine: 1, StartColumn: 1, EndColumn: 2}, res.ResultLocations[0].PhysicalLocation.Region)
		require.Equal(t, []string{"DATADOG_CATEGORY:", "DATADOG_SEVERITY:HIGH", "IAC_RESOURCE_TYPE:test_resource_type", "IAC_RESOURCE_NAME:test_resource_name"}, res.ResultProperties["tags"])
	})

	t.Run("Should create multiple occurrences including CWE and informational level", func(t *testing.T) {
		qHigh := baseQueryResult(model.VulnerableFile{
			Line:         1,
			ResourceType: "test_resource_type",
			ResourceName: "test_resource_name",
			ResourceLocation: model.ResourceLocation{
				Start: model.ResourceLine{Line: 1, Col: 1},
				End:   model.ResourceLine{Line: 1, Col: 2},
			},
		})
		qHigh.QueryID = "test"
		qHigh.Category = "test"

		qInfo := baseQueryResult(model.VulnerableFile{
			Line:         1,
			ResourceType: "test_resource_type_2",
			ResourceName: "test_resource_name_2",
			ResourceLocation: model.ResourceLocation{
				Start: model.ResourceLine{Line: 1, Col: 1},
				End:   model.ResourceLine{Line: 1, Col: 2},
			},
		})
		qInfo.QueryName = "test info"
		qInfo.QueryID = "test info"
		qInfo.Category = "test"
		qInfo.Severity = model.SeverityInfo
		qInfo.CWE = "22"

		report := buildTestSarifReport(t, qHigh, qInfo)
		require.Len(t, report.Runs[0].Tool.Driver.Rules, 2)
		require.Len(t, report.Runs[0].Results, 2)

		require.Equal(t, []string{"DATADOG_CATEGORY:test", "DATADOG_SEVERITY:HIGH", "IAC_RESOURCE_TYPE:test_resource_type", "IAC_RESOURCE_NAME:test_resource_name"}, report.Runs[0].Results[0].ResultProperties["tags"])
		require.Equal(t, []string{"DATADOG_CATEGORY:test", "DATADOG_SEVERITY:INFO", "CWE:22", "IAC_RESOURCE_TYPE:test_resource_type_2", "IAC_RESOURCE_NAME:test_resource_name_2"}, report.Runs[0].Results[1].ResultProperties["tags"])
		require.Equal(t, 1, report.Runs[0].Results[1].ResultRuleIndex)
		require.Equal(t, "test info", report.Runs[0].Results[1].ResultMessage.Text)
	})

	for _, tc := range []struct {
		name            string
		remediation     string
		remediationType string
	}{
		{name: "Should narrow to remediation location even when remediation string is empty"},
		{name: "Should use remediation location when remediation is non-empty", remediation: "not-json", remediationType: "replacement"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := baseQueryResult(model.VulnerableFile{
				FileName:     "test.json",
				Line:         1,
				ResourceType: "test_resource_type",
				ResourceName: "test_resource_name",
				ResourceLocation: model.ResourceLocation{
					Start: model.ResourceLine{Line: 1, Col: 1},
					End:   model.ResourceLine{Line: 5, Col: 2},
				},
				RemediationLocation: model.ResourceLocation{
					Start: model.ResourceLine{Line: 2, Col: 1},
					End:   model.ResourceLine{Line: 3, Col: 2},
				},
				Remediation:     tc.remediation,
				RemediationType: tc.remediationType,
			})

			report := buildTestSarifReport(t, q)
			require.Len(t, report.Runs[0].Results, 1)
			require.Equal(t,
				model.SarifRegion{StartLine: 2, EndLine: 3, StartColumn: 1, EndColumn: 2},
				report.Runs[0].Results[0].ResultLocations[0].PhysicalLocation.Region,
			)
		})
	}

	const expectedDockerfileFingerprint = "07c54291ed30d1ec2fba3082e449aac7bda6922149abe20a90f1806c79c9b575"
	for _, tc := range []struct {
		name          string
		queryID       string
		legacyQueryID string
	}{
		{name: "Dockerfile fingerprint includes vulnerability line", queryID: "dockerfile-test-1", legacyQueryID: "Undefined"},
		{name: "Legacy query ID is used for fingerprint when present", queryID: "dockerfile-test-legcayId", legacyQueryID: "dockerfile-test-1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := model.QueryResult{
				QueryName:     "test dockerfile",
				QueryID:       tc.queryID,
				LegacyQueryID: tc.legacyQueryID,
				Description:   "test dockerfile description",
				QueryURI:      "https://www.test.com",
				Severity:      model.SeverityHigh,
				Platform:      "Dockerfile",
				CloudProvider: "common",
				Category:      "Security",
				Files: []model.VulnerableFile{
					{
						FileName:              "Dockerfile",
						Line:                  5,
						LineWithVulnerability: "RUN apt-get install -y python",
						ResourceType:          "RUN",
						ResourceName:          "apt-get install",
						ResourceLocation: model.ResourceLocation{
							Start: model.ResourceLine{Line: 5, Col: 1},
							End:   model.ResourceLine{Line: 5, Col: 30},
						},
					},
				},
			}

			report := buildTestSarifReport(t, q)
			require.Len(t, report.Runs[0].Results, 1)
			res := report.Runs[0].Results[0]
			require.Equal(t, expectedDockerfileFingerprint, res.PartialFingerprints.DatadogFingerprint)
			require.Equal(t, "Dockerfile", res.ResultLocations[0].PhysicalLocation.ArtifactLocation.ArtifactURI)
			require.Equal(t, model.SarifRegion{StartLine: 5, EndLine: 5, StartColumn: 1, EndColumn: 30}, res.ResultLocations[0].PhysicalLocation.Region)
			require.Equal(t, []string{"DATADOG_CATEGORY:Security", "DATADOG_SEVERITY:HIGH", "IAC_RESOURCE_TYPE:RUN", "IAC_RESOURCE_NAME:apt-get install"}, res.ResultProperties["tags"])
		})
	}
}

func TestBuildSarifIssueWithFrameworks(t *testing.T) {
	ctx := context.Background()

	queryResult := model.QueryResult{
		QueryName:     "AMI shared with multiple accounts",
		QueryID:       "ba4e0031-3e9d-4d7d-b0d6-bd8f003f8698",
		DefaultRuleID: "cspm-default-rule-id",
		Description:   "This check ensures that AMIs are not granted launch permissions to multiple accounts",
		QueryURI:      "https://docs.datadoghq.com/security/code_security/iac_security/iac_rules/terraform/aws/ami_shared_with_multiple_accounts",
		Severity:      model.SeverityMedium,
		Category:      "Access Control",
		Platform:      "Terraform",
		CloudProvider: "aws",
		Frameworks: []model.Framework{
			{
				Framework:        "dcsb-m-v2",
				FrameworkVersion: "0.0.1",
				Control:          "aws.1.10",
				Requirement:      "aws",
			},
			{
				Framework:        "chris-test",
				FrameworkVersion: "0.0.1",
				Control:          "chris.1",
				Requirement:      "chris",
			},
		},
		Files: []model.VulnerableFile{
			{
				FileName:     "main.tf",
				Line:         5,
				ResourceType: "aws_ami_launch_permission",
				ResourceName: "test_permission",
				ResourceLocation: model.ResourceLocation{
					Start: model.ResourceLine{Line: 5, Col: 1},
					End:   model.ResourceLine{Line: 8, Col: 2},
				},
			},
		},
		CWE: "284",
	}

	report := NewSarifReport().(*sarifReport)
	err := report.BuildSarifIssue(ctx, &queryResult, model.SCIInfo{})
	require.NoError(t, err)

	// Verify that rules were created
	require.Len(t, report.Runs[0].Tool.Driver.Rules, 1)
	rule := report.Runs[0].Tool.Driver.Rules[0]
	require.Contains(t, rule.RuleProperties["tags"], "CWE:284")

	// Verify iac-frameworks are in rule properties
	require.Contains(t, rule.RuleProperties, "iac-frameworks")
	require.Equal(t, "cspm-default-rule-id", rule.RuleProperties["defaultRuleId"])
	require.Equal(t, queryResult.QueryName, rule.RuleName)
	frameworks, ok := rule.RuleProperties["iac-frameworks"].([]model.Framework)
	require.True(t, ok)
	require.Len(t, frameworks, 2)

	expectedFrameworks := []model.Framework{
		{
			Framework:        "dcsb-m-v2",
			FrameworkVersion: "0.0.1",
			Control:          "aws.1.10",
			Requirement:      "aws",
		},
		{
			Framework:        "chris-test",
			FrameworkVersion: "0.0.1",
			Control:          "chris.1",
			Requirement:      "chris",
		},
	}
	require.Equal(t, expectedFrameworks, frameworks)

	// Verify results were created
	require.Len(t, report.Runs[0].Results, 1)
	result := report.Runs[0].Results[0]

	// Verify other expected properties
	require.Equal(t, "AMI shared with multiple accounts", result.ResultRuleID)
	require.Equal(t, "note", result.ResultLevel) // MEDIUM maps to "note"
	require.Equal(t, "main.tf", result.ResultLocations[0].PhysicalLocation.ArtifactLocation.ArtifactURI)
}

// A finding moved to its reported location, such as a packaged Helm dependency
// reported at its Chart.yaml declaration, has no remediation line there: its
// region keeps the reported line and no fix is offered.
func TestBuildSarifIssue_ReportedFindingHasNoFix(t *testing.T) {
	for _, remediationType := range []string{"addition", "removal", "replacement"} {
		for name, remediation := range map[string]string{"cleared": "", "kept": "privileged: false"} {
			t.Run(remediationType+"/"+name, func(t *testing.T) {
				typ := remediationType
				if remediation == "" {
					typ = ""
				}
				issue := model.QueryResult{
					QueryName: "privileged_container",
					QueryID:   "privileged-container",
					Severity:  model.SeverityHigh,
					Platform:  "Kubernetes",
					Files: []model.VulnerableFile{{
						FileName:        "app/Chart.yaml",
						ResourceType:    "Pod",
						ResourceName:    "app",
						Remediation:     remediation,
						RemediationType: typ,
						ResourceLocation: model.ResourceLocation{
							Start: model.ResourceLine{Line: 5},
							End:   model.ResourceLine{Line: 5, Col: 11},
						},
					}},
				}

				report := NewSarifReport().(*sarifReport)
				err := report.BuildSarifIssue(context.Background(), &issue, model.SCIInfo{})
				require.NoError(t, err)
				result := report.Runs[0].Results[0]
				require.Empty(t, result.ResultFixes)
				require.Equal(t, 5, result.ResultLocations[0].PhysicalLocation.Region.StartLine)
			})
		}
	}
}

func TestBuildSarifIssue_PlanDirIsStripped(t *testing.T) {
	tests := map[string]struct {
		planDir string
		file    string
		want    string
	}{
		"no plan dir":          {planDir: "", file: "plans/prod/plan.json", want: "plans/prod/plan.json"},
		"file in plan dir":     {planDir: "plans", file: "plans/plan.json", want: "plan.json"},
		"nested in plan dir":   {planDir: "plans", file: "plans/prod/plan.json", want: "prod/plan.json"},
		"nested plan dir":      {planDir: "ci/plans", file: "ci/plans/plan.json", want: "plan.json"},
		"outside plan dir":     {planDir: "plans", file: "main/plan.json", want: "main/plan.json"},
		"plan dir as prefix":   {planDir: "plans", file: "plans2/plan.json", want: "plans2/plan.json"},
		"plan dir is the root": {planDir: ".", file: "infra/plan.json", want: "infra/plan.json"},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			sciInfo := model.SCIInfo{}
			if tc.planDir != "" {
				repo := t.TempDir()
				sciInfo.PlanDir = model.NewPlanDir(repo, filepath.Join(repo, filepath.FromSlash(tc.planDir)))
			}
			issue := model.QueryResult{
				QueryName: "rule",
				QueryID:   "rule",
				Severity:  model.SeverityHigh,
				Platform:  "Terraform",
				Files: []model.VulnerableFile{{
					FileName:         tc.file,
					ResourceType:     "aws_s3_bucket",
					ResourceName:     "b",
					ResourceLocation: model.ResourceLocation{Start: model.ResourceLine{Line: 1}, End: model.ResourceLine{Line: 1}},
				}},
			}
			report := NewSarifReport().(*sarifReport)
			require.NoError(t, report.BuildSarifIssue(context.Background(), &issue, sciInfo))
			require.Equal(t, tc.want, report.Runs[0].Results[0].ResultLocations[0].PhysicalLocation.ArtifactLocation.ArtifactURI)
		})
	}
}

func TestBuildSarifIssue_PlanDirKeepsRoutedLocation(t *testing.T) {
	issue := model.QueryResult{
		QueryName: "rule",
		QueryID:   "rule",
		Severity:  model.SeverityHigh,
		Platform:  "Terraform",
		Files: []model.VulnerableFile{{
			FileName:         "plans/tfplan.json",
			ResourceType:     "aws_s3_bucket",
			ResourceName:     "b",
			ResourceLocation: model.ResourceLocation{Start: model.ResourceLine{Line: 1}, End: model.ResourceLine{Line: 1}},
			ReportLocation:   &model.SourceLocation{Filename: "plans/stack/main.tf", LineStart: 3, LineEnd: 3},
		}},
	}
	report := NewSarifReport().(*sarifReport)
	require.NoError(t, report.BuildSarifIssue(context.Background(), &issue, model.SCIInfo{PlanDir: model.NewPlanDir("repo", filepath.Join("repo", "plans"))}))
	require.Equal(t, "plans/stack/main.tf", report.Runs[0].Results[0].ResultLocations[0].PhysicalLocation.ArtifactLocation.ArtifactURI)
}

func TestAddTags_TerraformPlanCount(t *testing.T) {
	tests := []struct {
		name           string
		terraformPlans int
		want           []string
	}{
		{name: "scan with two plans", terraformPlans: 2, want: []string{"DATADOG_TERRAFORM_PLAN_COUNT:2"}},
		{name: "scan without plan", terraformPlans: 0, want: nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			report := NewSarifReport().(*sarifReport)
			summary := &model.Summary{Counters: model.Counters{ScannedFiles: 3, TerraformPlans: tt.terraformPlans}}
			require.NoError(t, report.AddTags(context.Background(), summary, &model.DiffAware{}))

			var got []string
			for _, tag := range report.Runs[0].Tool.Driver.Properties.Tags {
				if strings.HasPrefix(tag, "DATADOG_TERRAFORM_PLAN_COUNT:") {
					got = append(got, tag)
				}
			}
			require.Equal(t, tt.want, got)
			require.Contains(t, report.Runs[0].Tool.Driver.Properties.Tags, "DATADOG_SCANNED_FILE_COUNT:3")
		})
	}
}

// TestBuildSarifIssue_TerraformSourceTag verifies that a finding's SARIF tags carry
// DATADOG_TERRAFORM_SOURCE with the matching VulnerableFile.TerraformSource value (TFPLAN, HCL,
// or TFPLAN_HCL), and that a finding with no TerraformSource (e.g. a non-Terraform platform)
// carries no such tag at all.
func TestBuildSarifIssue_TerraformSourceTag(t *testing.T) {
	ctx := context.Background()

	issue := model.QueryResult{
		QueryName:     "test-tfplan-tag-rule",
		QueryID:       "1",
		LegacyQueryID: "Undefined",
		Description:   "test description",
		QueryURI:      "https://www.test.com",
		Severity:      model.SeverityHigh,
		Platform:      "terraform",
		Files: []model.VulnerableFile{
			{
				FileName:     "main.tf",
				Line:         1,
				ResourceType: "aws_instance",
				ResourceName: "web",
				ResourceLocation: model.ResourceLocation{
					Start: model.ResourceLine{Line: 1, Col: 1},
					End:   model.ResourceLine{Line: 1, Col: 10},
				},
				TerraformSource: model.TerraformSourceTFPlan,
			},
			{
				FileName:     "main.tf",
				Line:         5,
				ResourceType: "aws_instance",
				ResourceName: "other",
				ResourceLocation: model.ResourceLocation{
					Start: model.ResourceLine{Line: 5, Col: 1},
					End:   model.ResourceLine{Line: 5, Col: 10},
				},
				TerraformSource: model.TerraformSourceHCL,
			},
			{
				FileName:     "main.tf",
				Line:         9,
				ResourceType: "aws_instance",
				ResourceName: "merged",
				ResourceLocation: model.ResourceLocation{
					Start: model.ResourceLine{Line: 9, Col: 1},
					End:   model.ResourceLine{Line: 9, Col: 10},
				},
				TerraformSource: model.TerraformSourceTFPlanHCL,
			},
			{
				FileName:     "main.tf",
				Line:         13,
				ResourceType: "aws_instance",
				ResourceName: "untagged",
				ResourceLocation: model.ResourceLocation{
					Start: model.ResourceLine{Line: 13, Col: 1},
					End:   model.ResourceLine{Line: 13, Col: 10},
				},
			},
		},
	}
	stampFingerprints(&issue)

	report := NewSarifReport().(*sarifReport)
	err := report.BuildSarifIssue(ctx, &issue, model.SCIInfo{})
	require.NoError(t, err)
	require.Len(t, report.Runs[0].Results, 4)

	wantTag := func(source string) string {
		if source == "" {
			return ""
		}
		return fmt.Sprintf(terraformSourceTag, source)
	}

	for i, file := range issue.Files {
		tags, ok := report.Runs[0].Results[i].ResultProperties["tags"].([]string)
		require.True(t, ok)
		want := wantTag(file.TerraformSource)
		if want == "" {
			require.NotContains(t, tags, "DATADOG_TERRAFORM_SOURCE:", "resource %q should carry no terraform source tag", file.ResourceName)
			continue
		}
		require.Contains(t, tags, want, "resource %q should carry %q", file.ResourceName, want)
	}
}

// TestBuildSarifIssue_IaCResourceProperty verifies that a Terraform finding carries
// properties.iac_resource with its detection sources and, for a finding a plan produced, its change
// action and import, never its address, and that a non-Terraform finding carries none.
func TestBuildSarifIssue_IaCResourceProperty(t *testing.T) {
	file := func(name, source, action string) model.VulnerableFile {
		return model.VulnerableFile{
			FileName: "main.tf", Line: 1, ResourceType: "aws_s3_bucket", ResourceName: name,
			ResourceLocation: model.ResourceLocation{
				Start: model.ResourceLine{Line: 1, Col: 1}, End: model.ResourceLine{Line: 1, Col: 10},
			},
			TerraformSource: source,
			ChangeAction:    action,
		}
	}
	imported := file("imported", model.TerraformSourceTFPlanHCL, "no_op")
	imported.ChangeImporting = true
	issue := model.QueryResult{
		QueryName: "test-iac-resource-rule", QueryID: "1", Severity: model.SeverityHigh, Platform: "terraform",
		Files: []model.VulnerableFile{
			file("hcl", model.TerraformSourceHCL, ""),
			file("plan", model.TerraformSourceTFPlan, "no_op"),
			file("merged", model.TerraformSourceTFPlanHCL, "update"),
			file("unknown", model.TerraformSourceTFPlan, ""),
			file("other", "", "create"),
			imported,
		},
	}
	stampFingerprints(&issue)

	report := NewSarifReport().(*sarifReport)
	err := report.BuildSarifIssue(context.Background(), &issue, model.SCIInfo{})
	require.NoError(t, err)
	results := report.Runs[0].Results
	require.Len(t, results, 6)

	want := []*model.IaCResourceSARIF{
		{DetectionSources: []string{"hcl"}},
		{DetectionSources: []string{"plan"}, Change: &model.IaCResourceChange{Action: "no_op"}},
		{DetectionSources: []string{"hcl", "plan"}, Change: &model.IaCResourceChange{Action: "update"}},
		{DetectionSources: []string{"plan"}},
	}
	for i, w := range want {
		require.Equal(t, w, results[i].ResultProperties["iac_resource"], issue.Files[i].ResourceName)
	}
	require.NotContains(t, results[4].ResultProperties, "iac_resource", "a non-Terraform finding carries no iac_resource")
	require.Equal(t, &model.IaCResourceSARIF{
		DetectionSources: []string{"hcl", "plan"}, Change: &model.IaCResourceChange{Action: "no_op", IsImporting: true},
	}, results[5].ResultProperties["iac_resource"], "an unchanged resource the plan imports")

	encoded, err := json.Marshal(results[2].ResultProperties["iac_resource"])
	require.NoError(t, err)
	require.JSONEq(t, `{"detection_sources":["hcl","plan"],"change":{"action":"update","is_importing":false}}`,
		string(encoded), "is_importing is false, not omitted")
	encoded, err = json.Marshal(results[5].ResultProperties["iac_resource"])
	require.NoError(t, err)
	require.JSONEq(t, `{"detection_sources":["hcl","plan"],"change":{"action":"no_op","is_importing":true}}`, string(encoded))
}
