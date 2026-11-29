package main

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/DataDog/datadog-iac-scanner/pkg/datadog"
	"github.com/DataDog/datadog-iac-scanner/pkg/engine/source"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
)

func TestShouldRunRule(t *testing.T) {
	rule := &datadog.Rule{
		ID:          "platform-provider-slug",
		Platform:    "Terraform",
		IsPublished: true,
		LegacyId:    func() *string { s := "old-legacy-id"; return &s }(),
		LegacyIds:   []string{"renamed-away-id", "merged-rule-id"},
		Tests:       &datadog.RuleTests{},
	}

	for _, tc := range []struct {
		name       string
		platform   []string
		ruleFilter []string
		wantRun    bool
	}{
		{name: "no_filter_runs", ruleFilter: nil, wantRun: true},
		{name: "canonical_id", ruleFilter: []string{"platform-provider-slug"}, wantRun: true},
		{name: "legacy_id", ruleFilter: []string{"old-legacy-id"}, wantRun: true},
		{name: "legacy_ids_entry", ruleFilter: []string{"merged-rule-id"}, wantRun: true},
		{name: "unknown_id_skipped", ruleFilter: []string{"unrelated-id"}, wantRun: false},
		{name: "platform_mismatch_skipped", platform: []string{"Dockerfile"}, ruleFilter: []string{"platform-provider-slug"}, wantRun: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			platformFilter := tc.platform
			if platformFilter == nil {
				platformFilter = []string{"Terraform"}
			}
			require.Equal(t, tc.wantRun, shouldRunRule(rule, platformFilter, tc.ruleFilter))
		})
	}

	// A rule without tests is never selected, whatever the filter matches.
	untested := *rule
	untested.Tests = nil
	require.False(t, shouldRunRule(&untested, []string{"Terraform"}, []string{"platform-provider-slug"}))
}

const relatedTerraformRule = `package datadog

import rego.v1

DatadogPolicy contains result if {
	some sourceIndex, sourceName
	sourceDoc := input.document[sourceIndex]
	source := sourceDoc.resource.aws_s3_bucket[sourceName]
	some targetIndex, targetName
	targetDoc := input.document[targetIndex]
	target := targetDoc.resource.aws_s3_bucket[targetName]
	source.peer == target.bucket

	result := {
		"documentId": sourceDoc.id,
		"resourceType": "aws_s3_bucket",
		"resourceName": sourceName,
		"searchKey": sprintf("aws_s3_bucket[%s].peer", [sourceName]),
	}
}
`

type emptyRuleTestSource struct{}

func (emptyRuleTestSource) GetQueries(context.Context, *source.QueryInspectorParameters) ([]model.QueryMetadata, error) {
	return nil, nil
}

func (emptyRuleTestSource) GetQueryLibrary(_ context.Context, platform string) (source.RegoLibraries, error) {
	packageName := "generic." + strings.ToLower(platform)
	if platform == "common" {
		packageName = "generic.common"
	}
	return source.RegoLibraries{LibraryCode: "package " + packageName + "\n", LibraryInputData: "{}"}, nil
}

func TestRunRuleKeepsDeclaredScenariosSeparateAndJoinsFilesWithinCase(t *testing.T) {
	rule := &datadog.Rule{
		ID:               "relationship-test",
		Name:             "relationship-test",
		ShortDescription: "Related resources",
		Description:      "Resources refer to a matching target",
		Platform:         "Terraform",
		Type:             "rego",
		RegoQuery:        []byte(relatedTerraformRule),
		Severity:         "HIGH",
		Tests: &datadog.RuleTests{
			Files: []datadog.TestFile{
				{FileName: "test_cases.json", Content: []byte(`[["case_a/positive_source.tf","case_a/positive_target.tf"],["case_b/positive_source.tf"]]`)},
				{FileName: "case_a/positive_source.tf", Content: []byte("resource \"aws_s3_bucket\" \"source\" {\n  peer = \"shared\"\n}\n")},
				{FileName: "case_a/positive_target.tf", Content: []byte("resource \"aws_s3_bucket\" \"target\" {\n  bucket = \"shared\"\n}\n")},
				{FileName: "case_b/positive_source.tf", Content: []byte("resource \"aws_s3_bucket\" \"source\" {\n  peer = \"shared\"\n}\n")},
			},
			Expected: []datadog.TestFinding{{
				ShortDescription: "Related resources",
				FileName:         "case_a/positive_source.tf",
				Line:             2,
				Severity:         "HIGH",
			}},
		},
	}

	mismatches, err := runRule(t.Context(), rule, emptyRuleTestSource{})
	require.NoError(t, err)
	require.Empty(t, mismatches)
}
