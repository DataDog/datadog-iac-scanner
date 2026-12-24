package main

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/DataDog/datadog-iac-scanner/pkg/datadog"
	"github.com/DataDog/datadog-iac-scanner/pkg/engine/source"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
)

type stubRuleLibSource struct{}

func (stubRuleLibSource) GetQueries(context.Context, *source.QueryInspectorParameters) ([]model.QueryMetadata, error) {
	return nil, nil
}

func (stubRuleLibSource) GetQueryLibrary(_ context.Context, platform string) (source.RegoLibraries, error) {
	switch platform {
	case "common":
		return source.RegoLibraries{LibraryCode: "package generic.common\nimport rego.v1\n", LibraryInputData: "{}"}, nil
	case "terraform":
		return source.RegoLibraries{LibraryCode: "package generic.terraform\nimport rego.v1\n", LibraryInputData: "{}"}, nil
	case "dockerfile":
		return source.RegoLibraries{LibraryCode: "package generic.dockerfile\nimport rego.v1\n", LibraryInputData: "{}"}, nil
	default:
		return source.RegoLibraries{LibraryCode: "package generic.other\nimport rego.v1\n", LibraryInputData: "{}"}, nil
	}
}

func TestRunSelectedRules_ParallelAndDeterministic(t *testing.T) {
	tfRule := `package datadog
import rego.v1
DatadogPolicy contains result if {
	some i, name
	bucket := input.document[i].resource.aws_s3_bucket[name]
	bucket.acl == "public-read"
	result := {
		"documentId": input.document[i].id,
		"resourceType": "aws_s3_bucket",
		"resourceName": name,
		"searchKey": sprintf("aws_s3_bucket[%s].acl", [name]),
	}
}`
	dockerRule := `package datadog
import rego.v1
DatadogPolicy contains result if {
	some i
	cmd := input.document[i].command[_][_]
	cmd.Cmd == "from"
	contains(cmd.Value[0], ":latest")
	result := {
		"documentId": input.document[i].id,
		"searchKey": sprintf("FROM={{%s}}", [cmd.Value[0]]),
	}
}`

	selected := []*datadog.Rule{
		{
			ID:               "tf-pass",
			Name:             "tf-pass",
			ShortDescription: "Public bucket",
			Platform:         "Terraform",
			Severity:         "HIGH",
			IsPublished:      true,
			RegoQuery:        []byte(tfRule),
			Tests: &datadog.RuleTests{
				Files: []datadog.TestFile{
					{FileName: "positive1.tf", Content: []byte("resource \"aws_s3_bucket\" \"b\" {\n  acl = \"public-read\"\n}\n")},
					{FileName: "negative1.tf", Content: []byte("resource \"aws_s3_bucket\" \"b\" {\n  acl = \"private\"\n}\n")},
				},
				Expected: []datadog.TestFinding{
					{ShortDescription: "Public bucket", Severity: "HIGH", Line: 2, FileName: "positive1.tf"},
				},
			},
		},
		{
			ID:               "docker-pass",
			Name:             "docker-pass",
			ShortDescription: "Latest tag",
			Platform:         "Dockerfile",
			Severity:         "MEDIUM",
			IsPublished:      true,
			RegoQuery:        []byte(dockerRule),
			Tests: &datadog.RuleTests{
				Files: []datadog.TestFile{
					{FileName: "positive1.Dockerfile", Content: []byte("FROM alpine:latest\n")},
				},
				Expected: []datadog.TestFinding{
					{ShortDescription: "Latest tag", Severity: "MEDIUM", Line: 1, FileName: "positive1.Dockerfile"},
				},
			},
		},
		{
			ID:               "tf-mismatch",
			Name:             "tf-mismatch",
			ShortDescription: "Public bucket",
			Platform:         "Terraform",
			Severity:         "HIGH",
			IsPublished:      true,
			RegoQuery:        []byte(tfRule),
			Tests: &datadog.RuleTests{
				Files: []datadog.TestFile{
					{FileName: "negative1.tf", Content: []byte("resource \"aws_s3_bucket\" \"b\" {\n  acl = \"public-read\"\n}\n")},
				},
			},
		},
	}

	results, allPass, err := runSelectedRules(t.Context(), selected, stubRuleLibSource{})
	require.NoError(t, err)
	require.False(t, allPass)
	require.Len(t, results, 3)
	require.Equal(t, "tf-pass", results[0].id)
	require.Empty(t, results[0].mismatches)
	require.Equal(t, "docker-pass", results[1].id)
	require.Empty(t, results[1].mismatches)
	require.Equal(t, "tf-mismatch", results[2].id)
	require.NotEmpty(t, results[2].mismatches)
}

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
