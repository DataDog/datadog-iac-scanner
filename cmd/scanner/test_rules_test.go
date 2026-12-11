package main

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/DataDog/datadog-iac-scanner/pkg/datadog"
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

// TestScopedFixtureGroup_NestedSiblingIsStaged: a nested fixture's sibling file is part of its
// configuration, so it is staged with the fixture to be parsed.
func TestScopedFixtureGroup_NestedSiblingIsStaged(t *testing.T) {
	group := []datadog.TestFile{{FileName: "case/positive.tf", Content: []byte("resource \"aws_s3_bucket\" \"b\" {}\n")}}
	support := []datadog.TestFile{
		{FileName: "case/main.tf", Content: []byte("resource \"aws_s3_bucket\" \"c\" {}\n")},
		{FileName: "shared/unused.tf", Content: []byte("resource \"aws_s3_bucket\" \"u\" {}\n")},
	}
	dir := t.TempDir()
	staged, err := writeScopedFixtureGroup(dir, group, support)
	require.NoError(t, err)
	var names []string
	for _, p := range staged {
		rel, err := filepath.Rel(dir, p)
		require.NoError(t, err)
		names = append(names, filepath.ToSlash(rel))
	}
	require.Contains(t, names, "case/main.tf")
	require.Contains(t, names, "case/positive.tf")
	require.NotContains(t, names, "shared/unused.tf")
}
