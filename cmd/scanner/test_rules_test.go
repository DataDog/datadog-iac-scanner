package main

import (
	"context"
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

// test-rules validates every rule and library it tests: none of them carries a
// proof of validation to its inspector.
func TestTestRulesValidatesEveryRule(t *testing.T) {
	query := source.ConvertRule(&datadog.Rule{ID: "rule", Name: "rule", ValidatedBy: "proof"})
	require.Empty(t, query.ValidatedBy)
	src := &singleRuleSource{query: &query, librarySource: provedLibrarySource{}}
	lib, err := src.GetQueryLibrary(t.Context(), "terraform_policy")
	require.NoError(t, err)
	require.Empty(t, lib.ValidatedBy)
}

// provedLibrarySource serves every library with a proof of validation.
type provedLibrarySource struct{}

func (provedLibrarySource) GetQueries(context.Context, *source.QueryInspectorParameters) ([]model.QueryMetadata, error) {
	return nil, nil
}

func (provedLibrarySource) GetQueryLibrary(context.Context, string) (source.RegoLibraries, error) {
	return source.RegoLibraries{LibraryCode: "package datadog.policy", ValidatedBy: "proof"}, nil
}
