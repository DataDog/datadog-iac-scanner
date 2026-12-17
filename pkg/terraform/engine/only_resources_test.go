/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package tfengine

import (
	"sort"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/config"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/stretchr/testify/require"
)

// variableRule raises findings on variable blocks, which stand for no resource.
const variableRule = `package datadog

DatadogPolicy contains result if {
	v := input.document[i].variable[name]
	not v.description
	result := {
		"documentId": input.document[i].id,
		"resourceType": "variable",
		"resourceName": name,
		"searchKey": sprintf("variable[%s]", [name]),
	}
}
`

// variableFindings are the findings of variableRule on the fixture.
var variableFindings = []string{"variable modules/bucket/main.tf  -", "variable stack-a/main.tf  -"}

func inspectOnlyResources(
	t *testing.T, only, ignore []config.IacResourceEntry, ruleConfigs map[string]config.IacRuleConfig,
) []string {
	t.Helper()
	vulns, root := inspectFixture(t, ignoreResourcesFixture(), inspectorOpts{
		indexOccurrences: true,
		ignoreResources:  ignore,
		onlyResources:    only,
		ruleConfigs:      ruleConfigs,
		queries: []model.QueryMetadata{
			{
				Query: "data_rule", Content: dataPolicyRule, InputData: "{}", Platform: "terraform",
				Metadata: map[string]interface{}{"id": "data-rule", "platform": "Terraform"}, Aggregation: 1,
			},
			{
				Query: "variable_rule", Content: variableRule, InputData: "{}", Platform: "terraform",
				Metadata: map[string]interface{}{"id": "variable-rule", "platform": "Terraform"}, Aggregation: 1,
			},
		},
	})
	return describeFindings(vulns, root)
}

func TestInspect_OnlyResources(t *testing.T) {
	everything := append(append([]string{}, allFindings...), variableFindings...)
	keep := func(kept ...string) []string { return kept }
	tests := map[string]struct {
		only, ignore []config.IacResourceEntry
		ruleConfigs  map[string]config.IacRuleConfig
		want         []string
	}{
		"no entry": {want: sortedCopy(everything)},
		// The variable block stands for no resource: it is dropped as soon as
		// only-resources applies.
		"plain resource": {
			only: entries("aws_s3_bucket.logs"),
			want: keep("acl stack-a/main.tf aws_s3_bucket.logs -"),
		},
		"for_each instance": {
			only: entries(`aws_s3_bucket.each["a"]`),
			want: keep("acl stack-a/main.tf aws_s3_bucket.each[\"a\"] -"),
		},
		"count index": {
			only: entries("aws_s3_bucket.counted[0]"),
			want: keep("acl stack-a/main.tf aws_s3_bucket.counted[0] -"),
		},
		// The for_each of unknown cannot be evaluated: a keyed entry of its
		// declaration may name one of its instances, so the finding is kept.
		"keyed entry on an unknown instance set": {
			only: entries(`aws_s3_bucket.unknown["x"]`),
			want: keep("acl stack-a/main.tf aws_s3_bucket.unknown -"),
		},
		"module prefix covers every caller": {
			only: entries("module.bucket"),
			want: keep(
				"acl modules/bucket/main.tf module.bucket.aws_s3_bucket.this stack-a",
				"acl modules/bucket/main.tf module.bucket.aws_s3_bucket.this stack-b",
			),
		},
		"any depth": {
			only: entries("**.module.bucket.**", "**.data.*.*"),
			want: keep(
				"acl modules/bucket/main.tf module.bucket.aws_s3_bucket.this stack-a",
				"acl modules/bucket/main.tf module.bucket.aws_s3_bucket.this stack-b",
				"data stack-a/data.tf data.aws_iam_policy_document.legacy -",
			),
		},
		"paths scope a module entry to one caller": {
			only: []config.IacResourceEntry{mustEntry("module.bucket", "**/stack-b/**")},
			want: keep("acl modules/bucket/main.tf module.bucket.aws_s3_bucket.this stack-b"),
		},
		"data source": {
			only: entries("data.aws_iam_policy_document.legacy"),
			want: keep("data stack-a/data.tf data.aws_iam_policy_document.legacy -"),
		},
		"ignore wins over only": {
			only:   entries("module.bucket", "aws_s3_bucket.logs"),
			ignore: entries("module.bucket"),
			want:   keep("acl stack-a/main.tf aws_s3_bucket.logs -"),
		},
		// Rule entries only restrict their rule: the variable finding of
		// another rule stays.
		"rule entry": {
			ruleConfigs: map[string]config.IacRuleConfig{"acl-rule": {OnlyResources: entries("aws_s3_bucket.logs")}},
			want: append(keep(
				"acl stack-a/main.tf aws_s3_bucket.logs -",
				"data stack-a/data.tf data.aws_iam_policy_document.legacy -",
			), variableFindings...),
		},
		"global and rule entries both restrict": {
			only:        entries("aws_s3_bucket.*", "data.*.*"),
			ruleConfigs: map[string]config.IacRuleConfig{"acl-rule": {OnlyResources: entries(`aws_s3_bucket.each["b"]`, "module.bucket")}},
			want: keep(
				"acl stack-a/main.tf aws_s3_bucket.each[\"b\"] -",
				"data stack-a/data.tf data.aws_iam_policy_document.legacy -",
			),
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			require.Equal(t, sortedCopy(tc.want), inspectOnlyResources(t, tc.only, tc.ignore, tc.ruleConfigs))
		})
	}
}

// Entries covering every resource of the fixture change neither its findings, which
// all stand for a resource, nor the inventory.
func TestInspect_OnlyResourcesKeepsInventory(t *testing.T) {
	scan := func(only []config.IacResourceEntry) (findings, rows []string) {
		sink := &collectingSink{}
		vulns, root := inspectFixture(t, ignoreResourcesFixture(), inspectorOpts{inventory: sink, onlyResources: only})
		require.Empty(t, sink.failure)
		return comparableFindings(vulns), inventoryRows(t, sink, root)
	}
	findings, rows := scan(nil)
	require.NotEmpty(t, rows)
	onlyFindings, onlyRows := scan(entries("aws_s3_bucket.*", "module.*", "data.*.*"))
	require.Equal(t, findings, onlyFindings)
	require.Equal(t, rows, onlyRows)
}

func sortedCopy(in []string) []string {
	out := append([]string{}, in...)
	sort.Strings(out)
	return out
}
