/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package tfengine

import (
	"encoding/json"
	"maps"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/config"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/stretchr/testify/require"
)

const dataPolicyRule = `package datadog

DatadogPolicy contains result if {
	d := input.document[i].data.aws_iam_policy_document[name]
	d.version == "2008-10-17"
	result := {
		"documentId": input.document[i].id,
		"resourceType": "aws_iam_policy_document",
		"resourceName": name,
		"searchKey": sprintf("data.aws_iam_policy_document[%s].version", [name]),
	}
}
`

// ignoreResourcesFixture is occurrenceFixture with a data source.
func ignoreResourcesFixture() map[string]string {
	files := maps.Clone(occurrenceFixture)
	files["stack-a/data.tf"] = `
data "aws_iam_policy_document" "legacy" {
  version = "2008-10-17"
}
`
	return files
}

// allFindings are the findings of ignoreResourcesFixture without entries, as
// "<rule> <file> <resource addresses> <caller dir>".
var allFindings = []string{
	"acl modules/bucket/main.tf module.bucket.aws_s3_bucket.this stack-a",
	"acl modules/bucket/main.tf module.bucket.aws_s3_bucket.this stack-b",
	"acl stack-a/main.tf aws_s3_bucket.counted[0] -",
	"acl stack-a/main.tf aws_s3_bucket.each[\"a\"] -",
	"acl stack-a/main.tf aws_s3_bucket.each[\"b\"] -",
	"acl stack-a/main.tf aws_s3_bucket.logs -",
	"acl stack-a/main.tf aws_s3_bucket.unknown -",
	"data stack-a/data.tf data.aws_iam_policy_document.legacy -",
}

func without(findings []string, dropped ...string) []string {
	out := make([]string, 0, len(findings))
	for _, f := range findings {
		if !strings.Contains(strings.Join(dropped, "\n")+"\n", f+"\n") {
			out = append(out, f)
		}
	}
	return out
}

func inspectIgnoringResources(
	t *testing.T, global []config.IacResourceEntry, ruleConfigs map[string]config.IacRuleConfig,
) []string {
	t.Helper()
	vulns, root := inspectFixture(t, ignoreResourcesFixture(), inspectorOpts{
		ignoreResources:  global,
		indexOccurrences: true,
		ruleConfigs:      ruleConfigs,
		queries: []model.QueryMetadata{{
			Query: "data_rule", Content: dataPolicyRule, InputData: "{}", Platform: "terraform",
			Metadata: map[string]interface{}{"id": "data-rule", "platform": "Terraform"}, Aggregation: 1,
		}},
	})
	return describeFindings(vulns, root)
}

func describeFindings(vulns []model.Vulnerability, root string) []string {
	out := make([]string, 0, len(vulns))
	for i := range vulns {
		v := &vulns[i]
		rule := strings.TrimSuffix(v.QueryID, "-rule")
		rel, _ := filepath.Rel(root, v.FileName)
		caller := "-"
		if v.ModuleAttribution != nil {
			caller = filepath.Dir(v.ModuleAttribution.CallSite.Filename)
		}
		addresses := make([]string, 0, len(v.ResourceOccurrences))
		for _, o := range v.ResourceOccurrences {
			addresses = append(addresses, o.Terraform.Address)
		}
		out = append(out, rule+" "+filepath.ToSlash(rel)+" "+strings.Join(addresses, ",")+" "+caller)
	}
	sort.Strings(out)
	return out
}

func entries(ids ...string) []config.IacResourceEntry {
	out := make([]config.IacResourceEntry, len(ids))
	for i, id := range ids {
		out[i] = mustEntry(id)
	}
	return out
}

func TestInspect_IgnoreResources(t *testing.T) {
	tests := map[string]struct {
		global      []config.IacResourceEntry
		ruleConfigs map[string]config.IacRuleConfig
		dropped     []string
	}{
		"no entry":               {},
		"entry matching nothing": {global: entries("aws_s3_bucket.nothing", "module.nothing")},
		"plain resource": {
			global:  entries("aws_s3_bucket.logs"),
			dropped: []string{"acl stack-a/main.tf aws_s3_bucket.logs -"},
		},
		"for_each instance": {
			global:  entries(`aws_s3_bucket.each["a"]`),
			dropped: []string{"acl stack-a/main.tf aws_s3_bucket.each[\"a\"] -"},
		},
		"every instance listed": {
			global:  entries(`aws_s3_bucket.each["a"]`, `aws_s3_bucket.each["b"]`),
			dropped: []string{"acl stack-a/main.tf aws_s3_bucket.each[\"a\"] -", "acl stack-a/main.tf aws_s3_bucket.each[\"b\"] -"},
		},
		"all instances": {
			global:  entries("aws_s3_bucket.each[*]"),
			dropped: []string{"acl stack-a/main.tf aws_s3_bucket.each[\"a\"] -", "acl stack-a/main.tf aws_s3_bucket.each[\"b\"] -"},
		},
		"count index": {
			global:  entries("aws_s3_bucket.counted[0]"),
			dropped: []string{"acl stack-a/main.tf aws_s3_bucket.counted[0] -"},
		},
		"other count index": {global: entries("aws_s3_bucket.counted[1]")},
		// The for_each of unknown cannot be evaluated: no key names its instances.
		"keyed entry on an unknown instance set": {global: entries(`aws_s3_bucket.unknown["x"]`)},
		"unkeyed entry on an unknown instance set": {
			global:  entries("aws_s3_bucket.unknown"),
			dropped: []string{"acl stack-a/main.tf aws_s3_bucket.unknown -"},
		},
		// A root resource pattern never matches a module's resources.
		"type wildcard": {
			global: entries("aws_s3_bucket.*"),
			dropped: []string{
				"acl stack-a/main.tf aws_s3_bucket.counted[0] -", "acl stack-a/main.tf aws_s3_bucket.each[\"a\"] -", "acl stack-a/main.tf aws_s3_bucket.each[\"b\"] -",
				"acl stack-a/main.tf aws_s3_bucket.logs -", "acl stack-a/main.tf aws_s3_bucket.unknown -",
			},
		},
		"name wildcard on any type": {
			global:  entries("*.l*s"),
			dropped: []string{"acl stack-a/main.tf aws_s3_bucket.logs -"},
		},
		"module prefix covers every caller": {
			global:  entries("module.bucket"),
			dropped: []string{"acl modules/bucket/main.tf module.bucket.aws_s3_bucket.this stack-a", "acl modules/bucket/main.tf module.bucket.aws_s3_bucket.this stack-b"},
		},
		"any depth": {
			global: entries("**.aws_s3_bucket.*"),
			dropped: []string{
				"acl modules/bucket/main.tf module.bucket.aws_s3_bucket.this stack-a", "acl modules/bucket/main.tf module.bucket.aws_s3_bucket.this stack-b",
				"acl stack-a/main.tf aws_s3_bucket.counted[0] -", "acl stack-a/main.tf aws_s3_bucket.each[\"a\"] -", "acl stack-a/main.tf aws_s3_bucket.each[\"b\"] -",
				"acl stack-a/main.tf aws_s3_bucket.logs -", "acl stack-a/main.tf aws_s3_bucket.unknown -",
			},
		},
		"module resource": {
			global:  entries("module.*.aws_s3_bucket.this"),
			dropped: []string{"acl modules/bucket/main.tf module.bucket.aws_s3_bucket.this stack-a", "acl modules/bucket/main.tf module.bucket.aws_s3_bucket.this stack-b"},
		},
		"data source": {
			global:  entries("data.aws_iam_policy_document.legacy"),
			dropped: []string{"data stack-a/data.tf data.aws_iam_policy_document.legacy -"},
		},
		"managed resource pattern does not match a data source": {global: entries("aws_iam_policy_document.legacy")},
		"rule entry": {
			ruleConfigs: map[string]config.IacRuleConfig{"acl-rule": {IgnoreResources: entries("aws_s3_bucket.logs", "data.aws_iam_policy_document.legacy")}},
			dropped:     []string{"acl stack-a/main.tf aws_s3_bucket.logs -"},
		},
		"rule entry of another rule": {
			ruleConfigs: map[string]config.IacRuleConfig{"other-rule": {IgnoreResources: entries("aws_s3_bucket.logs")}},
		},
		// Each root evaluates the module apart: the caller's root directory or
		// file decides whether an entry with paths applies.
		"paths scope a module entry to one caller": {
			global:  []config.IacResourceEntry{mustEntry("module.bucket", "**/stack-b/**")},
			dropped: []string{"acl modules/bucket/main.tf module.bucket.aws_s3_bucket.this stack-b"},
		},
		"paths matching the module file apply to every caller": {
			global:  []config.IacResourceEntry{mustEntry("module.bucket", "**/modules/bucket/main.tf")},
			dropped: []string{"acl modules/bucket/main.tf module.bucket.aws_s3_bucket.this stack-a", "acl modules/bucket/main.tf module.bucket.aws_s3_bucket.this stack-b"},
		},
		"paths not matching": {
			global: []config.IacResourceEntry{mustEntry("aws_s3_bucket.logs", "**/stack-b/**")},
		},
		"paths matching the file": {
			global:  []config.IacResourceEntry{mustEntry("aws_s3_bucket.logs", "**/stack-a/main.tf")},
			dropped: []string{"acl stack-a/main.tf aws_s3_bucket.logs -"},
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			require.Equal(t, without(allFindings, tc.dropped...), inspectIgnoringResources(t, tc.global, tc.ruleConfigs))
		})
	}
}

// An entry that matches nothing changes neither the findings nor the
// inventory.
func TestInspect_IgnoreResourcesKeepsInventory(t *testing.T) {
	scan := func(ignore []config.IacResourceEntry) ([]string, []string) {
		sink := &collectingSink{}
		vulns, root := inspectFixture(t, ignoreResourcesFixture(), inspectorOpts{inventory: sink, ignoreResources: ignore})
		require.Empty(t, sink.failure)
		return comparableFindings(vulns), inventoryRows(t, sink, root)
	}
	findings, rows := scan(nil)
	require.NotEmpty(t, rows)
	ignoredFindings, ignoredRows := scan(entries("aws_s3_bucket.nothing"))
	require.Equal(t, findings, ignoredFindings)
	require.Equal(t, rows, ignoredRows)
}

// inventoryRows encodes the rows of an inventory, sorted, with their paths made
// relative to root: two scans of one fixture copied in two directories list
// the same rows. The paths are made relative before encoding, where JSON would
// escape the separators of a Windows path.
func inventoryRows(t *testing.T, sink *collectingSink, root string) []string {
	t.Helper()
	rows := make([]string, 0, len(sink.rows))
	for i := range sink.rows {
		row := sink.rows[i]
		row.CodeLocationFilename = relativeTo(t, root, row.CodeLocationFilename)
		row.TerraformRootModule = relativeTo(t, root, row.TerraformRootModule)
		encoded, err := json.Marshal(&row)
		require.NoError(t, err)
		rows = append(rows, string(encoded))
	}
	sort.Strings(rows)
	return rows
}

func relativeTo(t *testing.T, root, path string) string {
	t.Helper()
	if !filepath.IsAbs(path) {
		return filepath.ToSlash(path)
	}
	rel, err := filepath.Rel(root, path)
	require.NoError(t, err)
	return filepath.ToSlash(rel)
}

// genericRule reports any resource with a byte_length of 4, whatever its type:
// it names no type, so module evaluation does not target random_id.
const genericRule = `package datadog

DatadogPolicy contains result if {
	r := input.document[i].resource[typ][name]
	r.byte_length == 4
	result := {
		"documentId": input.document[i].id,
		"resourceType": typ,
		"resourceName": name,
		"searchKey": sprintf("%s[%s].byte_length", [typ, name]),
	}
}
`

// A generic rule can report a root resource of a type no rule names. With
// resource settings, such resources are indexed as an inventory would, so the
// finding has its address: ignore-resources drops it and only-resources keeps it.
func TestInspect_ResourceSettingsCoverGenericRuleFindings(t *testing.T) {
	files := map[string]string{
		"stack/main.tf": `
resource "aws_s3_bucket" "logs" {
  acl = "public-read"
}

resource "random_id" "this" {
  byte_length = 4
}
`,
	}
	scan := func(ignore, only []config.IacResourceEntry) []string {
		vulns, root := inspectFixture(t, files, inspectorOpts{
			ignoreResources: ignore,
			onlyResources:   only,
			queries: []model.QueryMetadata{{
				Query: "generic_rule", Content: genericRule, InputData: "{}", Platform: "terraform",
				Metadata: map[string]interface{}{"id": "generic-rule", "platform": "Terraform"}, Aggregation: 1,
			}},
		})
		return describeFindings(vulns, root)
	}
	require.Equal(t, []string{
		"acl stack/main.tf  -",
		"generic stack/main.tf  -",
	}, scan(nil, nil))
	require.Equal(t, []string{"acl stack/main.tf aws_s3_bucket.logs -"}, scan(entries("random_id.this"), nil))
	require.Equal(t, []string{"generic stack/main.tf random_id.this -"}, scan(nil, entries("random_id.*")))
	require.Equal(t, []string{
		"acl stack/main.tf aws_s3_bucket.logs -",
		"generic stack/main.tf random_id.this -",
	}, scan(nil, entries("**")))
}

// A repository declaring no resource any rule names evaluates no root for the
// findings; with resource settings its roots are still indexed.
func TestInspect_ResourceSettingsCoverRootsNoRuleTargets(t *testing.T) {
	files := map[string]string{"stack/main.tf": "resource \"random_id\" \"this\" {\n  byte_length = 4\n}\n"}
	scan := func(ignore, only []config.IacResourceEntry) []string {
		vulns, root := inspectFixture(t, files, inspectorOpts{
			ignoreResources: ignore,
			onlyResources:   only,
			queries: []model.QueryMetadata{{
				Query: "generic_rule", Content: genericRule, InputData: "{}", Platform: "terraform",
				Metadata: map[string]interface{}{"id": "generic-rule", "platform": "Terraform"}, Aggregation: 1,
			}},
		})
		var out []string
		for _, f := range describeFindings(vulns, root) {
			if strings.HasPrefix(f, "generic ") {
				out = append(out, f)
			}
		}
		return out
	}
	require.Equal(t, []string{"generic stack/main.tf  -"}, scan(nil, nil))
	require.Empty(t, scan(entries("random_id.this"), nil))
	require.Equal(t, []string{"generic stack/main.tf random_id.this -"}, scan(nil, entries("**")))
}

// mustEntry returns the entry of a pattern, as the configuration parses it.
func mustEntry(resourceID string, paths ...string) config.IacResourceEntry {
	e, err := config.NewIacResourceEntry(resourceID, paths...)
	if err != nil {
		panic(err)
	}
	return e
}
