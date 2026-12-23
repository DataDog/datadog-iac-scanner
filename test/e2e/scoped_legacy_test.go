package test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/DataDog/datadog-iac-scanner/pkg/featureflags"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/scan"
	testhelpers "github.com/DataDog/datadog-iac-scanner/test"
)

// legacyFixtures are the paths the legacy SARIF comparison scans: Terraform in HCL,
// JSON and OpenTofu, variables files, data sources, an address declared twice,
// a CloudWatch metric filter whose pattern holds a %regex%,
// Kubernetes and CI/CD, the configurations of the seed results rules, and the
// conformance cases of counts, instance keys, blocks, data sources, module
// keys, a replaced instance and outputs.
var legacyFixtures = []string{
	filepath.Join("fixtures", "determinism"),
	filepath.Join("fixtures", "no-exclusions.tf"),
	filepath.Join("fixtures", "inline-disabled-rule.tf"),
	filepath.Join("fixtures", "positive.tf.json"),
	filepath.Join("fixtures", "positive.tofu"),
	filepath.Join("fixtures", "address-declared-twice"),
	filepath.Join("fixtures", "cloudwatch-regex-filter"),
	filepath.Join("..", "fixtures", "test_terraform_variables"),
	filepath.Join("..", "fixtures", "test_terraform_data_source"),
	filepath.Join("..", "fixtures", "test-tf-parentheses"),
	scopedRulesDir,
	conformanceCase("instance_keys", "count"), conformanceCase("instance_keys", "for_each_keys"),
	conformanceCase("instance_keys", "unknown_count"), conformanceCase("blocks", "repeated_blocks"),
	conformanceCase("data_sources", "policy_document"), conformanceCase("modules", "instance_keys"),
	conformanceCase("plans", "replace_and_delete"), conformanceCase("plans", "outputs"),
}

// conformanceCase is the directory of a case of testdata/conformance.
func conformanceCase(group, name string) string {
	return filepath.Join("..", "..", "testdata", "conformance", group, name)
}

// legacyTerraformRules are the names of the legacy Terraform rules of
// testdata/rules/terraform, each of which must find something. Three read the
// types the seed results rules read, on the same fixtures, so results rules that
// drop or change any one legacy Terraform rule show in the comparison. The
// CloudWatch rule reads the parsed pattern of a metric filter, and finds the
// %regex% one only because the filter grammar reads %regex% values.
var legacyTerraformRules = []string{
	"Team tag missing on AWS resource",
	"EBS volume not encrypted",
	"S3 bucket ACL allows public read",
	"Security group open to the internet",
	"CloudWatch VPC changes alarm missing",
}

// Test_E2ELegacySARIFUnchangedByResultsRules scans the legacy fixtures with the
// legacy rules alone, as main does, and beside the seed results rules, an
// inventory written in both. With the results rules, the configurations are
// decoded into units and the seed rules find their positive fixtures. Once the
// results of the seed rules and their descriptors are dropped, and the scan
// duration, the two reports must be the same bytes, and so must the inventories,
// but for the findings of the seed rules, which link to no row.
func Test_E2ELegacySARIFUnchangedByResultsRules(t *testing.T) {
	testhelpers.RequireConformancePlans(t)
	var legacyRules []string
	for _, dir := range []string{"terraform", "k8s", "cicd"} {
		legacyRules = append(legacyRules, mustAbs(t, filepath.Join("testdata", "rules", dir)))
	}
	off := legacySARIF(t, legacyRules)
	on := legacySARIF(t, append([]string{mustAbs(t, scopedRulesDir)}, legacyRules...))
	require.Zero(t, off.seeds)
	require.Positive(t, on.seeds, "the seed rules must find their positive fixtures")
	for _, rule := range legacyTerraformRules {
		require.Contains(t, off.legacy, `"ruleId": "`+rule+`"`, "each legacy Terraform rule must find something")
	}
	require.Equal(t, off.legacy, on.legacy)
	require.Equal(t, off.inventory, on.inventory)
	require.Equal(t, off.unlinked+on.seeds-off.seeds, on.unlinked)
}

// legacyReport is a SARIF report split in two: the number of results of the seed
// rules, and the rest of the report as indented JSON. inventory is the inventory
// the scan wrote, without its count of findings it links to no row, unlinked.
type legacyReport struct {
	seeds     int
	legacy    string
	inventory string
	unlinked  int
}

func legacySARIF(t *testing.T, queries []string) legacyReport {
	t.Helper()
	params, ctx := scan.GetDefaultParameters(context.Background(), "")
	params.Path = legacyFixtures
	params.OutputPath = t.TempDir()
	params.InventoryPath = filepath.Join(t.TempDir(), "inventory.json")
	params.QueriesPath = queries
	params.ChangedDefaultQueryPath = true
	params.SCIInfo = model.SCIInfo{
		RepositoryCommitInfo: model.RepositoryCommitInfo{RepositoryUrl: "test/url", CommitSHA: "test/hash", Branch: "test/branch"},
	}
	params.FlagEvaluator = featureflags.NewLocalEvaluator()
	_, err := executeScan(ctx, params)
	require.NoError(t, err)
	raw, err := os.ReadFile(filepath.Join(params.OutputPath, "datadog-iac-scanner-result.sarif"))
	require.NoError(t, err)
	raw = regexp.MustCompile(`DATADOG_EXECUTION_TIME_SECS:[0-9.]+`).ReplaceAll(raw, []byte("DATADOG_EXECUTION_TIME_SECS:0"))

	var report map[string]any
	require.NoError(t, json.Unmarshal(raw, &report))
	run := report["runs"].([]any)[0].(map[string]any)
	isSeed := func(x any) bool {
		m, _ := x.(map[string]any)
		id, _ := m["ruleId"].(string)
		if id == "" {
			id, _ = m["id"].(string)
		}
		return strings.HasPrefix(id, "Seed ") || strings.HasPrefix(id, "seed-")
	}
	driver := run["tool"].(map[string]any)["driver"].(map[string]any)
	rules, _ := driver["rules"].([]any)
	var out legacyReport
	results, _ := run["results"].([]any)
	kept := []any{}
	for _, r := range results {
		if isSeed(r) {
			out.seeds++
			continue
		}
		// The index of a rule moves with the seed rules before it: name the
		// rule it points at instead.
		m := r.(map[string]any)
		if i, ok := m["ruleIndex"].(float64); ok && int(i) < len(rules) {
			m["ruleIndex"] = rules[int(i)].(map[string]any)["id"]
		}
		kept = append(kept, r)
	}
	run["results"] = kept
	keptRules := []any{}
	for _, r := range rules {
		if !isSeed(r) {
			keptRules = append(keptRules, r)
		}
	}
	driver["rules"] = keptRules
	legacy, err := json.MarshalIndent(report, "", " ")
	require.NoError(t, err)
	out.legacy = string(legacy)
	// The scan's id and time differ on each run. The findings of results rules
	// are not linked to inventory rows yet, so they are counted apart.
	raw, err = os.ReadFile(params.InventoryPath)
	require.NoError(t, err)
	var inventory map[string]any
	require.NoError(t, json.Unmarshal(raw, &inventory))
	delete(inventory, "scan_id")
	delete(inventory, "scanned_at")
	stats := inventory["stats"].(map[string]any)
	out.unlinked = int(stats["findings_unlinked"].(float64))
	delete(stats, "findings_unlinked")
	raw, err = json.MarshalIndent(inventory, "", " ")
	require.NoError(t, err)
	out.inventory = string(raw)
	return out
}
