package test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"

	"github.com/DataDog/datadog-iac-scanner/pkg/featureflags"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/scan"
	testhelpers "github.com/DataDog/datadog-iac-scanner/test"
)

// legacyFixtures are the paths the legacy SARIF comparison scans: Terraform in HCL,
// JSON and OpenTofu, variables files, data sources, an address declared twice,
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
	filepath.Join("..", "fixtures", "test_terraform_variables"),
	filepath.Join("..", "fixtures", "test_terraform_data_source"),
	filepath.Join("..", "fixtures", "test-tf-parentheses"),
	scopedRulesDir,
	conformanceCase("3", "C1_count"), conformanceCase("3", "C4_for_each_keys"), conformanceCase("3", "C5_unknown_count"),
	conformanceCase("5", "N1_blocks"), conformanceCase("8", "DS1_policy_document"), conformanceCase("9", "M4_module_keys"),
	conformanceCase("12", "PL6_replace_delete"), conformanceCase("12", "PL17_outputs"),
}

// conformanceCase is the directory of a case of testdata/conformance.
func conformanceCase(group, name string) string {
	return filepath.Join("..", "..", "testdata", "conformance", group, name)
}

// legacyTerraformRules are the names of the legacy Terraform rules of
// testdata/rules/terraform, each of which must find something. Three read the
// types the seed results rules read, on the same fixtures, so results rules that
// drop or change any one legacy Terraform rule show in the comparison.
var legacyTerraformRules = []string{
	"Team tag missing on AWS resource",
	"EBS volume not encrypted",
	"S3 bucket ACL allows public read",
	"Security group open to the internet",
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
	raw, err := os.ReadFile(filepath.Join(params.OutputPath, "kics-result.sarif"))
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

// locationsDir holds a configuration per way a finding is placed in Terraform
// and Terraform JSON: a wrong or missing attribute, at the top or nested, in a
// list of blocks, a map, a dynamic block, an override file, a counted or
// for_each resource, a module call, a multi-line value and the ignore comments
// above them, and a resource that reads a file of its module, an attribute of
// the instances it iterates or of a data source, which no plan of the
// configuration knows.
var locationsDir = filepath.Join("fixtures", "locations")

// locationDifferences are the findings of the location comparison a results
// rule places otherwise than its legacy twin, by "<file> <rule>", each more
// precise than the legacy one: the legacy rule finds nothing in a dynamic block
// of Terraform JSON, and places an item of a JSON object on the line of the
// attribute that holds it, where a results finding is on the item's line, as
// in HCL. The list can only shrink: an entry whose findings agree fails the
// test.
var locationDifferences = map[string]bool{
	"j06_map_key/main.tf.json Location data_input_bad":  true,
	"j09_dynamic/main.tf.json Location sg_ingress_open": true,
}

// Test_E2EResultsFindingsPlacedAsLegacy scans the configurations of
// locationsDir with legacy rules alone, then with results rules alone that each
// find what one legacy rule finds, under the same id. Each finding of a results
// rule must be where its legacy twin's is, as SARIF reports it: its file, its
// region, the module call reaching it and where in the module it is, its
// resource, whether it is suppressed and its fingerprint. Fixes are compared by
// the tests of fixes: a results fix is never offered in Terraform JSON.
func Test_E2EResultsFindingsPlacedAsLegacy(t *testing.T) {
	legacy := placedFindings(t, filepath.Join("testdata", "rules", "locations", "legacy"))
	results := placedFindings(t, filepath.Join("testdata", "rules", "locations", "results"))
	require.NotEmpty(t, legacy)
	for key := range locationDifferences {
		require.NotEqual(t, legacy[key], results[key], "%s is placed as legacy places it: drop it from locationDifferences", key)
		delete(legacy, key)
		delete(results, key)
	}
	require.Equal(t, legacy, results)
}

// placedFindings scans locationsDir with the rules of dir and describes where
// SARIF places each finding, by "<file> <rule>", sorted.
func placedFindings(t *testing.T, dir string) map[string][]string {
	t.Helper()
	params, ctx := scan.GetDefaultParameters(context.Background(), "")
	params.Path = []string{locationsDir}
	params.OutputPath = t.TempDir()
	params.QueriesPath = []string{mustAbs(t, dir)}
	// As the CLI does: the call sites of the modules are named from it.
	params.RepoPath = mustAbs(t, ".")
	params.ChangedDefaultQueryPath = true
	params.SCIInfo = model.SCIInfo{
		RepositoryCommitInfo: model.RepositoryCommitInfo{RepositoryUrl: "test/url", CommitSHA: "test/hash", Branch: "test/branch"},
	}
	params.FlagEvaluator = featureflags.NewLocalEvaluator()
	_, err := executeScan(ctx, params)
	require.NoError(t, err)
	raw, err := os.ReadFile(filepath.Join(params.OutputPath, "kics-result.sarif"))
	require.NoError(t, err)
	base := filepath.ToSlash(locationsDir) + "/"
	out := map[string][]string{}
	for _, r := range gjson.GetBytes(raw, "runs.0.results").Array() {
		loc := r.Get("locations.0.physicalLocation")
		_, file, _ := strings.Cut(loc.Get("artifactLocation.uri").String(), base)
		var name, source string
		for _, tag := range r.Get("properties.tags").Array() {
			if v, ok := strings.CutPrefix(tag.String(), "IAC_RESOURCE_NAME:"); ok {
				name = v
			}
			if v, ok := strings.CutPrefix(tag.String(), "DATADOG_TERRAFORM_SOURCE:"); ok {
				source = v
			}
		}
		module := r.Get("properties.module")
		key := file + " " + r.Get("ruleId").String()
		out[key] = append(out[key], strings.Join([]string{
			loc.Get("region").Raw, name, source, "suppressed=" + r.Get("suppressions.#").String(),
			module.Get("code_location").Raw, module.Get("module_path").Raw,
			r.Get("partialFingerprints.DATADOG_FINGERPRINT").String(),
		}, " "))
	}
	for _, v := range out {
		slices.Sort(v)
	}
	return out
}
