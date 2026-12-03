package test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/datadog"
	"github.com/DataDog/datadog-iac-scanner/pkg/engine/source"
	"github.com/DataDog/datadog-iac-scanner/pkg/featureflags"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/printer"
	"github.com/DataDog/datadog-iac-scanner/pkg/scan"
	"github.com/stretchr/testify/require"
)

func executeScan(ctx context.Context, params *scan.Parameters, opts ...scan.ClientOption) (scan.ScanMetadata, error) {
	client, err := scan.NewClient(ctx, params, printer.NewPrinter(), opts...)
	if err != nil {
		return scan.ScanMetadata{}, err
	}
	return client.PerformScan(ctx)
}

func mustAbs(t *testing.T, p string) string {
	t.Helper()
	abs, err := filepath.Abs(p)
	require.NoError(t, err)
	return abs
}

// Test_E2EExclusions checks inline-disable silences exactly the requested rule per fixture pair.
// Rules are loaded from testdata/rules/ rather than the embedded corpus (assets/queries/ removed).
func Test_E2EExclusions(t *testing.T) {
	pairs := []struct {
		name         string
		baseline     string
		disabled     string
		expectedSlug string
		queriesPaths []string
	}{
		{
			name:         "terraform",
			baseline:     filepath.Join("fixtures", "no-exclusions.tf"),
			disabled:     filepath.Join("fixtures", "inline-disabled-rule.tf"),
			expectedSlug: "terraform-aws-team-tag-not-present",
			queriesPaths: []string{filepath.Join("testdata", "rules", "terraform")},
		},
		{
			name:         "kubernetes",
			baseline:     filepath.Join("fixtures", "k8s-no-exclusions.yaml"),
			disabled:     filepath.Join("fixtures", "k8s-inline-disabled-rule.yaml"),
			expectedSlug: "kubernetes-container-is-privileged",
			queriesPaths: []string{filepath.Join("testdata", "rules", "k8s")},
		},
		{
			name:         "cicd",
			baseline:     filepath.Join("fixtures", ".github/cicd-no-exclusions.yaml"),
			disabled:     filepath.Join("fixtures", ".github/cicd-inline-disabled-rule.yaml"),
			expectedSlug: "cicd-github-unpinned-actions-full-length-commit-sha",
			queriesPaths: []string{filepath.Join("testdata", "rules", "cicd")},
		},
	}

	for _, p := range pairs {
		t.Run(p.name, func(t *testing.T) {
			absQueriesPaths := make([]string, len(p.queriesPaths))
			for i, qp := range p.queriesPaths {
				absQueriesPaths[i] = mustAbs(t, qp)
			}
			baseline := runScan(t, p.baseline, absQueriesPaths)
			disabled := runScan(t, p.disabled, absQueriesPaths)

			require.NotEmpty(t, baseline.ViolationBreakdowns, "no violations in baseline: check queriesPaths")
			require.Equal(t, baseline.Files, disabled.Files, "scans must process the same number of files")

			removed := violationDiff(baseline.ViolationBreakdowns, disabled.ViolationBreakdowns)
			added := violationDiff(disabled.ViolationBreakdowns, baseline.ViolationBreakdowns)

			require.Empty(t, added, "inline-disable should not introduce new violations, got: %v", added)
			require.Contains(t, removed, p.expectedSlug, "inline-disable should silence %s, got removed: %v", p.expectedSlug, removed)
			require.Len(t, removed, 1, "inline-disable should silence exactly one rule, got: %v", removed)
			require.Equal(t, removed[p.expectedSlug], baseline.Violations-disabled.Violations,
				"violation drop must match the silenced rule's count")
		})
	}
}

func runScan(t *testing.T, testFile string, queriesPaths []string) scan.ScanStats {
	t.Helper()
	params, ctx := scan.GetDefaultParameters(context.Background(), "")
	params.Path = []string{testFile}
	params.OutputPath = t.TempDir()
	params.QueriesPath = queriesPaths
	params.ChangedDefaultQueryPath = true
	params.SCIInfo = model.SCIInfo{
		DiffAware:            model.DiffAware{Enabled: false},
		RepositoryCommitInfo: model.RepositoryCommitInfo{RepositoryUrl: "test/url", CommitSHA: "test/hash", Branch: "test/branch"},
	}
	params.FlagEvaluator = featureflags.NewLocalEvaluator()
	metadata, err := executeScan(ctx, params)
	require.NoError(t, err)
	return metadata.Stats
}

func violationDiff(a, b map[string]map[string]int) map[string]int {
	flat := func(m map[string]map[string]int) map[string]int {
		out := map[string]int{}
		for _, slugs := range m {
			for slug, count := range slugs {
				out[slug] = count
			}
		}
		return out
	}
	af, bf := flat(a), flat(b)
	diff := map[string]int{}
	for slug, count := range af {
		if d := count - bf[slug]; d > 0 {
			diff[slug] = d
		}
	}
	return diff
}

func Test_E2ETofuScannedAsTerraform(t *testing.T) {
	queriesPaths := []string{mustAbs(t, filepath.Join("testdata", "rules", "terraform"))}

	stats := runScan(t, filepath.Join("fixtures", "positive.tofu"), queriesPaths)

	require.Equal(t, 1, stats.Files, "the .tofu fixture must be scanned")
	require.NotEmpty(t, stats.ViolationBreakdowns, "no violations on the .tofu fixture: check queriesPaths")
	fired := false
	for _, slugs := range stats.ViolationBreakdowns {
		if _, ok := slugs["terraform-aws-team-tag-not-present"]; ok {
			fired = true
		}
	}
	require.True(t, fired, "terraform-aws-team-tag-not-present must fire on a .tofu file")
}

func Test_E2EJSONConfigScannedAsTerraform(t *testing.T) {
	queriesPaths := []string{mustAbs(t, filepath.Join("testdata", "rules", "terraform"))}

	for _, fixture := range []string{
		filepath.Join("fixtures", "positive.tf.json"),
		filepath.Join("fixtures", "positive.tofu.json"),
	} {
		t.Run(filepath.Base(fixture), func(t *testing.T) {
			stats := runScan(t, fixture, queriesPaths)
			require.Equal(t, 1, stats.Files, "%s must be scanned", fixture)
			require.NotEmpty(t, stats.ViolationBreakdowns, "no violations on %s: check queriesPaths", fixture)
			fired := false
			for _, slugs := range stats.ViolationBreakdowns {
				if _, ok := slugs["terraform-aws-team-tag-not-present"]; ok {
					fired = true
				}
			}
			require.True(t, fired, "terraform-aws-team-tag-not-present must fire on %s", fixture)
		})
	}
}

// Test_E2EPlanDir checks that PlanDir lifts the size limit, in the analyzer and the runner, for its files only.
func Test_E2EPlanDir(t *testing.T) {
	plan, err := os.ReadFile(filepath.Join("..", "fixtures", "tfplan_flag_test", "tfplan.json"))
	require.NoError(t, err)
	var doc map[string]any
	require.NoError(t, json.Unmarshal(plan, &doc))
	// 7 MB passes both the 5 MB analyzer check and the runner's cached-read check.
	doc["padding"] = strings.Repeat("x", 7<<20)
	big, err := json.Marshal(doc)
	require.NoError(t, err)

	repo := t.TempDir()
	for _, p := range []string{filepath.Join("plans", "prod", "tfplan.json"), filepath.Join("other", "tfplan.json")} {
		require.NoError(t, os.MkdirAll(filepath.Join(repo, filepath.Dir(p)), 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(repo, p), big, 0o600))
	}

	for name, tc := range map[string]struct {
		planDir string
		files   int
	}{
		"no plan dir": {planDir: "", files: 0},
		"plan dir":    {planDir: filepath.Join(repo, "plans"), files: 1},
	} {
		t.Run(name, func(t *testing.T) {
			params, ctx := scan.GetDefaultParameters(context.Background(), "")
			params.Path = []string{repo}
			params.RepoPath = repo
			params.OutputPath = t.TempDir()
			params.QueriesPath = []string{mustAbs(t, filepath.Join("..", "..", "assets", "queries"))}
			params.ShouldScanTfPlans = true
			params.PlanDir = tc.planDir
			params.Platform = []string{"terraform"}
			params.FlagEvaluator = featureflags.NewLocalEvaluator()
			params.SCIInfo = model.SCIInfo{
				DiffAware:            model.DiffAware{Enabled: false},
				RepositoryCommitInfo: model.RepositoryCommitInfo{RepositoryUrl: "test/url", CommitSHA: "test/hash", Branch: "test/branch"},
			}

			metadata, err := executeScan(ctx, params)
			require.NoError(t, err)
			require.Equal(t, tc.files, metadata.Stats.Files)
		})
	}
}

// Test_E2EPlanDirSARIFURI checks that SARIF locations and fingerprints drop the PlanDir prefix of its files.
func Test_E2EPlanDirSARIFURI(t *testing.T) {
	plan, err := os.ReadFile(filepath.Join("..", "fixtures", "tfplan_flag_test", "tfplan.json"))
	require.NoError(t, err)

	bundleDir := t.TempDir()
	rulesPath := filepath.Join(bundleDir, "rules.json")
	librariesPath := filepath.Join(bundleDir, "libraries.json")
	writeJSON(t, rulesPath, &datadog.Ruleset{
		ID:   "default-ruleset",
		Name: "Default",
		Rules: []*datadog.Rule{{
			ID:               "terraform-any-s3-bucket",
			Name:             "any-s3-bucket",
			ShortDescription: "Any S3 bucket",
			Platform:         "Terraform",
			Type:             "rego",
			RegoQuery: []byte(`package datadog

import rego.v1

DatadogPolicy contains result if {
	some name, i
	input.document[i].resource.aws_s3_bucket[name]
	result := {
		"documentId": input.document[i].id,
		"resourceType": "aws_s3_bucket",
		"resourceName": name,
		"searchKey": sprintf("aws_s3_bucket[%s]", [name]),
	}
}
`),
			Severity:    "HIGH",
			IsPublished: true,
		}},
	})
	writeJSON(t, librariesPath, map[string]datadog.Library{
		"common":    {ID: "common", RegoCode: "package generic.common\n"},
		"terraform": {ID: "terraform", RegoCode: "package generic.terraform\n"},
	})
	client, err := datadog.NewLocalFileClient(rulesPath, librariesPath)
	require.NoError(t, err)

	type result struct{ URI, Fingerprint string }
	scanRepo := func(t *testing.T, planDir string, files ...string) []result {
		t.Helper()
		repo := t.TempDir()
		for _, p := range files {
			require.NoError(t, os.MkdirAll(filepath.Join(repo, filepath.Dir(p)), 0o755))
			require.NoError(t, os.WriteFile(filepath.Join(repo, p), plan, 0o600))
		}
		params, ctx := scan.GetDefaultParameters(context.Background(), "")
		params.Path = []string{repo}
		params.RepoPath = repo
		params.OutputPath = t.TempDir()
		params.ShouldScanTfPlans = true
		params.PlanDir = filepath.Join(repo, planDir)
		params.Platform = []string{"terraform"}
		params.FlagEvaluator = featureflags.NewLocalEvaluator()
		params.SCIInfo = model.SCIInfo{
			RepositoryCommitInfo: model.RepositoryCommitInfo{RepositoryUrl: "test/url", CommitSHA: "test/hash", Branch: "test/branch"},
		}
		_, err := executeScan(ctx, params, scan.WithQuerySourceFactory(
			func(_ context.Context, paramsPlatforms []string) (source.QueriesSource, error) {
				return source.NewDatadogSource(client, source.WithWantedPlatforms(paramsPlatforms))
			},
		))
		require.NoError(t, err)

		raw, err := os.ReadFile(filepath.Join(params.OutputPath, "kics-result.sarif"))
		require.NoError(t, err)
		var report struct {
			Runs []struct {
				Results []struct {
					Locations []struct {
						PhysicalLocation struct {
							ArtifactLocation struct {
								URI string `json:"uri"`
							} `json:"artifactLocation"`
						} `json:"physicalLocation"`
					} `json:"locations"`
					PartialFingerprints struct {
						Fingerprint string `json:"DATADOG_FINGERPRINT"`
					} `json:"partialFingerprints"`
				} `json:"results"`
			} `json:"runs"`
		}
		require.NoError(t, json.Unmarshal(raw, &report))
		var out []result
		for _, r := range report.Runs[0].Results {
			out = append(out, result{r.Locations[0].PhysicalLocation.ArtifactLocation.URI, r.PartialFingerprints.Fingerprint})
		}
		return out
	}
	uris := func(results []result) map[string]bool {
		out := map[string]bool{}
		for _, r := range results {
			out[r.URI] = true
		}
		return out
	}
	fingerprints := func(results []result, uri string) []string {
		var out []string
		for _, r := range results {
			if r.URI == uri {
				out = append(out, r.Fingerprint)
			}
		}
		slices.Sort(out)
		return out
	}

	first := scanRepo(t, "plans", filepath.Join("plans", "prod", "tfplan.json"), filepath.Join("other", "tfplan.json"))
	require.Equal(t, map[string]bool{"prod/tfplan.json": true, "other/tfplan.json": true}, uris(first))

	moved := scanRepo(t, filepath.Join("ci", "out"), filepath.Join("ci", "out", "prod", "tfplan.json"))
	require.Equal(t, map[string]bool{"prod/tfplan.json": true}, uris(moved))
	require.NotEmpty(t, fingerprints(moved, "prod/tfplan.json"))
	require.Equal(t, fingerprints(first, "prod/tfplan.json"), fingerprints(moved, "prod/tfplan.json"),
		"moving the plan directory must not change fingerprints")

	// A repository file at the stripped path shares the location but not the fingerprint.
	both := scanRepo(t, "plans", filepath.Join("plans", "prod", "tfplan.json"), filepath.Join("prod", "tfplan.json"))
	require.Len(t, fingerprints(both, "prod/tfplan.json"), 2*len(fingerprints(moved, "prod/tfplan.json")))
	require.Len(t, slices.Compact(fingerprints(both, "prod/tfplan.json")), len(fingerprints(both, "prod/tfplan.json")),
		"a plan-dir file and a repository file must not share fingerprints")
}

// Test_E2ETerraformPlanFlag verifies that:
// 1. Terraform plan JSON files are scanned when the flag is enabled
// 2. CloudFormation JSON files are NOT scanned (even though they are JSON)
// 3. The flag correctly gates the JSON parser registration
func Test_E2ETerraformPlanFlag(t *testing.T) {
	fixturesDir := filepath.Join("..", "fixtures", "tfplan_flag_test")

	bundleDir := t.TempDir()
	rulesPath := filepath.Join(bundleDir, "rules.json")
	librariesPath := filepath.Join(bundleDir, "libraries.json")
	writeJSON(t, rulesPath, &datadog.Ruleset{
		ID:   "default-ruleset",
		Name: "Default",
		Rules: []*datadog.Rule{
			{
				ID:               "terraform-s3-bucket-versioning-disabled",
				Name:             "s3-bucket-versioning-disabled",
				ShortDescription: "S3 bucket versioning disabled",
				Platform:         "Terraform",
				Type:             "rego",
				RegoQuery:        []byte(offlineBundleRule),
				Severity:         "HIGH",
				IsPublished:      true,
			},
		},
	})
	writeJSON(t, librariesPath, map[string]datadog.Library{
		"common":         {ID: "common", RegoCode: "package generic.common\n"},
		"terraform":      {ID: "terraform", RegoCode: "package generic.terraform\n"},
		"cloudformation": {ID: "cloudformation", RegoCode: "package generic.cloudformation\n"},
	})
	client, err := datadog.NewLocalFileClient(rulesPath, librariesPath)
	require.NoError(t, err)

	runTfPlanScan := func(t *testing.T, scanPath string, shouldScanTfPlans bool, platforms []string) scan.ScanMetadata {
		t.Helper()
		params, ctx := scan.GetDefaultParameters(context.Background(), "")
		params.Path = []string{scanPath}
		params.OutputPath = t.TempDir()
		params.ShouldScanTfPlans = shouldScanTfPlans
		params.Platform = platforms
		params.FlagEvaluator = featureflags.NewLocalEvaluator()
		params.SCIInfo = model.SCIInfo{
			DiffAware:            model.DiffAware{Enabled: false},
			RepositoryCommitInfo: model.RepositoryCommitInfo{RepositoryUrl: "test/url", CommitSHA: "test/hash", Branch: "test/branch"},
		}
		metadata, err := executeScan(ctx, params, scan.WithQuerySourceFactory(
			func(_ context.Context, paramsPlatforms []string) (source.QueriesSource, error) {
				return source.NewDatadogSource(client, source.WithWantedPlatforms(paramsPlatforms))
			},
		))
		require.NoError(t, err)
		return metadata
	}

	t.Run("tfplan scanned with flag enabled", func(t *testing.T) {
		metadata := runTfPlanScan(t, filepath.Join(fixturesDir, "tfplan.json"), true, []string{"terraform"})
		require.Greater(t, metadata.Stats.Files, 0, "Terraform plan JSON should be scanned when flag is enabled")
	})

	t.Run("tfplan not scanned with flag disabled", func(t *testing.T) {
		metadata := runTfPlanScan(t, filepath.Join(fixturesDir, "tfplan.json"), false, []string{"terraform"})
		require.Equal(t, 0, metadata.Stats.Files, "Terraform plan JSON should not be scanned when flag is disabled")
	})

	t.Run("cloudformation json not scanned even with flag enabled", func(t *testing.T) {
		metadata := runTfPlanScan(t, filepath.Join(fixturesDir, "cloudformation.json"), true, []string{"cloudformation"})
		require.Equal(t, 0, metadata.Stats.Files, "CloudFormation JSON should not be scanned (JSON parser only processes Terraform)")
	})

	t.Run("both files in same scan - only tfplan scanned", func(t *testing.T) {
		metadata := runTfPlanScan(t, fixturesDir, true, []string{"terraform", "cloudformation"})
		require.Equal(t, 1, metadata.Stats.Files, "Should scan exactly 1 file (tfplan.json), CloudFormation JSON excluded")
	})
}
