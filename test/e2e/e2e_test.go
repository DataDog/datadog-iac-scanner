package test

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/datadog"
	"github.com/DataDog/datadog-iac-scanner/pkg/engine/source"
	"github.com/DataDog/datadog-iac-scanner/pkg/featureflags"
	"github.com/DataDog/datadog-iac-scanner/pkg/inventory"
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

var fingerprintRuleIDByQueryID = map[string]string{
	"kubernetes-container-is-privileged":                "dd29336b-fe57-445b-a26e-e6aa867ae609",
	"test-kubernetes-secret-with-data":                  "00000000-0000-4000-8000-00000000c1de",
	"test-kubernetes-deployment-without-network-policy": "00000000-0000-4000-8000-00000000c0de",
}

type sarifFindingFingerprint struct {
	URI         string
	RuleID      string
	Tags        []string
	Fingerprint string
}

func classifyKustomizeSARIFFingerprint(sci model.SCIInfo, finding sarifFindingFingerprint, expected []model.KustomizeIdentity) (string, bool) {
	resourceType, resourceName := "", ""
	for _, tag := range finding.Tags {
		if value, ok := strings.CutPrefix(tag, "IAC_RESOURCE_TYPE:"); ok {
			resourceType = value
		}
		if value, ok := strings.CutPrefix(tag, "IAC_RESOURCE_NAME:"); ok {
			resourceName = value
		}
	}
	fingerprint := func(identity ...model.KustomizeIdentity) string {
		return model.GetDatadogFingerprintHash(sci, finding.URI, "Kubernetes", resourceType, resourceName, finding.RuleID, "", "", identity...)
	}
	if finding.Fingerprint == fingerprint() {
		return "", true
	}
	for _, identity := range expected {
		if finding.Fingerprint == fingerprint(identity) {
			return identity.RenderRoot, true
		}
	}
	return "", false
}

func TestClassifyKustomizeSARIFFingerprint(t *testing.T) {
	sci := model.SCIInfo{RepositoryCommitInfo: model.RepositoryCommitInfo{RepositoryUrl: "repo"}}
	finding := sarifFindingFingerprint{
		URI: "base/deployment.yaml", RuleID: "rule", Tags: []string{"IAC_RESOURCE_TYPE:Deployment", "IAC_RESOURCE_NAME:web"},
	}
	expected := []model.KustomizeIdentity{
		{RenderRoot: "overlays/dev", ResourceID: "apps/Deployment|dev|dev-web"},
		{RenderRoot: "overlays/prod", ResourceID: "apps/Deployment|prod|prod-web"},
	}
	tests := []struct {
		name     string
		identity *model.KustomizeIdentity
		known    bool
		wantRoot string
		unknown  bool
	}{
		{name: "raw fingerprint", known: true},
		{name: "rendered dev fingerprint", identity: &expected[0], known: true, wantRoot: "overlays/dev"},
		{name: "rendered prod fingerprint", identity: &expected[1], known: true, wantRoot: "overlays/prod"},
		{name: "unrecognized fingerprint", known: false, unknown: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			switch {
			case tt.unknown:
				finding.Fingerprint = "unrecognized"
			case tt.identity == nil:
				finding.Fingerprint = model.GetDatadogFingerprintHash(sci, finding.URI, "Kubernetes", "Deployment", "web", finding.RuleID, "", "")
			default:
				finding.Fingerprint = model.GetDatadogFingerprintHash(sci, finding.URI, "Kubernetes", "Deployment", "web", finding.RuleID, "", "", *tt.identity)
			}
			root, known := classifyKustomizeSARIFFingerprint(sci, finding, expected)
			require.Equal(t, tt.known, known)
			require.Equal(t, tt.wantRoot, root)
		})
	}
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

type kustomizeFinding struct {
	file, root string
	line       int
}

// scanKustomize scans files written to a temporary tree (a value starting with
// "symlink:" is written as a symlink to the rest of it) and returns the
// privileged-container findings and the raw SARIF.
func scanKustomize(t *testing.T, files map[string]string, enable bool, expected []model.KustomizeIdentity, rules ...string) ([]kustomizeFinding, string) {
	findings, raw, _ := scanKustomizeWithMetadata(t, files, enable, expected, rules...)
	return findings, raw
}

func scanKustomizeWithMetadata(t *testing.T, files map[string]string, enable bool, expected []model.KustomizeIdentity, rules ...string) ([]kustomizeFinding, string, scan.ScanMetadata) {
	return scanKustomizeTweaked(t, files, enable, expected, nil, rules...)
}

// scanKustomizeTweaked is scanKustomizeWithMetadata with tweak applied to the
// scan parameters before the scan runs.
func scanKustomizeTweaked(t *testing.T, files map[string]string, enable bool, expected []model.KustomizeIdentity,
	tweak func(*scan.Parameters), rules ...string) ([]kustomizeFinding, string, scan.ScanMetadata) {
	t.Helper()
	dir := t.TempDir()
	if real, err := filepath.EvalSymlinks(dir); err == nil {
		dir = real
	}
	for p, c := range files {
		full := filepath.Join(dir, filepath.FromSlash(p))
		require.NoError(t, os.MkdirAll(filepath.Dir(full), 0o755))
		// A "symlink:" value makes the file a symlink to the rest of it.
		if target, ok := strings.CutPrefix(c, "symlink:"); ok {
			if err := os.Symlink(filepath.FromSlash(target), full); err != nil {
				t.Skipf("symlinks unsupported: %v", err)
			}
			continue
		}
		require.NoError(t, os.WriteFile(full, []byte(c), 0o600))
	}
	params, ctx := scan.GetDefaultParameters(context.Background(), "")
	params.Path = []string{dir}
	params.RepoPath = dir
	params.OutputPath = t.TempDir()
	params.OutputName = "kics-result"
	params.ReportFormats = []string{"sarif", "simple-json"}
	if len(rules) == 0 {
		rules = []string{"k8s"}
	}
	params.QueriesPath = nil
	for _, r := range rules {
		params.QueriesPath = append(params.QueriesPath, mustAbs(t, filepath.Join("testdata", "rules", r)))
	}
	params.ChangedDefaultQueryPath = true
	params.EnableKustomize = enable
	if tweak != nil {
		tweak(params)
	}
	params.SCIInfo = model.SCIInfo{RepositoryCommitInfo: model.RepositoryCommitInfo{RepositoryUrl: "test/url"}}
	sci := params.SCIInfo
	params.FlagEvaluator = featureflags.NewLocalEvaluator()
	metadata, err := executeScan(ctx, params)
	require.NoError(t, err)
	raw, err := os.ReadFile(filepath.Join(params.OutputPath, "kics-result.sarif"))
	require.NoError(t, err)
	var sarif struct {
		Runs []struct {
			Tool struct {
				Driver struct {
					Rules []struct {
						Properties struct {
							Tags []string `json:"tags"`
						} `json:"properties"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleIndex int    `json:"ruleIndex"`
				RuleID    string `json:"ruleId"`
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct{ URI string } `json:"artifactLocation"`
						Region           struct {
							StartLine int `json:"startLine"`
						} `json:"region"`
					} `json:"physicalLocation"`
				} `json:"locations"`
				PartialFingerprints struct {
					DatadogFingerprint string `json:"DATADOG_FINGERPRINT"`
				} `json:"partialFingerprints"`
				Suppressions []json.RawMessage `json:"suppressions"`
				Properties   struct {
					Tags []string `json:"tags"`
				} `json:"properties"`
			} `json:"results"`
		} `json:"runs"`
	}
	require.NoError(t, json.Unmarshal(raw, &sarif))
	var out []kustomizeFinding
	seenLocations := map[string]bool{}
	seenFingerprints := map[string]string{}
	expectedFingerprints := map[string]bool{}
	suppressedFingerprints := map[string]bool{}
	for _, run := range sarif.Runs {
		for _, result := range run.Results {
			location := result.Locations[0].PhysicalLocation
			content, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(location.ArtifactLocation.URI)))
			require.NoError(t, err)
			require.True(t, location.Region.StartLine >= 1 && location.Region.StartLine <= strings.Count(string(content), "\n")+1,
				"line %d outside %s", location.Region.StartLine, location.ArtifactLocation.URI)
			ruleID := result.RuleID
			if result.RuleIndex >= 0 && result.RuleIndex < len(run.Tool.Driver.Rules) {
				for _, tag := range run.Tool.Driver.Rules[result.RuleIndex].Properties.Tags {
					if value, ok := strings.CutPrefix(tag, "KICS_RuleID:"); ok {
						ruleID = value
						if legacyID, ok := fingerprintRuleIDByQueryID[value]; ok {
							ruleID = legacyID
						}
					}
				}
			}
			finding := sarifFindingFingerprint{
				URI: location.ArtifactLocation.URI, RuleID: ruleID, Tags: result.Properties.Tags,
				Fingerprint: result.PartialFingerprints.DatadogFingerprint,
			}
			if len(result.Suppressions) > 0 {
				suppressedFingerprints[finding.Fingerprint] = true
			}
			root, known := classifyKustomizeSARIFFingerprint(sci, finding, expected)
			require.True(t, known, "finding fingerprint must resolve to raw or an expected render root: %+v", finding)
			expectedFingerprints[finding.Fingerprint] = true
			category := root != ""
			locationKey := fmt.Sprintf("%s:%d:%s", finding.URI, location.Region.StartLine, finding.RuleID)
			if previous, ok := seenLocations[locationKey]; ok {
				require.Equal(t, previous, category, "one (file,line,rule) finding cannot be both raw and rendered")
			} else {
				seenLocations[locationKey] = category
			}
			if category {
				if previousRoot, ok := seenFingerprints[finding.Fingerprint]; ok {
					require.Equal(t, previousRoot, root, "distinct render roots must have distinct fingerprints")
				} else {
					seenFingerprints[finding.Fingerprint] = root
				}
			}
			out = append(out, kustomizeFinding{finding.URI, root, location.Region.StartLine})
		}
	}
	for _, name := range []string{"kics-result.sarif", "kics-result.simple.json"} {
		data, err := os.ReadFile(filepath.Join(params.OutputPath, name))
		require.NoError(t, err)
		requireKustomizeReportContract(t, data, name, expectedFingerprints, suppressedFingerprints, name == "kics-result.sarif")
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].file != out[j].file {
			return out[i].file < out[j].file
		}
		if out[i].root != out[j].root {
			return out[i].root < out[j].root
		}
		return out[i].line < out[j].line
	})
	return out, string(raw), metadata
}

func requireOneSuppressedSARIFFinding(t *testing.T, raw string) {
	t.Helper()
	var report struct {
		Runs []struct {
			Results []struct {
				Suppressions []json.RawMessage `json:"suppressions"`
			} `json:"results"`
		} `json:"runs"`
	}
	require.NoError(t, json.Unmarshal([]byte(raw), &report))
	resultCount, suppressedCount := 0, 0
	for _, run := range report.Runs {
		for _, result := range run.Results {
			resultCount++
			if len(result.Suppressions) > 0 {
				suppressedCount++
			}
		}
	}
	require.Equal(t, 1, resultCount)
	require.Equal(t, 1, suppressedCount, "the finding must carry a SARIF suppression")
}

func requireKustomizeReportContract(t *testing.T, data []byte, report string, fingerprints map[string]bool,
	suppressed map[string]bool, includeSuppressed bool) {
	t.Helper()
	var value any
	require.NoError(t, json.Unmarshal(data, &value))
	validated := map[string]bool{}
	var visit func(any)
	visit = func(value any) {
		switch value := value.(type) {
		case map[string]interface{}:
			// Kustomize context stays internal; report consumers retain their existing schema.
			for _, key := range []string{"render_root", "resource_id", "kustomize"} {
				require.NotContains(t, value, key, "%s must not export internal Kustomize identity", report)
			}
			fingerprint, isFinding := "", false
			for _, key := range []string{"fingerprint", "fingerPrint"} {
				if s, ok := value[key].(string); ok {
					fingerprint, isFinding = s, true
					break
				}
			}
			if partial, ok := value["partialFingerprints"].(map[string]interface{}); ok {
				if s, ok := partial["DATADOG_FINGERPRINT"].(string); ok {
					fingerprint, isFinding = s, true
				}
			}
			if isFinding {
				require.NotEmpty(t, fingerprint, "%s must retain finding fingerprints", report)
				require.True(t, fingerprints[fingerprint], "%s finding has unrecognized fingerprint %s", report, fingerprint)
				validated[fingerprint] = true
			}
			for _, child := range value {
				visit(child)
			}
		case []interface{}:
			for _, child := range value {
				visit(child)
			}
		}
	}
	visit(value)
	for fingerprint := range fingerprints {
		if suppressed[fingerprint] && !includeSuppressed {
			continue
		}
		require.True(t, validated[fingerprint], "%s must serialize finding fingerprint %s", report, fingerprint)
	}
}

const privilegedDeployment = `apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
spec:
  template:
    spec:
      containers:
        - name: web
          image: nginx
          securityContext:
            privileged: true
`

func Test_E2EKustomize(t *testing.T) {
	tree := func(extra map[string]string) map[string]string {
		files := map[string]string{
			"base/kustomization.yaml":         "resources:\n  - deployment.yaml\n",
			"base/deployment.yaml":            privilegedDeployment,
			"overlays/dev/kustomization.yaml": "namePrefix: dev-\nnamespace: dev\nresources:\n  - ../../base\n",
			"overlays/prod/kustomization.yaml": "namespace: prod\nresources:\n  - ../../base\n" +
				"secretGenerator:\n  - name: creds\n    literals:\n      - PASSWORD=canary-e2e-literal\n",
		}
		for k, v := range extra {
			files[k] = v
		}
		return files
	}
	devIdentity := model.KustomizeIdentity{RenderRoot: "overlays/dev", ResourceID: "apps/Deployment|dev|dev-web"}
	prodIdentity := model.KustomizeIdentity{RenderRoot: "overlays/prod", ResourceID: "apps/Deployment|prod|web"}

	t.Run("one finding per overlay, at the line of the field in its source", func(t *testing.T) {
		got, raw := scanKustomize(t, tree(nil), true, []model.KustomizeIdentity{devIdentity, prodIdentity})
		require.Equal(t, []kustomizeFinding{
			{"base/deployment.yaml", "overlays/dev", 12}, {"base/deployment.yaml", "overlays/prod", 12},
		}, got)
		require.NotContains(t, raw, "canary-e2e-literal")
		require.NotContains(t, raw, "Y2FuYXJ5LWUyZS1saXRlcmFs") // base64 of the canary
	})

	t.Run("only-paths selecting a source still renders the root that patches it", func(t *testing.T) {
		got, _, _ := scanKustomizeTweaked(t, map[string]string{
			"app/kustomization.yaml": "resources:\n  - deploy.yaml\npatches:\n  - target: {kind: Deployment, name: web}\n" +
				"    patch: |-\n      - op: replace\n        path: /spec/template/spec/containers/0/securityContext/privileged\n        value: false\n",
			"app/deploy.yaml": privilegedDeployment,
		}, true, []model.KustomizeIdentity{}, func(p *scan.Parameters) {
			p.Config.OnlyPaths = []string{filepath.Join(p.RepoPath, "app", "deploy.yaml")}
		})
		require.Empty(t, got, "the patch removes the finding a raw scan of the selected source would report")
	})

	t.Run("a targeted source reports only its own file, whatever else the sibling kustomization lists", func(t *testing.T) {
		files := map[string]string{
			"app/kustomization.yaml": "resources:\n  - deploy.yaml\n  - other.yaml\n",
			"app/deploy.yaml":        privilegedDeployment,
			"app/other.yaml":         strings.Replace(privilegedDeployment, "name: web", "name: other", 1),
			"app/README.md":          "notes\n",
		}
		identities := []model.KustomizeIdentity{{RenderRoot: "app", ResourceID: "apps/Deployment||web"}}
		for target, want := range map[string][]kustomizeFinding{
			"app/deploy.yaml": {{"app/deploy.yaml", "app", 12}},
			"app/README.md":   nil,
		} {
			got, _, _ := scanKustomizeTweaked(t, files, true, identities, func(p *scan.Parameters) {
				p.Path = []string{filepath.Join(p.RepoPath, filepath.FromSlash(target))}
			})
			require.Equal(t, want, got, target)
		}
	})

	t.Run("a single source file is scanned as its sibling kustomization renders it", func(t *testing.T) {
		got, _, _ := scanKustomizeTweaked(t, map[string]string{
			"app/kustomization.yaml": "resources:\n  - deploy.yaml\npatches:\n  - target: {kind: Deployment, name: web}\n" +
				"    patch: |-\n      - op: replace\n        path: /spec/template/spec/containers/0/securityContext/privileged\n        value: false\n",
			"app/deploy.yaml": privilegedDeployment,
		}, true, []model.KustomizeIdentity{}, func(p *scan.Parameters) {
			p.Path = []string{filepath.Join(p.RepoPath, "app", "deploy.yaml")}
		})
		require.Empty(t, got)
	})

	t.Run("a finding lands in its own document of a multi-document file", func(t *testing.T) {
		got, _ := scanKustomize(t, map[string]string{
			"base/kustomization.yaml":         "resources:\n  - all.yaml\n",
			"base/all.yaml":                   "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: settings\n---\n" + privilegedDeployment,
			"overlays/dev/kustomization.yaml": "namePrefix: dev-\nresources:\n  - ../../base\n",
		}, true, []model.KustomizeIdentity{{RenderRoot: "overlays/dev", ResourceID: "apps/Deployment||dev-web"}})
		// The privileged flag is on line 17 of the file, in its second document.
		require.Equal(t, []kustomizeFinding{{"base/all.yaml", "overlays/dev", 17}}, got)
	})

	t.Run("a patched render reports the file that holds the finding, not a document", func(t *testing.T) {
		got, _ := scanKustomize(t, map[string]string{
			"base/kustomization.yaml": "resources:\n  - all.yaml\n",
			"base/all.yaml":           "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: settings\n---\n" + privilegedDeployment,
			"overlays/replaced/kustomization.yaml": "resources:\n  - ../../base\nreplacements:\n" +
				"  - source: {kind: ConfigMap, name: settings, fieldPath: metadata.name}\n    targets:\n" +
				"      - select: {kind: Deployment}\n        fieldPaths: [metadata.annotations.settings]\n        options: {create: true}\n",
		}, true, []model.KustomizeIdentity{{RenderRoot: "overlays/replaced", ResourceID: "apps/Deployment||web"}})
		// A replacement may rename or rewrite anything, so no name or kind proves which document
		// the object came from: the finding is reported at the start of the file Kustomize names.
		require.Equal(t, []kustomizeFinding{{"base/all.yaml", "overlays/replaced", 1}}, got)
	})

	// the size limit means one thing in the analyzer and the renderer:
	// negative is unlimited, zero admits only empty files.
	t.Run("max file size zero renders nothing a raw scan would refuse", func(t *testing.T) {
		got, _, _ := scanKustomizeTweaked(t, tree(nil), true, []model.KustomizeIdentity{devIdentity, prodIdentity},
			func(p *scan.Parameters) { p.MaxFileSizeFlag = 0 })
		require.Empty(t, got, "every file is over a 0 MB limit, so nothing is rendered or scanned")
	})
	t.Run("inventory covers a source two roots render", func(t *testing.T) {
		inventoryPath := filepath.Join(t.TempDir(), "inventory.json")
		_, _, metadata := scanKustomizeTweaked(t, tree(nil), true, []model.KustomizeIdentity{devIdentity, prodIdentity},
			func(p *scan.Parameters) { p.InventoryPath = inventoryPath })
		require.NotNil(t, metadata.Inventory)
		data, err := os.ReadFile(inventoryPath)
		require.NoError(t, err)
		var inv inventory.Inventory
		require.NoError(t, json.Unmarshal(data, &inv))
		require.Equal(t, "complete", inv.Status)
		refs := map[string]bool{}
		fromBase := 0
		for _, r := range inv.Resources {
			require.False(t, refs[r.ResourceRef], "resource %s listed twice", r.ResourceRef)
			refs[r.ResourceRef] = true
			if r.File == "base/deployment.yaml" {
				fromBase++
			}
		}
		require.Equal(t, 2, fromBase, "the shared source is one resource per render root, not one or three")
		require.NotEmpty(t, inv.FindingLinks)
		for _, link := range inv.FindingLinks {
			require.True(t, refs[link.ResourceRef], "finding links to unknown resource %s", link.ResourceRef)
		}
	})

	t.Run("normal scan omits Kustomize safety-net metadata", func(t *testing.T) {
		_, _, metadata := scanKustomizeWithMetadata(t, tree(nil), true, []model.KustomizeIdentity{devIdentity, prodIdentity})
		require.False(t, metadata.KustomizeSafetyNet)
		require.False(t, metadata.Incomplete)
		encoded, err := json.Marshal(metadata)
		require.NoError(t, err)
		var fields map[string]json.RawMessage
		require.NoError(t, json.Unmarshal(encoded, &fields))
		require.NotContains(t, fields, "KustomizeSafetyNet")
	})

	t.Run("a patch fixing prod leaves dev", func(t *testing.T) {
		got, _ := scanKustomize(t, tree(map[string]string{
			"overlays/prod/kustomization.yaml": "resources:\n  - ../../base\npatches:\n  - path: fix.yaml\n",
			"overlays/prod/fix.yaml": "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  template:\n" +
				"    spec:\n      containers:\n        - name: web\n          securityContext:\n            privileged: false\n",
		}), true, []model.KustomizeIdentity{devIdentity})
		require.Equal(t, []kustomizeFinding{{"base/deployment.yaml", "overlays/dev", 12}}, got)
	})

	t.Run("a remote base falls back to the raw scan", func(t *testing.T) {
		got, _ := scanKustomize(t, map[string]string{
			"app/kustomization.yaml": "resources:\n  - deployment.yaml\n  - https://example.invalid/base.yaml\n",
			"app/deployment.yaml":    privilegedDeployment,
		}, true, nil)
		require.Equal(t, []kustomizeFinding{{"app/deployment.yaml", "", 12}}, got)
	})

	t.Run("a refused sole overlay leaves its base scanned as written", func(t *testing.T) {
		got, _ := scanKustomize(t, map[string]string{
			"base/kustomization.yaml":          "resources:\n  - deployment.yaml\n",
			"base/deployment.yaml":             privilegedDeployment,
			"overlays/prod/kustomization.yaml": "resources:\n  - ../../base\n  - https://example.invalid/extra.yaml\n",
		}, true, nil)
		require.Equal(t, []kustomizeFinding{{"base/deployment.yaml", "", 12}}, got)
	})

	t.Run("a nested refusal keeps its base raw", func(t *testing.T) {
		got, _ := scanKustomize(t, map[string]string{
			"root/kustomization.yaml":   "resources:\n  - ../middle\n",
			"middle/kustomization.yaml": "resources:\n  - ../base\n  - https://example.invalid/extra.yaml\n",
			"base/kustomization.yaml":   "resources:\n  - deployment.yaml\n",
			"base/deployment.yaml":      privilegedDeployment,
		}, true, nil)
		require.Equal(t, []kustomizeFinding{{"base/deployment.yaml", "", 12}}, got)
	})

	t.Run("a cycle does not stop sibling planning or duplicate raw findings", func(t *testing.T) {
		got, _ := scanKustomize(t, map[string]string{
			"root/kustomization.yaml":       "resources: [../a, ../b]\n",
			"a/kustomization.yaml":          "resources: [../cycle-a, ../cycle-leaf]\n",
			"cycle-a/kustomization.yaml":    "resources: [../cycle-b]\n",
			"cycle-b/kustomization.yaml":    "resources: [../cycle-a]\n",
			"cycle-leaf/kustomization.yaml": "resources: [../base]\n",
			"b/kustomization.yaml":          "resources: []\n",
			"base/kustomization.yaml":       "resources: [deployment.yaml]\n",
			"base/deployment.yaml":          privilegedDeployment,
		}, true, nil)
		require.Equal(t, []kustomizeFinding{{"base/deployment.yaml", "", 12}}, got)
	})

	for name, prod := range map[string]string{
		"refused by the planner": "resources:\n  - ../../base\n  - https://example.invalid/extra.yaml\n",
		"failing to render":      "resources:\n  - ../../base\n  - missing.yaml\n",
	} {
		t.Run("a root "+name+" does not duplicate its shared base", func(t *testing.T) {
			got, _ := scanKustomize(t, tree(map[string]string{"overlays/prod/kustomization.yaml": prod}), true, []model.KustomizeIdentity{devIdentity})
			require.Equal(t, []kustomizeFinding{{"base/deployment.yaml", "overlays/dev", 12}}, got)
		})
	}

	t.Run("a failed root does not duplicate manifests it lists outside its directories", func(t *testing.T) {
		got, _ := scanKustomize(t, tree(map[string]string{
			"base/kustomization.yaml":          "resources:\n  - deployment.yaml\n  - ../shared/side.yaml\n",
			"shared/side.yaml":                 strings.Replace(privilegedDeployment, "name: web\nspec", "name: side\nspec", 1),
			"overlays/prod/kustomization.yaml": "resources:\n  - ../../base\n  - missing.yaml\n",
		}), true, []model.KustomizeIdentity{
			devIdentity,
			{RenderRoot: "overlays/dev", ResourceID: "apps/Deployment|dev|dev-side"},
		})
		require.Equal(t, []kustomizeFinding{
			{"base/deployment.yaml", "overlays/dev", 12}, {"shared/side.yaml", "overlays/dev", 12},
		}, got)
	})

	t.Run("a symlinked manifest shared with a failed root is reported once", func(t *testing.T) {
		got, _ := scanKustomize(t, map[string]string{
			"shared/deployment.yaml":           privilegedDeployment,
			"overlays/dev/kustomization.yaml":  "resources:\n  - ../../shared/deployment.yaml\n",
			"overlays/prod/kustomization.yaml": "resources:\n  - link.yaml\n  - missing.yaml\n",
			"overlays/prod/link.yaml":          "symlink:../../shared/deployment.yaml",
		}, true, []model.KustomizeIdentity{{RenderRoot: "overlays/dev", ResourceID: "apps/Deployment||web"}})
		require.Equal(t, []kustomizeFinding{{"shared/deployment.yaml", "overlays/dev", 12}}, got)
	})

	t.Run("a symlinked base shared with a failed root is reported once",
		func(t *testing.T) {
			got, _ := scanKustomize(t, map[string]string{
				"base/kustomization.yaml":          "resources:\n  - ../shared/deployment.yaml\n",
				"shared/deployment.yaml":           privilegedDeployment,
				"overlays/dev/kustomization.yaml":  "resources:\n  - ../../base\n",
				"overlays/prod/kustomization.yaml": "resources:\n  - alias\n  - missing.yaml\n",
				"overlays/prod/alias":              "symlink:../../base",
			}, true, []model.KustomizeIdentity{{RenderRoot: "overlays/dev", ResourceID: "apps/Deployment||web"}})
			require.Equal(t, []kustomizeFinding{{"shared/deployment.yaml", "overlays/dev", 12}}, got)
		})

	t.Run("an extensionless Kustomization renders and reports", func(t *testing.T) {
		safeBase := strings.Replace(privilegedDeployment, "privileged: true", "privileged: false", 1)
		got, raw := scanKustomize(t, map[string]string{
			"app/Kustomization":   "secretGenerator:\n  - name: creds\n    literals:\n      - PASSWORD=canary-e2e-literal\n",
			"app/deployment.yaml": safeBase,
		}, true, []model.KustomizeIdentity{{RenderRoot: "app", ResourceID: "/Secret||creds"}}, "k8s_secret")
		require.Len(t, got, 1)
		require.Equal(t, kustomizeFinding{file: "app/Kustomization", root: "app", line: 2}, got[0])
		require.NotContains(t, raw, "canary-e2e-literal")
	})

	safeBase := strings.Replace(privilegedDeployment, "privileged: true", "privileged: false", 1)
	t.Run("an extensionless source under gitignore stays unscanned", func(t *testing.T) {
		got, raw := scanKustomize(t, map[string]string{
			".gitignore":          "secret.*\n",
			"app/Kustomization":   "secretGenerator:\n  - name: creds\n    literals:\n      - PASSWORD=canary-e2e-literal\n",
			"app/deployment.yaml": safeBase,
			"secret.credentials":  "apiVersion: v1\nkind: Secret\nmetadata:\n  name: leaked\nstringData:\n  k: canary-secret-value\n",
		}, true, []model.KustomizeIdentity{{RenderRoot: "app", ResourceID: "/Secret||creds"}}, "k8s_secret")
		for _, f := range got {
			require.NotEqual(t, "secret.credentials", f.file)
		}
		require.NotContains(t, raw, "canary-secret-value")
	})

	t.Run("an in-scope extensionless resource is still reported", func(t *testing.T) {
		got, _ := scanKustomize(t, map[string]string{
			"app/Kustomization": "resources:\n  - deployment\n",
			"app/deployment":    privilegedDeployment,
		}, true, []model.KustomizeIdentity{{RenderRoot: "app", ResourceID: "apps/Deployment||web"}}, "k8s")
		require.NotEmpty(t, got)
	})

	t.Run("leading disable directives suppress findings across source forms", func(t *testing.T) {
		cases := []struct {
			name     string
			files    map[string]string
			identity model.KustomizeIdentity
			rule     string
		}{
			{
				name: "yaml resource",
				files: map[string]string{
					"app/kustomization.yaml": "resources: [deployment.yaml]\n",
					"app/deployment.yaml":    "# dd-iac-scan disable=kubernetes-container-is-privileged\n" + privilegedDeployment,
				},
				identity: model.KustomizeIdentity{RenderRoot: "app", ResourceID: "apps/Deployment||web"},
				rule:     "k8s",
			},
			{
				name: "extensionless resource",
				files: map[string]string{
					"app/Kustomization": "resources: [deployment]\n",
					"app/deployment":    "# dd-iac-scan disable=kubernetes-container-is-privileged\n" + privilegedDeployment,
				},
				identity: model.KustomizeIdentity{RenderRoot: "app", ResourceID: "apps/Deployment||web"},
				rule:     "k8s",
			},
			{
				name: "extensionless generator Kustomization",
				files: map[string]string{
					"app/Kustomization": "# dd-iac-scan disable=test-kubernetes-secret-with-data\n" +
						"secretGenerator:\n  - name: creds\n    literals:\n      - PASSWORD=canary-e2e-literal\n",
				},
				identity: model.KustomizeIdentity{RenderRoot: "app", ResourceID: "/Secret||creds"},
				rule:     "k8s_secret",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				findings, raw, _ := scanKustomizeWithMetadata(t, tc.files, true,
					[]model.KustomizeIdentity{tc.identity}, tc.rule)
				require.Len(t, findings, 1)
				require.Equal(t, "app", findings[0].root)
				requireOneSuppressedSARIFFinding(t, raw)
			})
		}
	})

	t.Run("a gitignored dependency stays out of the rendered scan", func(t *testing.T) {
		for name, scanPath := range map[string]string{"scanning the repository": "", "scanning a subdirectory": "app"} {
			t.Run(name, func(t *testing.T) {
				got, _, _ := scanKustomizeTweaked(t, map[string]string{
					".gitignore":              "ignored/\n",
					"app/kustomization.yaml":  "resources:\n  - ../ignored/deployment.yaml\n",
					"ignored/deployment.yaml": privilegedDeployment,
				}, true, nil, func(p *scan.Parameters) {
					if scanPath != "" {
						p.Path = []string{filepath.Join(p.RepoPath, scanPath)}
					}
				})
				require.Empty(t, got)
			})
		}
	})

	t.Run("flag off scans files as written", func(t *testing.T) {
		got, _ := scanKustomize(t, tree(nil), false, nil)
		require.Equal(t, []kustomizeFinding{{"base/deployment.yaml", "", 12}}, got)
	})

	t.Run("rules relating documents only see one render root", func(t *testing.T) {
		got, _ := scanKustomize(t, map[string]string{
			"base/kustomization.yaml":          "resources:\n  - deployment.yaml\n",
			"base/deployment.yaml":             safeBase,
			"overlays/dev/kustomization.yaml":  "resources:\n  - ../../base\n",
			"overlays/prod/kustomization.yaml": "resources:\n  - ../../base\n  - netpol.yaml\n",
			"overlays/prod/netpol.yaml": "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  name: deny\n" +
				"spec:\n  podSelector: {}\n",
		}, true, []model.KustomizeIdentity{{RenderRoot: "overlays/dev", ResourceID: "apps/Deployment||web"}}, "k8s_scoped")
		require.Equal(t, []kustomizeFinding{{"base/deployment.yaml", "overlays/dev", 4}}, got)
	})

	t.Run("rules relating documents keep raw and rendered documents apart", func(t *testing.T) {
		netpol := "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  name: deny\nspec:\n  podSelector: {}\n"
		// A raw NetworkPolicy does not cover a rendered Deployment.
		got, _ := scanKustomize(t, map[string]string{
			"app/kustomization.yaml": "resources:\n  - deployment.yaml\n",
			"app/deployment.yaml":    safeBase,
			"raw/netpol.yaml":        netpol,
		}, true, []model.KustomizeIdentity{{RenderRoot: "app", ResourceID: "apps/Deployment||web"}}, "k8s_scoped")
		require.Equal(t, []kustomizeFinding{{"app/deployment.yaml", "app", 4}}, got)
		// A rendered NetworkPolicy does not cover a raw Deployment.
		got, _ = scanKustomize(t, map[string]string{
			"app/kustomization.yaml": "resources:\n  - netpol.yaml\n",
			"app/netpol.yaml":        netpol,
			"raw/deployment.yaml":    safeBase,
		}, true, nil, "k8s_scoped")
		require.Equal(t, []kustomizeFinding{{"raw/deployment.yaml", "", 4}}, got)
	})

	t.Run("a base deployed as-is by an in-repo Argo CD Application becomes a root", func(t *testing.T) {
		identities := []model.KustomizeIdentity{
			{RenderRoot: "base", ResourceID: "apps/Deployment||web"},
			{RenderRoot: "overlays/dev", ResourceID: "apps/Deployment||web"},
		}
		got, _ := scanKustomize(t, map[string]string{
			"base/kustomization.yaml":         "resources:\n  - deployment.yaml\n",
			"base/deployment.yaml":            privilegedDeployment,
			"overlays/dev/kustomization.yaml": "resources:\n  - ../../base\n",
			"argo/app.yaml":                   "apiVersion: argoproj.io/v1alpha1\nkind: Application\nmetadata:\n  name: a\nspec:\n  source:\n    repoURL: test/url\n    path: base\n",
		}, true, identities)
		require.ElementsMatch(t, []kustomizeFinding{
			{"base/deployment.yaml", "base", 12},
			{"base/deployment.yaml", "overlays/dev", 12},
		}, got)
	})

	t.Run("a declaration outside only-paths still deploys the base it names", func(t *testing.T) {
		files := map[string]string{
			"base/kustomization.yaml": "resources:\n  - deployment.yaml\n",
			"base/deployment.yaml":    privilegedDeployment,
			"overlays/dev/kustomization.yaml": "resources:\n  - ../../base\npatches:\n  - target: {kind: Deployment, name: web}\n" +
				"    patch: |-\n      - op: replace\n        path: /spec/template/spec/containers/0/securityContext/privileged\n        value: false\n",
			"argo/app.yaml": "apiVersion: argoproj.io/v1alpha1\nkind: Application\nmetadata:\n  name: a\nspec:\n  source:\n    repoURL: test/url\n    path: base\n",
		}
		got, _, _ := scanKustomizeTweaked(t, files, true, []model.KustomizeIdentity{
			{RenderRoot: "base", ResourceID: "apps/Deployment||web"},
			{RenderRoot: "overlays/dev", ResourceID: "apps/Deployment||web"},
		}, func(p *scan.Parameters) {
			p.Config.OnlyPaths = []string{filepath.Join(p.RepoPath, "base")}
		})
		require.Equal(t, []kustomizeFinding{{"base/deployment.yaml", "base", 12}}, got,
			"the overlay patches the finding away, but the Application deploys the base as it is")
	})

	t.Run("a declaration a kustomization loads is not read as it is", func(t *testing.T) {
		patchAway := "patches:\n  - target: {kind: Deployment, name: web}\n" +
			"    patch: |-\n      - op: replace\n        path: /spec/template/spec/containers/0/securityContext/privileged\n        value: false\n"
		got, _, _ := scanKustomizeTweaked(t, map[string]string{
			"base/kustomization.yaml":         "resources:\n  - deployment.yaml\n",
			"base/deployment.yaml":            privilegedDeployment,
			"overlays/dev/kustomization.yaml": "resources:\n  - ../../base\n" + patchAway,
			"argo/app.yaml":                   "apiVersion: argoproj.io/v1alpha1\nkind: Application\nmetadata:\n  name: a\nspec:\n  source:\n    repoURL: test/url\n    path: base\n",
			// The overlay that deploys the Application points it at the patched overlay.
			"argo/kustomization.yaml": "resources:\n  - app.yaml\npatches:\n  - target: {kind: Application}\n" +
				"    patch: |-\n      - op: replace\n        path: /spec/source/path\n        value: overlays/dev\n",
		}, true, []model.KustomizeIdentity{}, nil)
		require.Empty(t, got, "the rendered Application deploys the patched overlay, never the bare base")
	})

	t.Run("an Application with several sources is scanned as without it", func(t *testing.T) {
		got, _ := scanKustomize(t, map[string]string{
			"base/kustomization.yaml": "resources:\n  - deployment.yaml\n",
			"base/deployment.yaml":    privilegedDeployment,
			"overlays/dev/kustomization.yaml": "resources:\n  - ../../base\n" + "patches:\n  - target: {kind: Deployment, name: web}\n" +
				"    patch: |-\n      - op: replace\n        path: /spec/template/spec/containers/0/securityContext/privileged\n        value: false\n",
			"argo/app.yaml": "apiVersion: argoproj.io/v1alpha1\nkind: Application\nmetadata:\n  name: a\nspec:\n  sources:\n" +
				"  - repoURL: test/url\n    path: overlays/dev\n  - repoURL: test/url\n    path: base\n",
		}, true, []model.KustomizeIdentity{{RenderRoot: "overlays/dev", ResourceID: "apps/Deployment||web"}})
		// What such an Application deploys depends on how Argo CD merges its
		// sources: none is rendered as deployed.
		require.Empty(t, got)
	})

	t.Run("a JSON declaration with escaped slashes still deploys the base it names", func(t *testing.T) {
		got, _, _ := scanKustomizeTweaked(t, map[string]string{
			"base/kustomization.yaml": "resources:\n  - deployment.yaml\n",
			"base/deployment.yaml":    privilegedDeployment,
			"overlays/dev/kustomization.yaml": "resources:\n  - ../../base\npatches:\n  - target: {kind: Deployment, name: web}\n" +
				"    patch: |-\n      - op: replace\n        path: /spec/template/spec/containers/0/securityContext/privileged\n        value: false\n",
			"argo/app.json": `{"apiVersion":"argoproj.io\/v1alpha1","kind":"Application","metadata":{"name":"a"},` +
				`"spec":{"source":{"repoURL":"test\/url","path":"base"}}}`,
		}, true, []model.KustomizeIdentity{
			{RenderRoot: "base", ResourceID: "apps/Deployment||web"},
			{RenderRoot: "overlays/dev", ResourceID: "apps/Deployment||web"},
		}, nil)
		require.Equal(t, []kustomizeFinding{{"base/deployment.yaml", "base", 12}}, got)
	})

	t.Run("an Argo CD override file is part of what is deployed", func(t *testing.T) {
		got, _, _ := scanKustomizeTweaked(t, map[string]string{
			"base/kustomization.yaml": "resources:\n  - deployment.yaml\n",
			"base/deployment.yaml":    privilegedDeployment,
			"base/.argocd-source.yaml": "kustomize:\n  patches:\n  - target: {kind: Deployment}\n    patch: |-\n      - op: replace\n" +
				"        path: /spec/template/spec/containers/0/securityContext/privileged\n        value: false\n",
			"overlays/dev/kustomization.yaml": "resources:\n  - ../../base\n" + "patches:\n  - target: {kind: Deployment, name: web}\n" +
				"    patch: |-\n      - op: replace\n        path: /spec/template/spec/containers/0/securityContext/privileged\n        value: false\n",
			"argo/app.yaml": "apiVersion: argoproj.io/v1alpha1\nkind: Application\nmetadata:\n  name: a\nspec:\n  source:\n    repoURL: test/url\n    path: base\n",
		}, true, []model.KustomizeIdentity{
			{RenderRoot: "base (deployed by argo/app.yaml)", ResourceID: "apps/Deployment||web"},
			{RenderRoot: "overlays/dev", ResourceID: "apps/Deployment||web"},
		}, nil)
		require.Empty(t, got, "the override patches the problem away for the deployed base, and the overlay does too")
	})

	t.Run("a customized declaration deploys the base as customized, at the place that defines it", func(t *testing.T) {
		got, _ := scanKustomize(t, map[string]string{
			"base/kustomization.yaml":         "resources:\n  - deployment.yaml\n",
			"base/deployment.yaml":            privilegedDeployment,
			"overlays/dev/kustomization.yaml": "resources:\n  - ../../base\n",
			"argo/app.yaml": "apiVersion: argoproj.io/v1alpha1\nkind: Application\nmetadata:\n  name: a\nspec:\n  source:\n    repoURL: test/url\n    path: base\n" +
				"    kustomize:\n      namePrefix: dev-\n",
		}, true, []model.KustomizeIdentity{
			{RenderRoot: "base (deployed by argo/app.yaml)", ResourceID: "apps/Deployment||dev-web"},
			{RenderRoot: "overlays/dev", ResourceID: "apps/Deployment||web"},
		})
		require.ElementsMatch(t, []kustomizeFinding{
			{"base/deployment.yaml", "base (deployed by argo/app.yaml)", 12},
			{"base/deployment.yaml", "overlays/dev", 12},
		}, got, "the prefix renames the object, and the finding is still on the line that defines it")
	})

	t.Run("a declaration that patches the problem away leaves nothing to report for it", func(t *testing.T) {
		got, _ := scanKustomize(t, map[string]string{
			"base/kustomization.yaml": "resources:\n  - deployment.yaml\n",
			"base/deployment.yaml":    privilegedDeployment,
			"argo/app.yaml": "apiVersion: argoproj.io/v1alpha1\nkind: Application\nmetadata:\n  name: a\nspec:\n  source:\n    repoURL: test/url\n    path: base\n" +
				"    kustomize:\n      patches:\n      - target: {kind: Deployment}\n        patch: |-\n          - op: replace\n" +
				"            path: /spec/template/spec/containers/0/securityContext/privileged\n            value: false\n",
		}, true, []model.KustomizeIdentity{
			{RenderRoot: "base", ResourceID: "apps/Deployment||web"},
			{RenderRoot: "base (deployed by argo/app.yaml)", ResourceID: "apps/Deployment||web"},
		})
		// Only the base as a root of the scan reports it: it is not what the
		// Application deploys.
		require.Equal(t, []kustomizeFinding{{"base/deployment.yaml", "base", 12}}, got)
	})

	t.Run("a declaration can deploy a problem the base does not have", func(t *testing.T) {
		got, _ := scanKustomize(t, map[string]string{
			"base/kustomization.yaml":         "resources:\n  - deployment.yaml\n",
			"base/deployment.yaml":            strings.Replace(privilegedDeployment, "privileged: true", "privileged: false", 1),
			"overlays/dev/kustomization.yaml": "resources:\n  - ../../base\n",
			"argo/app.yaml": "apiVersion: argoproj.io/v1alpha1\nkind: Application\nmetadata:\n  name: a\nspec:\n  source:\n    repoURL: test/url\n    path: base\n" +
				"    kustomize:\n      patches:\n      - target: {kind: Deployment}\n        patch: |-\n          - op: replace\n" +
				"            path: /spec/template/spec/containers/0/securityContext/privileged\n            value: true\n",
		}, true, []model.KustomizeIdentity{{RenderRoot: "base (deployed by argo/app.yaml)", ResourceID: "apps/Deployment||web"}})
		// An object a patch changes is reported at the file that defines it, as
		// for every patched object.
		require.Equal(t, []kustomizeFinding{{"base/deployment.yaml", "base (deployed by argo/app.yaml)", 1}}, got)
	})

	t.Run("a Flux artifact without a file the build reads is not what was rendered", func(t *testing.T) {
		files := func(sourceignore string) map[string]string {
			return map[string]string{
				"base/kustomization.yaml": "resources:\n  - deployment.yaml\n",
				"base/deployment.yaml":    privilegedDeployment,
				"overlays/dev/kustomization.yaml": "resources:\n  - ../../base\npatches:\n  - target: {kind: Deployment, name: web}\n" +
					"    patch: |-\n      - op: replace\n        path: /spec/template/spec/containers/0/securityContext/privileged\n        value: false\n",
				"flux/source.yaml": "apiVersion: source.toolkit.fluxcd.io/v1\nkind: GitRepository\nmetadata:\n  name: repo\n  namespace: flux-system\nspec:\n  url: test/url\n",
				"flux/sync.yaml": "apiVersion: kustomize.toolkit.fluxcd.io/v1\nkind: Kustomization\nmetadata:\n  name: app\n  namespace: flux-system\n" +
					"spec:\n  path: ./base\n  sourceRef:\n    kind: GitRepository\n    name: repo\n",
				".sourceignore": sourceignore,
			}
		}
		identities := []model.KustomizeIdentity{
			{RenderRoot: "base", ResourceID: "apps/Deployment||web"},
			{RenderRoot: "overlays/dev", ResourceID: "apps/Deployment||web"},
		}
		got, _ := scanKustomize(t, files("docs/\n"), true, identities)
		require.Equal(t, []kustomizeFinding{{"base/deployment.yaml", "base", 12}}, got, "an unrelated exclusion changes nothing")
		got, _ = scanKustomize(t, files("base/kustomization.yaml\n"), true, []model.KustomizeIdentity{{RenderRoot: "overlays/dev", ResourceID: "apps/Deployment||web"}})
		require.Empty(t, got, "Flux would build another kustomization: nothing here says what it deploys")
	})

	t.Run("a deeper Flux ignore file can include again what a shallower one excludes", func(t *testing.T) {
		got, _ := scanKustomize(t, map[string]string{
			"base/kustomization.yaml":         "resources:\n  - deployment.yaml\n",
			"base/deployment.yaml":            privilegedDeployment,
			"base/.sourceignore":              "!*.yaml\n",
			"overlays/dev/kustomization.yaml": "resources:\n  - ../../base\n",
			"flux/source.yaml":                "apiVersion: source.toolkit.fluxcd.io/v1\nkind: GitRepository\nmetadata:\n  name: repo\n  namespace: flux-system\nspec:\n  url: test/url\n",
			"flux/sync.yaml": "apiVersion: kustomize.toolkit.fluxcd.io/v1\nkind: Kustomization\nmetadata:\n  name: app\n  namespace: flux-system\n" +
				"spec:\n  path: ./base\n  sourceRef:\n    kind: GitRepository\n    name: repo\n",
			".sourceignore": "overlays/\n*.secret\n",
		}, true, []model.KustomizeIdentity{
			{RenderRoot: "base", ResourceID: "apps/Deployment||web"},
			{RenderRoot: "overlays/dev", ResourceID: "apps/Deployment||web"},
		})
		// base is a root only because the Flux Kustomization deploys it: the
		// root .sourceignore would exclude its files if the deeper one did not
		// include them again.
		require.ElementsMatch(t, []kustomizeFinding{
			{"base/deployment.yaml", "base", 12},
			{"base/deployment.yaml", "overlays/dev", 12},
		}, got)
	})

	t.Run("two declarations that deploy a base differently are both reported", func(t *testing.T) {
		app := func(name, prefix string) string {
			return "apiVersion: argoproj.io/v1alpha1\nkind: Application\nmetadata:\n  name: " + name + "\nspec:\n  source:\n" +
				"    repoURL: test/url\n    path: base\n    kustomize:\n      namePrefix: " + prefix + "\n"
		}
		got, _ := scanKustomize(t, map[string]string{
			"base/kustomization.yaml":         "resources:\n  - deployment.yaml\n",
			"base/deployment.yaml":            privilegedDeployment,
			"overlays/dev/kustomization.yaml": "resources:\n  - ../../base\n",
			"argo/apps.yaml":                  app("a", "one-") + "---\n" + app("b", "two-"),
		}, true, []model.KustomizeIdentity{
			{RenderRoot: "overlays/dev", ResourceID: "apps/Deployment||web"},
			{RenderRoot: "base (deployed by argo/apps.yaml: Application a)", ResourceID: "apps/Deployment||one-web"},
			{RenderRoot: "base (deployed by argo/apps.yaml: Application b)", ResourceID: "apps/Deployment||two-web"},
		})
		require.ElementsMatch(t, []kustomizeFinding{
			{"base/deployment.yaml", "overlays/dev", 12},
			{"base/deployment.yaml", "base (deployed by argo/apps.yaml: Application a)", 12},
			{"base/deployment.yaml", "base (deployed by argo/apps.yaml: Application b)", 12},
		}, got)
	})

	t.Run("Argo CD and Flux deploying a base as it is are two roots", func(t *testing.T) {
		got, _ := scanKustomize(t, map[string]string{
			"base/kustomization.yaml":         "resources:\n  - deployment.yaml\n",
			"base/deployment.yaml":            privilegedDeployment,
			"overlays/dev/kustomization.yaml": "resources:\n  - ../../base\n",
			"argo/app.yaml": "apiVersion: argoproj.io/v1alpha1\nkind: Application\nmetadata:\n  name: a\nspec:\n  source:\n" +
				"    repoURL: test/url\n    path: base\n",
			"flux/source.yaml": "apiVersion: source.toolkit.fluxcd.io/v1\nkind: GitRepository\nmetadata:\n  name: repo\n  namespace: flux-system\nspec:\n  url: test/url\n",
			"flux/sync.yaml": "apiVersion: kustomize.toolkit.fluxcd.io/v1\nkind: Kustomization\nmetadata:\n  name: app\n  namespace: flux-system\n" +
				"spec:\n  path: ./base\n  sourceRef:\n    kind: GitRepository\n    name: repo\n",
		}, true, []model.KustomizeIdentity{
			{RenderRoot: "overlays/dev", ResourceID: "apps/Deployment||web"},
			{RenderRoot: "base (deployed by argo/app.yaml: Application a)", ResourceID: "apps/Deployment||web"},
			{RenderRoot: "base (deployed by flux/sync.yaml: Kustomization flux-system/app)", ResourceID: "apps/Deployment||web"},
		})
		require.ElementsMatch(t, []kustomizeFinding{
			{"base/deployment.yaml", "overlays/dev", 12},
			{"base/deployment.yaml", "base (deployed by argo/app.yaml: Application a)", 12},
			{"base/deployment.yaml", "base (deployed by flux/sync.yaml: Kustomization flux-system/app)", 12},
		}, got)
	})

	t.Run("an Application whose source fails to render deploys nothing", func(t *testing.T) {
		app := "apiVersion: argoproj.io/v1alpha1\nkind: Application\nmetadata:\n  name: a\nspec:\n  sources:\n" +
			"  - repoURL: test/url\n    path: base\n    kustomize:\n      namePrefix: p-\n" +
			"  - repoURL: test/url\n    path: broken\n    kustomize:\n      namePrefix: q-\n"
		got, _ := scanKustomize(t, map[string]string{
			"base/kustomization.yaml":         "resources:\n  - deployment.yaml\n",
			"base/deployment.yaml":            privilegedDeployment,
			"overlays/dev/kustomization.yaml": "resources:\n  - ../../base\n",
			"broken/kustomization.yaml":       "resources:\n  - missing.yaml\n",
			"argo/app.yaml":                   app,
		}, true, []model.KustomizeIdentity{{RenderRoot: "overlays/dev", ResourceID: "apps/Deployment||web"}})
		require.Equal(t, []kustomizeFinding{{"base/deployment.yaml", "overlays/dev", 12}}, got,
			"Argo CD generates none of the Application's manifests")
	})

	t.Run("an unchanged source that fails fails its Application", func(t *testing.T) {
		app := "apiVersion: argoproj.io/v1alpha1\nkind: Application\nmetadata:\n  name: a\nspec:\n  sources:\n" +
			"  - repoURL: test/url\n    path: base\n    kustomize:\n      namePrefix: p-\n" +
			"  - repoURL: test/url\n    path: broken\n"
		got, _ := scanKustomize(t, map[string]string{
			"base/kustomization.yaml":         "resources:\n  - deployment.yaml\n",
			"base/deployment.yaml":            privilegedDeployment,
			"overlays/dev/kustomization.yaml": "resources:\n  - ../../base\n",
			"broken/kustomization.yaml":       "resources:\n  - missing.yaml\n",
			"argo/app.yaml":                   app,
		}, true, []model.KustomizeIdentity{{RenderRoot: "overlays/dev", ResourceID: "apps/Deployment||web"}})
		require.Equal(t, []kustomizeFinding{{"base/deployment.yaml", "overlays/dev", 12}}, got)
	})

	t.Run("Argo CD refuses a file outside the kustomization's directory", func(t *testing.T) {
		got, _ := scanKustomize(t, map[string]string{
			"base/kustomization.yaml":         "resources:\n  - deployment.yaml\n  - ../shared/extra.yaml\n",
			"base/deployment.yaml":            privilegedDeployment,
			"shared/extra.yaml":               "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: extra\n",
			"overlays/dev/kustomization.yaml": "resources:\n  - ../../base\n",
			"argo/app.yaml": "apiVersion: argoproj.io/v1alpha1\nkind: Application\nmetadata:\n  name: a\nspec:\n  source:\n" +
				"    repoURL: test/url\n    path: base\n    kustomize:\n      namePrefix: p-\n",
		}, true, []model.KustomizeIdentity{{RenderRoot: "overlays/dev", ResourceID: "apps/Deployment||web"}})
		require.Equal(t, []kustomizeFinding{{"base/deployment.yaml", "overlays/dev", 12}}, got,
			"the Application cannot be generated with kustomize's default load restriction")
	})

	t.Run("Flux builds the kustomization file its artifact holds", func(t *testing.T) {
		got, _ := scanKustomize(t, map[string]string{
			"base/kustomization.yaml": "resources:\n  - deployment.yaml\n",
			"base/kustomization.yml":  "resources: []\n",
			"base/deployment.yaml":    privilegedDeployment,
			".sourceignore":           "base/kustomization.yml\n",
			"flux/source.yaml":        "apiVersion: source.toolkit.fluxcd.io/v1\nkind: GitRepository\nmetadata:\n  name: repo\n  namespace: flux-system\nspec:\n  url: test/url\n",
			"flux/sync.yaml": "apiVersion: kustomize.toolkit.fluxcd.io/v1\nkind: Kustomization\nmetadata:\n  name: app\n  namespace: flux-system\n" +
				"spec:\n  path: ./base\n  sourceRef:\n    kind: GitRepository\n    name: repo\n",
		}, true, []model.KustomizeIdentity{{RenderRoot: "base (deployed by flux/sync.yaml)", ResourceID: "apps/Deployment||web"}})
		require.Equal(t, []kustomizeFinding{{"base/deployment.yaml", "base (deployed by flux/sync.yaml)", 12}}, got)
	})

	t.Run("a root of the scan is scanned as that root alone", func(t *testing.T) {
		got, _ := scanKustomize(t, map[string]string{
			"base/kustomization.yaml":          "resources:\n  - deployment.yaml\n",
			"base/deployment.yaml":             privilegedDeployment,
			"overlays/prod/kustomization.yaml": "resources:\n  - ../../base\n",
			"argo/app.yaml": "apiVersion: argoproj.io/v1alpha1\nkind: Application\nmetadata:\n  name: a\nspec:\n" +
				"  destination: {namespace: dest}\n  source:\n    repoURL: test/url\n    path: overlays/prod\n" +
				"    kustomize:\n      namePrefix: p-\n",
		}, true, []model.KustomizeIdentity{{RenderRoot: "overlays/prod", ResourceID: "apps/Deployment||web"}})
		require.Equal(t, []kustomizeFinding{{"base/deployment.yaml", "overlays/prod", 12}}, got)
	})

	t.Run("a root of the scan that fails to render is scanned as deployed", func(t *testing.T) {
		// The replacement's source is a Service only the component the
		// Application adds provides: on disk the root fails at render time.
		got, _ := scanKustomize(t, map[string]string{
			"web/kustomization.yaml": "resources:\n  - deployment.yaml\nreplacements:\n" +
				"  - source: {kind: Service, name: side, fieldPath: metadata.name}\n" +
				"    targets:\n      - select: {kind: Deployment, name: web}\n        fieldPaths: [metadata.labels.svc]\n",
			"web/deployment.yaml": strings.NewReplacer("privileged: true", "privileged: false",
				"  name: web\nspec:", "  name: web\n  labels: {svc: x}\nspec:").Replace(privilegedDeployment),
			"web/comp/kustomization.yaml": "apiVersion: kustomize.config.k8s.io/v1alpha1\nkind: Component\nresources:\n  - side.yaml\n",
			"web/comp/side.yaml":          "apiVersion: v1\nkind: Service\nmetadata:\n  name: side\n",
			"argo/app.yaml": "apiVersion: argoproj.io/v1alpha1\nkind: Application\nmetadata:\n  name: a\nspec:\n  source:\n    repoURL: test/url\n    path: web\n" +
				"    kustomize:\n      components: [comp]\n      patches:\n      - target: {kind: Deployment}\n        patch: |-\n          - op: replace\n" +
				"            path: /spec/template/spec/containers/0/securityContext/privileged\n            value: true\n",
		}, true, []model.KustomizeIdentity{{RenderRoot: "web (deployed by argo/app.yaml)", ResourceID: "apps/Deployment||web"}})
		require.Equal(t, []kustomizeFinding{{"web/deployment.yaml", "web (deployed by argo/app.yaml)", 1}}, got)
	})

	t.Run("a rule across objects sees the whole deployment", func(t *testing.T) {
		policy := "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  name: deny\nspec:\n  podSelector: {}\n"
		got, _ := scanKustomize(t, map[string]string{
			"app/kustomization.yaml":     "resources:\n  - deployment.yaml\n  - policy.yaml\n",
			"app/deployment.yaml":        privilegedDeployment,
			"app/policy.yaml":            policy,
			"overlay/kustomization.yaml": "resources:\n  - ../app\n",
			"argo/app.yaml": "apiVersion: argoproj.io/v1alpha1\nkind: Application\nmetadata:\n  name: a\nspec:\n  source:\n" +
				"    repoURL: test/url\n    path: app\n    kustomize:\n      patches:\n      - target: {kind: NetworkPolicy}\n" +
				"        patch: |-\n          $patch: delete\n          apiVersion: networking.k8s.io/v1\n          kind: NetworkPolicy\n" +
				"          metadata:\n            name: deny\n",
		}, true, []model.KustomizeIdentity{{RenderRoot: "app (deployed by argo/app.yaml)", ResourceID: "apps/Deployment||web"}}, "k8s_scoped")
		// Only the deployment, which drops the policy, leaves the Deployment
		// without one.
		require.Len(t, got, 1)
		require.Equal(t, "app (deployed by argo/app.yaml)", got[0].root)
	})

	t.Run("Flux builds from the artifact all the way down", func(t *testing.T) {
		flux := map[string]string{
			"flux/source.yaml": "apiVersion: source.toolkit.fluxcd.io/v1\nkind: GitRepository\nmetadata:\n  name: repo\n  namespace: flux-system\nspec:\n  url: test/url\n",
			"flux/sync.yaml": "apiVersion: kustomize.toolkit.fluxcd.io/v1\nkind: Kustomization\nmetadata:\n  name: app\n  namespace: flux-system\n" +
				"spec:\n  path: ./app\n  namePrefix: f-\n  sourceRef:\n    kind: GitRepository\n    name: repo\n",
		}
		with := func(extra map[string]string) map[string]string {
			out := map[string]string{"base/deployment.yaml": privilegedDeployment}
			maps.Copy(out, flux)
			maps.Copy(out, extra)
			return out
		}
		want := []model.KustomizeIdentity{{RenderRoot: "app (deployed by flux/sync.yaml)", ResourceID: "apps/Deployment||f-web"}}
		// A nested base whose second kustomization file the artifact leaves out.
		got, _ := scanKustomize(t, with(map[string]string{
			"app/kustomization.yaml":  "resources:\n  - ../base\n",
			"base/kustomization.yaml": "resources:\n  - deployment.yaml\n",
			"base/kustomization.yml":  "resources: []\n",
			".sourceignore":           "base/kustomization.yml\n",
		}), true, want)
		require.Equal(t, []kustomizeFinding{{"base/deployment.yaml", "app (deployed by flux/sync.yaml)", 12}}, got)
		// A root kustomization with a field Flux's generator drops.
		got, _ = scanKustomize(t, with(map[string]string{
			"app/kustomization.yaml":  "resources:\n  - ../base\nnotAKustomizeField: true\n",
			"base/kustomization.yaml": "resources:\n  - deployment.yaml\n",
		}), true, want)
		require.Equal(t, []kustomizeFinding{{"base/deployment.yaml", "app (deployed by flux/sync.yaml)", 12}}, got)
	})

	t.Run("an Application of another repo does not deploy a base", func(t *testing.T) {
		got, _ := scanKustomize(t, map[string]string{
			"base/kustomization.yaml":         "resources:\n  - deployment.yaml\n",
			"base/deployment.yaml":            privilegedDeployment,
			"overlays/dev/kustomization.yaml": "resources:\n  - ../../base\n",
			"argo/app.yaml":                   "apiVersion: argoproj.io/v1alpha1\nkind: Application\nmetadata:\n  name: a\nspec:\n  source:\n    repoURL: https://github.com/other/repo.git\n    path: base\n",
		}, true, []model.KustomizeIdentity{{RenderRoot: "overlays/dev", ResourceID: "apps/Deployment||web"}})
		require.Equal(t, []kustomizeFinding{{"base/deployment.yaml", "overlays/dev", 12}}, got)
	})

	t.Run("a Flux Kustomization deploys a base only when its GitRepository is this repository", func(t *testing.T) {
		for name, tc := range map[string]struct {
			url   string
			roots []string
		}{
			"this repository":    {"test/url", []string{"base", "overlays/dev"}},
			"another repository": {"https://github.com/other/repo.git", []string{"overlays/dev"}},
		} {
			t.Run(name, func(t *testing.T) {
				var identities []model.KustomizeIdentity
				var want []kustomizeFinding
				for _, r := range tc.roots {
					identities = append(identities, model.KustomizeIdentity{RenderRoot: r, ResourceID: "apps/Deployment||web"})
					want = append(want, kustomizeFinding{"base/deployment.yaml", r, 12})
				}
				got, _ := scanKustomize(t, map[string]string{
					"base/kustomization.yaml":         "resources:\n  - deployment.yaml\n",
					"base/deployment.yaml":            privilegedDeployment,
					"overlays/dev/kustomization.yaml": "resources:\n  - ../../base\n",
					"flux/source.yaml": "apiVersion: source.toolkit.fluxcd.io/v1\nkind: GitRepository\nmetadata:\n  name: repo\n  namespace: flux-system\n" +
						"spec:\n  url: " + tc.url + "\n",
					"flux/sync.yaml": "apiVersion: kustomize.toolkit.fluxcd.io/v1\nkind: Kustomization\nmetadata:\n  name: app\n  namespace: flux-system\n" +
						"spec:\n  path: ./base\n  sourceRef:\n    kind: GitRepository\n    name: repo\n",
				}, true, identities)
				require.ElementsMatch(t, want, got)
			})
		}
	})

}
