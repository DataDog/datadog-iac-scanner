package test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/internal/console"
	"github.com/DataDog/datadog-iac-scanner/pkg/featureflags"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/scan"
	"github.com/stretchr/testify/require"
)

func mustAbs(t *testing.T, p string) string {
	t.Helper()
	abs, err := filepath.Abs(p)
	require.NoError(t, err)
	return abs
}

var fingerprintRuleIDByQueryID = map[string]string{
	"kubernetes-container-is-privileged": "dd29336b-fe57-445b-a26e-e6aa867ae609",
	"test-kubernetes-secret-with-data":   "00000000-0000-4000-8000-00000000c1de",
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
	metadata, err := console.ExecuteScan(ctx, params)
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

// Test_E2ETerraformPlanFlag verifies that:
// 1. Terraform plan JSON files are scanned when the flag is enabled
// 2. CloudFormation JSON files are NOT scanned (even though they are JSON)
// 3. The flag correctly gates the JSON parser registration
func Test_E2ETerraformPlanFlag(t *testing.T) {
	fixturesDir := filepath.Join("..", "fixtures", "tfplan_flag_test")

	t.Run("tfplan scanned with flag enabled", func(t *testing.T) {
		params, ctx := scan.GetDefaultParameters(context.Background(), "")
		params.Path = []string{filepath.Join(fixturesDir, "tfplan.json")}
		params.OutputPath = t.TempDir()
		params.QueriesPath = []string{mustAbs(t, filepath.Join("..", "..", "assets", "queries"))}
		params.ShouldScanTfPlans = true
		params.Platform = []string{"terraform"}
		params.FlagEvaluator = featureflags.NewLocalEvaluator()
		params.SCIInfo = model.SCIInfo{
			DiffAware:            model.DiffAware{Enabled: false},
			RepositoryCommitInfo: model.RepositoryCommitInfo{RepositoryUrl: "test/url", CommitSHA: "test/hash", Branch: "test/branch"},
		}

		metadata, err := console.ExecuteScan(ctx, params)
		require.NoError(t, err)

		// Verify that the Terraform plan JSON file was processed
		require.Greater(t, metadata.Stats.Files, 0, "Terraform plan JSON should be scanned when flag is enabled")
	})

	t.Run("tfplan not scanned with flag disabled", func(t *testing.T) {
		params, ctx := scan.GetDefaultParameters(context.Background(), "")
		params.Path = []string{filepath.Join(fixturesDir, "tfplan.json")}
		params.OutputPath = t.TempDir()
		params.QueriesPath = []string{mustAbs(t, filepath.Join("..", "..", "assets", "queries"))}
		params.ShouldScanTfPlans = false
		params.Platform = []string{"terraform"}
		params.FlagEvaluator = featureflags.NewLocalEvaluator()
		params.SCIInfo = model.SCIInfo{
			DiffAware:            model.DiffAware{Enabled: false},
			RepositoryCommitInfo: model.RepositoryCommitInfo{RepositoryUrl: "test/url", CommitSHA: "test/hash", Branch: "test/branch"},
		}

		metadata, err := console.ExecuteScan(ctx, params)
		require.NoError(t, err)

		// Verify that the Terraform plan JSON file was NOT processed
		require.Equal(t, 0, metadata.Stats.Files, "Terraform plan JSON should not be scanned when flag is disabled")
	})

	t.Run("cloudformation json not scanned even with flag enabled", func(t *testing.T) {
		params, ctx := scan.GetDefaultParameters(context.Background(), "")
		params.Path = []string{filepath.Join(fixturesDir, "cloudformation.json")}
		params.OutputPath = t.TempDir()
		params.QueriesPath = []string{mustAbs(t, filepath.Join("..", "..", "assets", "queries"))}
		params.ShouldScanTfPlans = true
		params.Platform = []string{"cloudformation"}
		params.FlagEvaluator = featureflags.NewLocalEvaluator()
		params.SCIInfo = model.SCIInfo{
			DiffAware:            model.DiffAware{Enabled: false},
			RepositoryCommitInfo: model.RepositoryCommitInfo{RepositoryUrl: "test/url", CommitSHA: "test/hash", Branch: "test/branch"},
		}

		metadata, err := console.ExecuteScan(ctx, params)
		require.NoError(t, err)

		// CloudFormation JSON files should NOT be processed because the JSON parser
		// is gated to only process Terraform JSON files
		require.Equal(t, 0, metadata.Stats.Files, "CloudFormation JSON should not be scanned (JSON parser only processes Terraform)")
	})

	t.Run("both files in same scan - only tfplan scanned", func(t *testing.T) {
		params, ctx := scan.GetDefaultParameters(context.Background(), "")
		params.Path = []string{fixturesDir}
		params.OutputPath = t.TempDir()
		params.QueriesPath = []string{mustAbs(t, filepath.Join("..", "..", "assets", "queries"))}
		params.ShouldScanTfPlans = true
		params.Platform = []string{"terraform", "cloudformation"}
		params.FlagEvaluator = featureflags.NewLocalEvaluator()
		params.SCIInfo = model.SCIInfo{
			DiffAware:            model.DiffAware{Enabled: false},
			RepositoryCommitInfo: model.RepositoryCommitInfo{RepositoryUrl: "test/url", CommitSHA: "test/hash", Branch: "test/branch"},
		}

		metadata, err := console.ExecuteScan(ctx, params)
		require.NoError(t, err)

		// Should only process the Terraform plan JSON, not the CloudFormation JSON
		// The CloudFormation JSON file is filtered out by the analyzer because
		// it's a JSON file but not a Terraform plan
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
	return scanKustomizeWith(t, files, enable, expected, nil, rules...)
}

func scanKustomizePlatform(t *testing.T, files map[string]string, enable bool, platform string,
	expected []model.KustomizeIdentity, rules ...string) ([]kustomizeFinding, string) {
	return scanKustomizeWith(t, files, enable, expected, func(params *scan.Parameters) {
		params.Platform = []string{platform}
	}, rules...)
}

func scanKustomizeWith(t *testing.T, files map[string]string, enable bool, expected []model.KustomizeIdentity,
	configure func(*scan.Parameters), rules ...string) ([]kustomizeFinding, string) {
	findings, raw, _ := scanKustomizeWithMetadata(t, files, enable, expected, configure, rules...)
	return findings, raw
}

func scanKustomizeWithMetadata(t *testing.T, files map[string]string, enable bool, expected []model.KustomizeIdentity,
	configure func(*scan.Parameters), rules ...string) ([]kustomizeFinding, string, scan.ScanMetadata) {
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
	params.ReportFormats = []string{"sarif", "json", "simple-json"}
	if len(rules) == 0 {
		rules = []string{"k8s"}
	}
	params.QueriesPath = nil
	for _, r := range rules {
		params.QueriesPath = append(params.QueriesPath, mustAbs(t, filepath.Join("testdata", "rules", r)))
	}
	params.ChangedDefaultQueryPath = true
	params.EnableKustomize = enable
	if configure != nil {
		configure(params)
	}
	params.SCIInfo = model.SCIInfo{RepositoryCommitInfo: model.RepositoryCommitInfo{RepositoryUrl: "test/url"}}
	sci := params.SCIInfo
	params.FlagEvaluator = featureflags.NewLocalEvaluator()
	metadata, err := console.ExecuteScan(ctx, params)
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
	for _, name := range []string{"kics-result.sarif", "kics-result.json", "kics-result.simple.json"} {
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

	t.Run("one finding per overlay on the base line", func(t *testing.T) {
		got, raw := scanKustomize(t, tree(nil), true, []model.KustomizeIdentity{devIdentity, prodIdentity})
		require.Equal(t, []kustomizeFinding{
			{"base/deployment.yaml", "overlays/dev", 12}, {"base/deployment.yaml", "overlays/prod", 12},
		}, got)
		require.NotContains(t, raw, "canary-e2e-literal")
		require.NotContains(t, raw, "Y2FuYXJ5LWUyZS1saXRlcmFs") // base64 of the canary
	})

	t.Run("normal scan omits Kustomize safety-net metadata", func(t *testing.T) {
		_, _, metadata := scanKustomizeWithMetadata(t, tree(nil), true, []model.KustomizeIdentity{devIdentity, prodIdentity}, nil)
		require.False(t, metadata.KustomizeSafetyNet)
		require.False(t, metadata.Incomplete)
		encoded, err := json.Marshal(metadata)
		require.NoError(t, err)
		var fields map[string]json.RawMessage
		require.NoError(t, json.Unmarshal(encoded, &fields))
		require.NotContains(t, fields, "KustomizeSafetyNet")
	})

	serviceAccountDeployment := func(name string) string {
		return "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: " + name + "\nspec:\n  template:\n    spec:\n" +
			"      serviceAccountName: shared\n      containers:\n        - name: c\n          image: nginx\n"
	}
	t.Run("a rendered shared ServiceAccount groups workload findings under its identity", func(t *testing.T) {
		got, raw := scanKustomize(t, map[string]string{
			"app/kustomization.yaml": "namePrefix: prod-\nresources: [a.yaml, b.yaml, sa.yaml]\n",
			"app/a.yaml":             serviceAccountDeployment("a"),
			"app/b.yaml":             serviceAccountDeployment("b"),
			"app/sa.yaml":            "apiVersion: v1\nkind: ServiceAccount\nmetadata:\n  name: shared\n",
		}, true, []model.KustomizeIdentity{{RenderRoot: "app", ResourceID: "/ServiceAccount||prod-shared"}}, "k8s_sa_probe")
		require.Equal(t, []kustomizeFinding{{"app/a.yaml", "app", 8}}, got)
		require.Contains(t, raw, "IAC_RESOURCE_TYPE:ServiceAccount")
		require.Contains(t, raw, "IAC_RESOURCE_NAME:shared")
		require.NotContains(t, raw, "IAC_RESOURCE_NAME:prod-shared")
	})

	t.Run("a shared source ServiceAccount keeps its name across colliding nested renders", func(t *testing.T) {
		got, raw := scanKustomize(t, map[string]string{
			"app/kustomization.yaml":          "resources: [base, prefix-a, prefix-b, d1.yaml, d2.yaml]\n",
			"app/base/kustomization.yaml":     "resources: [sa.yaml]\n",
			"app/base/sa.yaml":                "apiVersion: v1\nkind: ServiceAccount\nmetadata:\n  name: shared\n",
			"app/prefix-a/kustomization.yaml": "namePrefix: a-\nresources: [../base]\n",
			"app/prefix-b/kustomization.yaml": "namePrefix: b-\nresources: [../base]\n",
			"app/d1.yaml":                     serviceAccountDeployment("d1"),
			"app/d2.yaml":                     serviceAccountDeployment("d2"),
		}, true, []model.KustomizeIdentity{{RenderRoot: "app", ResourceID: "/ServiceAccount||shared"}}, "k8s_sa_probe")
		require.Equal(t, []kustomizeFinding{{"app/d1.yaml", "app", 8}}, got)
		require.Contains(t, raw, "IAC_RESOURCE_NAME:shared")
		require.NotContains(t, raw, "IAC_RESOURCE_NAME:a-shared")
		require.NotContains(t, raw, "IAC_RESOURCE_NAME:b-shared")
	})

	t.Run("an absent shared ServiceAccount keeps one finding per workload", func(t *testing.T) {
		got, _ := scanKustomize(t, map[string]string{
			"app/kustomization.yaml": "namePrefix: prod-\nresources: [a.yaml, b.yaml]\n",
			"app/a.yaml":             serviceAccountDeployment("a"),
			"app/b.yaml":             serviceAccountDeployment("b"),
		}, true, []model.KustomizeIdentity{
			{RenderRoot: "app", ResourceID: "apps/Deployment||prod-a"},
			{RenderRoot: "app", ResourceID: "apps/Deployment||prod-b"},
		}, "k8s_sa_probe")
		require.Equal(t, []kustomizeFinding{{"app/a.yaml", "app", 8}, {"app/b.yaml", "app", 8}}, got)
	})

	t.Run("a patch fixing prod leaves dev", func(t *testing.T) {
		got, _ := scanKustomize(t, tree(map[string]string{
			"overlays/prod/kustomization.yaml": "resources:\n  - ../../base\npatches:\n  - path: fix.yaml\n",
			"overlays/prod/fix.yaml": "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  template:\n" +
				"    spec:\n      containers:\n        - name: web\n          securityContext:\n            privileged: false\n",
		}), true, []model.KustomizeIdentity{devIdentity})
		require.Equal(t, []kustomizeFinding{{"base/deployment.yaml", "overlays/dev", 12}}, got)
	})

	t.Run("the last patch writer is reported over a privileged base container", func(t *testing.T) {
		base := `apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
spec:
  template:
    spec:
      containers:
        - name: a
          image: nginx
          securityContext:
            privileged: true
`
		patch := `apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
spec:
  template:
    spec:
      containers:
        - name: b
          image: nginx
          securityContext:
            privileged: true
`
		got, _ := scanKustomize(t, map[string]string{
			"base/kustomization.yaml":          "resources: [deployment.yaml]\n",
			"base/deployment.yaml":             base,
			"overlays/prod/kustomization.yaml": "resources: [../../base]\npatches:\n  - path: add-b.yaml\n",
			"overlays/prod/add-b.yaml":         patch,
		}, true, []model.KustomizeIdentity{{RenderRoot: "overlays/prod", ResourceID: "apps/Deployment||web"}})
		require.Equal(t, []kustomizeFinding{{"overlays/prod/add-b.yaml", "overlays/prod", 12}}, got)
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
	patch := "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  template:\n    spec:\n" +
		"      containers:\n        - name: web\n          securityContext:\n%s            privileged: true\n"
	indent := func(s, prefix string) string {
		return prefix + strings.ReplaceAll(strings.TrimSuffix(s, "\n"), "\n", "\n"+prefix) + "\n"
	}
	patchIdentity := []model.KustomizeIdentity{{RenderRoot: "overlays/dev", ResourceID: "apps/Deployment||web"}}
	t.Run("a field set by an overlay patch lands on the patch", func(t *testing.T) {
		for name, files := range map[string]map[string]string{
			"strategic merge file": {"overlays/dev/kustomization.yaml": "resources:\n  - ../../base\npatches:\n  - path: p.yaml\n",
				"overlays/dev/p.yaml": fmt.Sprintf(patch, "")},
			"inline": {"overlays/dev/kustomization.yaml": "resources:\n  - ../../base\npatches:\n  - patch: |-\n" +
				indent(fmt.Sprintf(patch, ""), "      ")},
			"added field": {"overlays/dev/kustomization.yaml": "resources:\n  - ../../base\npatches:\n  - path: p.yaml\n",
				"overlays/dev/p.yaml": fmt.Sprintf(patch, ""), "base/deployment.yaml": strings.Replace(safeBase,
					"          securityContext:\n            privileged: false\n", "", 1)},
			"json 6902": {"overlays/dev/kustomization.yaml": "resources:\n  - ../../base\npatches:\n  - path: p.yaml\n" +
				"    target: {kind: Deployment, name: web}\n",
				"overlays/dev/p.yaml": "- op: replace\n  path: /spec/template/spec/containers/0/securityContext/privileged\n  value: true\n"},
		} {
			files["base/kustomization.yaml"] = "resources:\n  - deployment.yaml\n"
			if _, ok := files["base/deployment.yaml"]; !ok {
				files["base/deployment.yaml"] = safeBase
			}
			got, _ := scanKustomize(t, files, true, patchIdentity)
			want := kustomizeFinding{"overlays/dev/p.yaml", "overlays/dev", 11}
			switch name {
			case "json 6902":
				// A list index never proves which container it selects: the
				// field keeps its base line.
				want = kustomizeFinding{"base/deployment.yaml", "overlays/dev", 12}
			case "inline":
				want = kustomizeFinding{"overlays/dev/kustomization.yaml", "overlays/dev", 15}
			}
			require.Equal(t, []kustomizeFinding{want}, got, name)
			rawFindings, _ := scanKustomize(t, files, false, nil)
			for _, rawFinding := range rawFindings {
				require.True(t, slices.ContainsFunc(got, func(f kustomizeFinding) bool { return f.file == rawFinding.file }),
					"%s: raw finding on %s lost", name, rawFinding.file)
			}
		}
	})

	t.Run("a suppression comment in a patch is honored", func(t *testing.T) {
		ignored := fmt.Sprintf(patch, "            # dd-iac-scan ignore-line\n")
		for name, overlay := range map[string]map[string]string{
			"file": {"overlays/dev/kustomization.yaml": "resources:\n  - ../../base\npatches:\n  - path: p.yaml\n",
				"overlays/dev/p.yaml": ignored},
			"inline": {"overlays/dev/kustomization.yaml": "resources:\n  - ../../base\npatches:\n  - patch: |-\n" +
				indent(ignored, "      ")},
		} {
			overlay["base/kustomization.yaml"] = "resources:\n  - deployment.yaml\n"
			overlay["base/deployment.yaml"] = safeBase
			got, raw := scanKustomize(t, overlay, true, patchIdentity)
			require.Len(t, got, 1, name)
			var report struct {
				Runs []struct {
					Results []struct {
						Suppressions []json.RawMessage `json:"suppressions"`
					} `json:"results"`
				} `json:"runs"`
			}
			require.NoError(t, json.Unmarshal([]byte(raw), &report))
			require.NotEmpty(t, report.Runs[0].Results[0].Suppressions, name)
		}
	})

	t.Run("a generator-only repository is not scanned for other platforms", func(t *testing.T) {
		got, raw := scanKustomizePlatform(t, map[string]string{
			"app/kustomization.yaml": "secretGenerator:\n  - name: only\n    literals:\n      - PASSWORD=generator-only-canary\n",
		}, true, "Terraform", nil, "k8s_secret")
		require.Empty(t, got, "no Kubernetes finding may be reported under -t Terraform")
		require.NotContains(t, raw, "generator-only-canary")
	})

	t.Run("a replacement into an ordinary resource name reports the source name", func(t *testing.T) {
		got, raw := scanKustomize(t, map[string]string{
			"base/kustomization.yaml": "resources:\n  - deployment.yaml\n  - cm.yaml\n",
			"base/deployment.yaml":    privilegedDeployment,
			"base/cm.yaml":            "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cfg\ndata:\n  TOKEN: canary-ordinary-replacement\n",
			"overlays/dev/kustomization.yaml": "namePrefix: dev-\nresources:\n  - ../../base\n" +
				"replacements:\n  - source: {kind: ConfigMap, name: cfg, fieldPath: data.TOKEN}\n    targets:\n      - select: {kind: Deployment}\n        fieldPaths:\n          - metadata.name\n",
		}, true, []model.KustomizeIdentity{{RenderRoot: "overlays/dev", ResourceID: "apps/Deployment||canary-ordinary-replacement"}})
		require.NotContains(t, raw, "canary-ordinary-replacement")
		require.Contains(t, raw, "IAC_RESOURCE_NAME:web", "reported names must come from the source document")
		require.Equal(t, []kustomizeFinding{{"base/deployment.yaml", "overlays/dev", 12}}, got)
	})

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

	t.Run("a gitignored dependency stays out of the rendered scan", func(t *testing.T) {
		got, _ := scanKustomize(t, map[string]string{
			".gitignore":              "ignored/\n",
			"app/kustomization.yaml":  "resources:\n  - ../ignored/deployment.yaml\n",
			"ignored/deployment.yaml": privilegedDeployment,
		}, true, nil)
		require.Empty(t, got)
	})

	t.Run("same-kind resources of one file report their own lines", func(t *testing.T) {
		dep := func(name, privileged string) string {
			return strings.ReplaceAll(strings.Replace(privilegedDeployment, "name: web\n", "name: "+name+"\n", 1),
				"privileged: true", "privileged: "+privileged)
		}
		// Empty and comment-only documents separate the resources: the YAML
		// parser skips them when it indexes documents.
		base := dep("one", "true") + "---\n# a comment\n---\n---\n" + dep("two", "false") + "---\n" + dep("three", "true")
		expected := []model.KustomizeIdentity{
			{RenderRoot: "overlay", ResourceID: "apps/Deployment|team|one"},
			{RenderRoot: "overlay", ResourceID: "apps/Deployment|team|two"},
			{RenderRoot: "overlay", ResourceID: "apps/Deployment|team|three"},
		}
		lines := func(files map[string]string) []string {
			_, raw := scanKustomize(t, files, true, expected)
			var sarif struct {
				Runs []struct {
					Results []struct {
						Locations []struct {
							PhysicalLocation struct {
								ArtifactLocation struct{ URI string }    `json:"artifactLocation"`
								Region           struct{ StartLine int } `json:"region"`
							} `json:"physicalLocation"`
						} `json:"locations"`
					} `json:"results"`
				} `json:"runs"`
			}
			require.NoError(t, json.Unmarshal([]byte(raw), &sarif))
			var out []string
			for _, r := range sarif.Runs[0].Results {
				l := r.Locations[0].PhysicalLocation
				out = append(out, fmt.Sprintf("%s:%d", l.ArtifactLocation.URI, l.Region.StartLine))
			}
			sort.Strings(out)
			return out
		}
		files := map[string]string{
			"base/kustomization.yaml":    "namespace: team\nresources:\n  - app.yaml\n",
			"base/app.yaml":              base,
			"overlay/kustomization.yaml": "namespace: team\nresources:\n  - ../base\n",
		}
		require.Equal(t, []string{"base/app.yaml:12", "base/app.yaml:41"}, lines(files))

		files["base/app.yaml"] = strings.Replace(base, dep("two", "false"), dep("two", "true"), 1)
		require.Equal(t, []string{"base/app.yaml:12", "base/app.yaml:28", "base/app.yaml:41"}, lines(files))

		files["base/app.yaml"] = base
		files["overlay/kustomization.yaml"] += "patches:\n  - path: fix.yaml\n"
		// The patch file holds an empty and a comment-only document before
		// the patches, which the patch document index must skip too.
		patch := func(name string) string {
			return "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: " + name + "\nspec:\n  template:\n" +
				"    spec:\n      containers:\n        - name: web\n          securityContext:\n            privileged: true\n"
		}
		files["overlay/fix.yaml"] = "---\n# a comment\n---\n" + patch("one") + "---\n" + patch("two") + "---\n" + patch("three")
		require.Equal(t, []string{"overlay/fix.yaml:14", "overlay/fix.yaml:26", "overlay/fix.yaml:38"}, lines(files))
	})

	t.Run("flag off scans files as written", func(t *testing.T) {
		got, _ := scanKustomize(t, tree(nil), false, nil)
		require.Equal(t, []kustomizeFinding{{"base/deployment.yaml", "", 12}}, got)
	})
}
