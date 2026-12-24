package test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/config"
	"github.com/DataDog/datadog-iac-scanner/pkg/datadog"
	"github.com/DataDog/datadog-iac-scanner/pkg/engine/source"
	"github.com/DataDog/datadog-iac-scanner/pkg/featureflags"
	"github.com/DataDog/datadog-iac-scanner/pkg/inventory"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/printer"
	"github.com/DataDog/datadog-iac-scanner/pkg/scan"
	"github.com/stretchr/testify/require"
)

var (
	sharedBackendLibSourceOnce sync.Once
	sharedBackendLibSource     source.QueriesSource
	sharedBackendLibSourceErr  error
)

func getSharedBackendLibSource() (source.QueriesSource, error) {
	sharedBackendLibSourceOnce.Do(func() {
		sharedBackendLibSource, sharedBackendLibSourceErr = source.NewDatadogSource(datadog.NewDatadogClient())
	})
	return sharedBackendLibSource, sharedBackendLibSourceErr
}

func executeScan(ctx context.Context, params *scan.Parameters, opts ...scan.ClientOption) (scan.ScanMetadata, error) {
	if len(opts) == 0 && params.ChangedDefaultQueryPath && !params.ChangedDefaultLibrariesPath {
		libSource, err := getSharedBackendLibSource()
		if err != nil {
			return scan.ScanMetadata{}, err
		}
		opts = append(opts, scan.WithQuerySourceFactory(func(ctx context.Context, paramsPlatforms []string) (source.QueriesSource, error) {
			fss := source.NewFilesystemSource(ctx, params.QueriesPath, paramsPlatforms, params.LibrariesPath)
			return source.NewFilesystemSourceWithLibraryOverride(fss, libSource), nil
		}))
	}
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
	"kubernetes-image-uses-latest-tag":                  "7b0f3f6e-1f1b-4a3c-8c0e-0a9d3b8f1a21",
	"kubernetes-too-many-replicas":                      "2c6e9d14-5a77-4e0b-9f43-6d1c8b7e5a02",
	"kubernetes-public-pod-label":                       "4d8e2a61-3c9b-4f7a-b1e5-8a2c6f0d9e13",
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
	params.UseRulesCache = true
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

// planDirRules is a one-rule local ruleset, so plan-dir tests never reach the Datadog API.
func planDirRules(t *testing.T) scan.ClientOption {
	t.Helper()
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
	return scan.WithQuerySourceFactory(func(_ context.Context, platforms []string) (source.QueriesSource, error) {
		return source.NewDatadogSource(client, source.WithWantedPlatforms(platforms))
	})
}

// Test_E2EPlanDir checks that PlanDir lifts the size limit, in the analyzer and the runner, for its files only.
func Test_E2EPlanDir(t *testing.T) {
	rules := planDirRules(t)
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
			params.ShouldScanTfPlans = true
			params.PlanDir = tc.planDir
			params.Platform = []string{"terraform"}
			params.FlagEvaluator = featureflags.NewLocalEvaluator()
			params.SCIInfo = model.SCIInfo{
				DiffAware:            model.DiffAware{Enabled: false},
				RepositoryCommitInfo: model.RepositoryCommitInfo{RepositoryUrl: "test/url", CommitSHA: "test/hash", Branch: "test/branch"},
			}

			metadata, err := executeScan(ctx, params, rules)
			require.NoError(t, err)
			require.Equal(t, tc.files, metadata.Stats.Files)
		})
	}
}

// Test_E2EPlanDirFilters checks that the files under PlanDir are scanned whatever only-paths, ignore-paths
// and .gitignore say, and that the filters still apply elsewhere.
func Test_E2EPlanDirFilters(t *testing.T) {
	rules := planDirRules(t)
	plan, err := os.ReadFile(filepath.Join("..", "fixtures", "tfplan_flag_test", "tfplan.json"))
	require.NoError(t, err)

	repo := t.TempDir()
	files := map[string][]byte{
		filepath.Join("infra", "main.tf"):             []byte("resource \"aws_s3_bucket\" \"b\" {\n  bucket = \"b\"\n}\n"),
		filepath.Join("legacy", "main.tf"):            []byte("resource \"aws_s3_bucket\" \"l\" {\n  bucket = \"l\"\n}\n"),
		filepath.Join("plans", "prod", "tfplan.json"): plan,
		filepath.Join("plans", "dev", "tfplan.json"):  plan,
		filepath.Join("other", "tfplan.json"):         plan,
		filepath.Join("generated", "tfplan.json"):     plan,
		// Only Terraform plans are exempt: other files under the plan dir keep the filters.
		filepath.Join("plans", "extra.tf"): []byte("resource \"aws_s3_bucket\" \"e\" {\n  bucket = \"e\"\n}\n"),
	}
	for p, content := range files {
		require.NoError(t, os.MkdirAll(filepath.Join(repo, filepath.Dir(p)), 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(repo, p), content, 0o600))
	}
	// The walk does not follow links: it finds the plans of linked at generated/.
	require.NoError(t, os.Symlink("generated", filepath.Join(repo, "linked")))
	require.NoError(t, os.Symlink(".", filepath.Join(repo, "self")))

	infra := []string{"infra"}
	for name, tc := range map[string]struct {
		scanPath, planDir, gitignore string
		fileLink                     bool
		// infraLink links infra/generated to generated/.
		infraLink bool
		// extraDir gets a copy of the plan for this case only.
		extraDir               string
		onlyPaths, ignorePaths []string
		files                  int
	}{
		"only-paths without plan dir":        {onlyPaths: infra, files: 1},
		"only-paths":                         {onlyPaths: infra, planDir: "plans", files: 3},
		"only-paths and ignored plan":        {onlyPaths: infra, ignorePaths: []string{"plans/dev"}, planDir: "plans", files: 3},
		"only-paths and symlinked plans":     {onlyPaths: infra, planDir: "linked", files: 2},
		"ignore-paths without plan dir":      {ignorePaths: []string{"**/*.json"}, files: 3},
		"ignore-paths":                       {ignorePaths: []string{"**/*.json"}, planDir: "plans", files: 5},
		"gitignore without plan dir":         {gitignore: "plans/\nother/\ngenerated/\n", files: 2},
		"gitignore":                          {gitignore: "plans/\nother/\ngenerated/\n", planDir: "plans", files: 4},
		"plan dir outside scanned path":      {scanPath: "infra", planDir: "plans", files: 1},
		"repository as plan dir":             {onlyPaths: infra, planDir: ".", files: 5},
		"ignore through the plan dir link":   {ignorePaths: []string{"linked/tfplan.json"}, planDir: "linked", files: 7},
		"repository link as plan dir":        {onlyPaths: infra, planDir: "self", files: 1},
		"scan starting at the plan dir link": {scanPath: "linked", ignorePaths: []string{"**/*.json"}, planDir: "linked", files: 0},
		"scan beneath the link to the plan dir": {
			scanPath: "linked/workspace", extraDir: "generated/workspace/plans", onlyPaths: infra, planDir: "linked/workspace/plans", files: 1,
		},
		"ignored file link as scanned path": {
			scanPath: "plans/latest.json", fileLink: true, ignorePaths: []string{"plans/latest.json"}, planDir: "plans", files: 1,
		},
		"plan dir linked out of the scanned path": {
			scanPath: "infra", infraLink: true, extraDir: "generated/workspace/plans", onlyPaths: infra,
			planDir: "infra/generated/workspace/plans", files: 1,
		},
	} {
		t.Run(name, func(t *testing.T) {
			if tc.gitignore != "" {
				gitignore := filepath.Join(repo, ".gitignore")
				require.NoError(t, os.WriteFile(gitignore, []byte(tc.gitignore), 0o600))
				t.Cleanup(func() { require.NoError(t, os.Remove(gitignore)) })
			}
			if tc.extraDir != "" {
				dir := filepath.Join(repo, filepath.FromSlash(tc.extraDir))
				require.NoError(t, os.MkdirAll(dir, 0o755))
				require.NoError(t, os.WriteFile(filepath.Join(dir, "tfplan.json"), plan, 0o600))
				t.Cleanup(func() { require.NoError(t, os.RemoveAll(filepath.Join(repo, "generated", "workspace"))) })
			}
			if tc.infraLink {
				link := filepath.Join(repo, "infra", "generated")
				require.NoError(t, os.Symlink(filepath.Join("..", "generated"), link))
				t.Cleanup(func() { require.NoError(t, os.Remove(link)) })
			}
			if tc.fileLink {
				link := filepath.Join(repo, "plans", "latest.json")
				require.NoError(t, os.Symlink(filepath.Join("prod", "tfplan.json"), link))
				t.Cleanup(func() { require.NoError(t, os.Remove(link)) })
			}
			params, ctx := scan.GetDefaultParameters(context.Background(), "")
			params.Path = []string{filepath.Join(repo, tc.scanPath)}
			params.RepoPath = repo
			params.OutputPath = t.TempDir()
			params.ShouldScanTfPlans = true
			if tc.planDir != "" {
				params.PlanDir = filepath.Join(repo, tc.planDir)
			}
			// The CLI resolves path filters against the repository root.
			for _, p := range tc.onlyPaths {
				params.Config.OnlyPaths = append(params.Config.OnlyPaths, filepath.Join(repo, filepath.FromSlash(p)))
			}
			for _, p := range tc.ignorePaths {
				params.Config.IgnorePaths = append(params.Config.IgnorePaths, filepath.Join(repo, filepath.FromSlash(p)))
			}
			params.Platform = []string{"terraform"}
			params.FlagEvaluator = featureflags.NewLocalEvaluator()
			params.SCIInfo = model.SCIInfo{
				RepositoryCommitInfo: model.RepositoryCommitInfo{RepositoryUrl: "test/url", CommitSHA: "test/hash", Branch: "test/branch"},
			}

			metadata, err := executeScan(ctx, params, rules)
			require.NoError(t, err)
			require.Equal(t, tc.files, metadata.Stats.Files)
		})
	}
}

// Test_E2EGlobalPathFiltersOnFindings checks that only-paths and ignore-paths drop findings, not
// files: every file is parsed, and Terraform plans under the plan dir are always reported.
func Test_E2EGlobalPathFiltersOnFindings(t *testing.T) {
	rules := planDirRules(t)
	plan, err := os.ReadFile(filepath.Join("..", "fixtures", "tfplan_flag_test", "tfplan.json"))
	require.NoError(t, err)
	bucket := func(name string) []byte {
		return []byte("resource \"aws_s3_bucket\" \"" + name + "\" {\n  bucket = \"" + name + "\"\n}\n")
	}
	repo := t.TempDir()
	for p, content := range map[string][]byte{
		"infra/main.tf":     bucket("b"),
		"legacy/main.tf":    bucket("l"),
		"legacy/broken.tf":  []byte("resource {\n"),
		"plans/tfplan.json": plan,
		"plans/extra.tf":    bucket("e"),
		"other/tfplan.json": plan,
	} {
		require.NoError(t, os.MkdirAll(filepath.Join(repo, filepath.Dir(p)), 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(repo, filepath.FromSlash(p)), content, 0o600))
	}

	for name, tc := range map[string]struct {
		onlyPaths, ignorePaths []string
		uris                   []string
		files, failed          int
		resources              int
	}{
		"no filter": {
			uris:  []string{"extra.tf", "infra/main.tf", "legacy/main.tf", "other/tfplan.json", "tfplan.json"},
			files: 6, failed: 1, resources: 3,
		},
		"ignore-paths": {
			ignorePaths: []string{"legacy", "plans", "other"},
			uris:        []string{"infra/main.tf", "tfplan.json"},
			files:       2, resources: 1,
		},
		"only-paths": {
			onlyPaths: []string{"infra"},
			uris:      []string{"infra/main.tf", "tfplan.json"},
			files:     2, resources: 1,
		},
	} {
		t.Run(name, func(t *testing.T) {
			params, ctx := scan.GetDefaultParameters(context.Background(), "")
			params.Path = []string{repo}
			params.RepoPath = repo
			params.OutputPath = t.TempDir()
			params.ShouldScanTfPlans = true
			params.PlanDir = filepath.Join(repo, "plans")
			params.InventoryPath = filepath.Join(t.TempDir(), "inventory.json")
			// The CLI resolves path filters against the repository root.
			for _, p := range tc.onlyPaths {
				params.Config.OnlyPaths = append(params.Config.OnlyPaths, filepath.Join(repo, p))
			}
			for _, p := range tc.ignorePaths {
				params.Config.IgnorePaths = append(params.Config.IgnorePaths, filepath.Join(repo, p))
			}
			params.Platform = []string{"terraform"}
			params.FlagEvaluator = featureflags.NewLocalEvaluator()
			params.SCIInfo = model.SCIInfo{
				RepositoryCommitInfo: model.RepositoryCommitInfo{RepositoryUrl: "test/url", CommitSHA: "test/hash", Branch: "test/branch"},
			}
			metadata, err := executeScan(ctx, params, rules)
			require.NoError(t, err)
			require.Equal(t, tc.files, metadata.Stats.Files)
			require.NotNil(t, metadata.Inventory)
			require.Equal(t, tc.resources, metadata.Inventory.Resources)
			require.Equal(t, tc.files, metadata.Inventory.Files, "the inventory lists the files in scope")
			require.Equal(t, tc.failed, metadata.Inventory.FilesFailed, "an excluded file failing to parse is not reported")

			raw, err := os.ReadFile(filepath.Join(params.OutputPath, "datadog-iac-scanner-result.sarif"))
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
					} `json:"results"`
				} `json:"runs"`
			}
			require.NoError(t, json.Unmarshal(raw, &report))
			var uris []string
			for _, r := range report.Runs[0].Results {
				if uri := r.Locations[0].PhysicalLocation.ArtifactLocation.URI; !slices.Contains(uris, uri) {
					uris = append(uris, uri)
				}
			}
			slices.Sort(uris)
			require.Equal(t, tc.uris, uris)
		})
	}
}

// Test_E2EGlobalPathFiltersModuleCallers checks that the global path filters drop the findings
// of a shared module at the callers they exclude, as the rule filters do.
func Test_E2EGlobalPathFiltersModuleCallers(t *testing.T) {
	rules := planDirRules(t)
	repo := t.TempDir()
	call := "module \"b\" {\n  source = \"../modules/bucket\"\n}\n"
	for p, content := range map[string]string{
		"modules/bucket/main.tf": "resource \"aws_s3_bucket\" \"b\" {\n  bucket = \"b\"\n}\n",
		"app/main.tf":            call,
		"ignored/main.tf":        call,
	} {
		require.NoError(t, os.MkdirAll(filepath.Join(repo, filepath.Dir(p)), 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(repo, filepath.FromSlash(p)), []byte(content), 0o600))
	}
	for name, tc := range map[string]struct {
		ignorePaths []string
		uris        []string
	}{
		"no filter":      {uris: []string{"app/main.tf", "ignored/main.tf"}},
		"ignored caller": {ignorePaths: []string{"ignored"}, uris: []string{"app/main.tf"}},
		"ignored module": {ignorePaths: []string{"modules"}, uris: nil},
	} {
		t.Run(name, func(t *testing.T) {
			params, ctx := scan.GetDefaultParameters(context.Background(), "")
			params.Path = []string{repo}
			params.RepoPath = repo
			params.OutputPath = t.TempDir()
			for _, p := range tc.ignorePaths {
				params.Config.IgnorePaths = append(params.Config.IgnorePaths, filepath.Join(repo, p))
			}
			params.Platform = []string{"terraform"}
			params.FlagEvaluator = featureflags.NewLocalEvaluator()
			params.SCIInfo = model.SCIInfo{
				RepositoryCommitInfo: model.RepositoryCommitInfo{RepositoryUrl: "test/url", CommitSHA: "test/hash", Branch: "test/branch"},
			}
			_, err := executeScan(ctx, params, rules)
			require.NoError(t, err)
			require.Equal(t, tc.uris, sarifURIs(t, params.OutputPath))
		})
	}
}

// Test_E2EGlobalPathFiltersExcludedOnlyCaller checks that a module whose only callers are excluded
// is evaluated as a root of its own, as when the callers were not parsed: its findings are at its
// own file, and the values those callers pass do not count.
func Test_E2EGlobalPathFiltersExcludedOnlyCaller(t *testing.T) {
	rules := planDirRules(t)
	bucket := "resource \"aws_s3_bucket\" \"b\" {\n  bucket = \"b\"\n}\n"
	for name, tc := range map[string]struct {
		files             map[string]string
		ignorePaths, only []string
		uris              []string
	}{
		"module repository with an ignored example": {
			files: map[string]string{
				"main.tf":                   bucket,
				"examples/complete/main.tf": "module \"m\" {\n  source = \"../../\"\n}\n",
			},
			ignorePaths: []string{"examples"}, uris: []string{"main.tf"},
		},
		"ignored example of a module with an override file": {
			files: map[string]string{
				"main.tf":                   bucket,
				"override.tf":               "resource \"aws_s3_bucket\" \"b\" {\n  bucket = \"b2\"\n}\n",
				"examples/complete/main.tf": "module \"m\" {\n  source = \"../../\"\n}\n",
			},
			ignorePaths: []string{"examples"}, uris: []string{"main.tf"},
		},
		"only-paths selecting the module": {
			files: map[string]string{
				"modules/bucket/main.tf": bucket,
				"envs/prod/main.tf":      "module \"m\" {\n  source = \"../../modules/bucket\"\n}\n",
			},
			only: []string{"modules"}, uris: []string{"modules/bucket/main.tf"},
		},
		"comment-only file in scope": {
			files: map[string]string{
				"modules/bucket/main.tf": bucket,
				"envs/prod/main.tf":      "module \"m\" {\n  source = \"../../modules/bucket\"\n}\n",
				"other/providers.tf":     "# providers are configured by the caller\n",
			},
			only: []string{"modules", "other"}, uris: []string{"modules/bucket/main.tf"},
		},
		"inputs of an ignored example": {
			files: map[string]string{
				"main.tf": "variable \"create\" {\n  default = false\n}\n" +
					"resource \"aws_s3_bucket\" \"b\" {\n  count  = var.create ? 1 : 0\n  bucket = \"b\"\n}\n",
				"examples/complete/main.tf": "module \"m\" {\n  source = \"../../\"\n  create = true\n}\n",
			},
			ignorePaths: []string{"examples"}, uris: nil,
		},
		"chain through an ignored module": {
			files: map[string]string{
				"app/main.tf":       "module \"x\" {\n  source = \"../modules/x\"\n}\n",
				"modules/x/main.tf": "module \"y\" {\n  source = \"../y\"\n}\n",
				"modules/y/main.tf": bucket,
			},
			ignorePaths: []string{"modules/x"}, uris: []string{"app/main.tf"},
		},
		"in-scope caller": {
			files: map[string]string{
				"modules/bucket/main.tf": bucket,
				"app/main.tf":            "module \"m\" {\n  source = \"../modules/bucket\"\n}\n",
				"ignored/main.tf":        "module \"m\" {\n  source = \"../modules/bucket\"\n}\n",
			},
			ignorePaths: []string{"ignored"}, uris: []string{"app/main.tf"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			repo := t.TempDir()
			for p, content := range tc.files {
				require.NoError(t, os.MkdirAll(filepath.Join(repo, filepath.Dir(p)), 0o755))
				require.NoError(t, os.WriteFile(filepath.Join(repo, filepath.FromSlash(p)), []byte(content), 0o600))
			}
			params, ctx := scan.GetDefaultParameters(context.Background(), "")
			params.Path = []string{repo}
			params.RepoPath = repo
			params.OutputPath = t.TempDir()
			for _, p := range tc.ignorePaths {
				params.Config.IgnorePaths = append(params.Config.IgnorePaths, filepath.Join(repo, p))
			}
			for _, p := range tc.only {
				params.Config.OnlyPaths = append(params.Config.OnlyPaths, filepath.Join(repo, p))
			}
			params.Platform = []string{"terraform"}
			params.FlagEvaluator = featureflags.NewLocalEvaluator()
			params.SCIInfo = model.SCIInfo{
				RepositoryCommitInfo: model.RepositoryCommitInfo{RepositoryUrl: "test/url", CommitSHA: "test/hash", Branch: "test/branch"},
			}
			_, err := executeScan(ctx, params, rules)
			require.NoError(t, err)
			require.Equal(t, tc.uris, sarifURIs(t, params.OutputPath))
		})
	}
}

// Test_E2EGlobalPathFiltersInventoryMatchesFindings checks that a Terraform resource is listed in
// the inventory exactly when its findings are reported, for each module layout.
func Test_E2EGlobalPathFiltersInventoryMatchesFindings(t *testing.T) {
	rules := planDirRules(t)
	bucket := "resource \"aws_s3_bucket\" \"b\" {\n  bucket = \"b\"\n}\n"
	call := func(source string) string { return "module \"m\" {\n  source = \"" + source + "\"\n}\n" }
	for name, tc := range map[string]struct {
		files  map[string]string
		ignore string
		uris   []string
		rows   []string // resource_path@file, call site after a ">"
	}{
		"ignored module, in-scope caller": {
			files:  map[string]string{"modules/bucket/main.tf": bucket, "app/main.tf": call("../modules/bucket")},
			ignore: "modules",
		},
		"ignored only caller": {
			files:  map[string]string{"main.tf": bucket, "examples/complete/main.tf": call("../../")},
			ignore: "examples",
			uris:   []string{"main.tf"},
			rows:   []string{"aws_s3_bucket.b@main.tf"},
		},
		"ignored and in-scope callers": {
			files: map[string]string{
				"modules/bucket/main.tf": bucket, "app/main.tf": call("../modules/bucket"), "ignored/main.tf": call("../modules/bucket"),
			},
			ignore: "ignored",
			uris:   []string{"app/main.tf"},
			rows:   []string{"module.m.aws_s3_bucket.b@modules/bucket/main.tf>app/main.tf"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			repo := t.TempDir()
			for p, content := range tc.files {
				require.NoError(t, os.MkdirAll(filepath.Join(repo, filepath.Dir(p)), 0o755))
				require.NoError(t, os.WriteFile(filepath.Join(repo, filepath.FromSlash(p)), []byte(content), 0o600))
			}
			params, ctx := scan.GetDefaultParameters(context.Background(), "")
			params.Path = []string{repo}
			params.RepoPath = repo
			params.OutputPath = t.TempDir()
			params.InventoryPath = filepath.Join(t.TempDir(), "inventory.json")
			params.Config.IgnorePaths = []string{filepath.Join(repo, tc.ignore)}
			params.Platform = []string{"terraform"}
			params.FlagEvaluator = featureflags.NewLocalEvaluator()
			params.SCIInfo = model.SCIInfo{
				RepositoryCommitInfo: model.RepositoryCommitInfo{RepositoryUrl: "test/url", CommitSHA: "test/hash", Branch: "test/branch"},
			}
			_, err := executeScan(ctx, params, rules)
			require.NoError(t, err)
			require.Equal(t, tc.uris, sarifURIs(t, params.OutputPath))
			data, err := os.ReadFile(params.InventoryPath)
			require.NoError(t, err)
			var inv inventory.Inventory
			require.NoError(t, json.Unmarshal(data, &inv))
			var rows []string
			for _, r := range inv.Resources {
				row := r.ResourcePath + "@" + r.File
				if r.CallSiteFile != "" {
					row += ">" + r.CallSiteFile
				}
				rows = append(rows, row)
			}
			require.Equal(t, tc.rows, rows)
		})
	}
}

// Test_E2EGlobalPathFiltersInventoryFailures checks that what fails in excluded files, an
// oversized file or a chart that does not render, leaves the inventory complete.
func Test_E2EGlobalPathFiltersInventoryFailures(t *testing.T) {
	rules := planDirRules(t)
	repo := t.TempDir()
	for p, content := range map[string]string{
		"infra/main.tf":                      "resource \"aws_s3_bucket\" \"b\" {\n  bucket = \"b\"\n}\n",
		"legacy/big.tf":                      "# " + strings.Repeat("x", 2<<20) + "\n",
		"legacy/chart/Chart.yaml":            "apiVersion: v2\nname: broken\nversion: 0.1.0\n",
		"legacy/chart/templates/broken.yaml": "{{ fail \"not rendered\" }}\n",
		"web/Chart.yaml":                     "apiVersion: v2\nname: web\nversion: 0.1.0\n",
		"web/charts/dep-0.1.0.tgz": string(packChart(t, map[string]string{
			"dep/Chart.yaml":        "apiVersion: v2\nname: dep\nversion: 0.1.0\n",
			"dep/templates/cm.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm\n",
		})),
	} {
		require.NoError(t, os.MkdirAll(filepath.Join(repo, filepath.Dir(p)), 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(repo, filepath.FromSlash(p)), []byte(content), 0o600))
	}
	for name, tc := range map[string]struct {
		ignorePaths []string
		onlyPaths   []string
		status      string
		failed      int
		unresolved  int
	}{
		"no filter":      {status: "partial", failed: 1, unresolved: 1},
		"legacy ignored": {ignorePaths: []string{"legacy"}, status: "complete"},
		"legacy and packaged dependency ignored": {
			ignorePaths: []string{"legacy", "web/charts/dep-0.1.0.tgz"}, status: "complete",
		},
		"only-paths selecting a failed chart's templates": {
			onlyPaths: []string{"legacy/chart/templates"}, status: "partial", unresolved: 1,
		},
		"failed chart's Chart.yaml ignored, so not rendered": {
			ignorePaths: []string{"legacy/big.tf", "legacy/chart/Chart.yaml"}, status: "complete",
		},
		"only-paths selecting no file of the failed chart": {
			onlyPaths: []string{"**/main.tf"}, status: "partial", unresolved: 1,
		},
	} {
		t.Run(name, func(t *testing.T) {
			params, ctx := scan.GetDefaultParameters(context.Background(), "")
			params.Path = []string{repo}
			params.RepoPath = repo
			params.OutputPath = t.TempDir()
			params.MaxFileSizeFlag = 1
			params.InventoryPath = filepath.Join(t.TempDir(), "inventory.json")
			for _, p := range tc.ignorePaths {
				params.Config.IgnorePaths = append(params.Config.IgnorePaths, filepath.Join(repo, p))
			}
			for _, p := range tc.onlyPaths {
				params.Config.OnlyPaths = append(params.Config.OnlyPaths, filepath.Join(repo, p))
			}
			params.Platform = []string{"terraform", "kubernetes"}
			params.FlagEvaluator = featureflags.NewLocalEvaluator()
			params.SCIInfo = model.SCIInfo{
				RepositoryCommitInfo: model.RepositoryCommitInfo{RepositoryUrl: "test/url", CommitSHA: "test/hash", Branch: "test/branch"},
			}
			metadata, err := executeScan(ctx, params, rules)
			require.NoError(t, err)
			require.NotNil(t, metadata.Inventory)
			require.Equal(t, tc.failed, metadata.Inventory.FilesFailed)
			data, err := os.ReadFile(params.InventoryPath)
			require.NoError(t, err)
			var inv inventory.Inventory
			require.NoError(t, json.Unmarshal(data, &inv))
			require.Equal(t, tc.status, inv.Status)
			require.Len(t, inv.UnresolvedSources, tc.unresolved)
		})
	}
}

// Test_E2EFailedChartRenderScope checks that a chart's render failure makes the inventory partial
// whatever only-paths selects, since the failed chart's files cannot be known, and is hidden only
// when ignore-paths excludes the chart.
func Test_E2EFailedChartRenderScope(t *testing.T) {
	rules := planDirRules(t)
	for name, tc := range map[string]struct {
		only, ignore string
		status       string
		unresolved   int
	}{
		"packaged dependency selected":      {only: "web/charts/dep-0.1.0.tgz", status: "partial", unresolved: 1},
		"template in a packaged dependency": {only: "**/templates/cm.yaml", status: "partial", unresolved: 1},
		"another folder selected":           {only: "infra", status: "complete"},
		"packaged dependency ignored":       {ignore: "web/charts/dep-0.1.0.tgz", status: "partial", unresolved: 1},
		"chart ignored":                     {ignore: "web", status: "complete"},
	} {
		t.Run(name, func(t *testing.T) {
			repo := t.TempDir()
			for p, content := range map[string]string{
				"web/Chart.yaml":            "apiVersion: v2\nname: web\nversion: 0.1.0\n",
				"web/templates/broken.yaml": "{{ fail \"not rendered\" }}\n",
				"web/charts/dep-0.1.0.tgz": string(packChart(t, map[string]string{
					"dep/Chart.yaml":        "apiVersion: v2\nname: dep\nversion: 0.1.0\n",
					"dep/templates/cm.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm\n",
				})),
			} {
				require.NoError(t, os.MkdirAll(filepath.Join(repo, filepath.Dir(p)), 0o755))
				require.NoError(t, os.WriteFile(filepath.Join(repo, filepath.FromSlash(p)), []byte(content), 0o600))
			}
			params, ctx := scan.GetDefaultParameters(context.Background(), "")
			params.Path = []string{repo}
			params.RepoPath = repo
			params.OutputPath = t.TempDir()
			params.InventoryPath = filepath.Join(t.TempDir(), "inventory.json")
			if tc.only != "" {
				params.Config.OnlyPaths = []string{filepath.Join(repo, tc.only)}
			}
			if tc.ignore != "" {
				params.Config.IgnorePaths = []string{filepath.Join(repo, tc.ignore)}
			}
			params.Platform = []string{"kubernetes"}
			params.FlagEvaluator = featureflags.NewLocalEvaluator()
			params.SCIInfo = model.SCIInfo{
				RepositoryCommitInfo: model.RepositoryCommitInfo{RepositoryUrl: "test/url", CommitSHA: "test/hash", Branch: "test/branch"},
			}
			_, err := executeScan(ctx, params, rules)
			require.NoError(t, err)
			data, err := os.ReadFile(params.InventoryPath)
			require.NoError(t, err)
			var inv inventory.Inventory
			require.NoError(t, json.Unmarshal(data, &inv))
			require.Equal(t, tc.status, inv.Status)
			require.Len(t, inv.UnresolvedSources, tc.unresolved)
		})
	}
}

// Test_E2EGitIgnoredHelmTemplateKeepsFindings checks that a chart's rendered template keeps its
// findings when .gitignore leaves the raw template out of the walk: .gitignore is not a path filter.
func Test_E2EGitIgnoredHelmTemplateKeepsFindings(t *testing.T) {
	repo := t.TempDir()
	for p, content := range map[string]string{
		".gitignore":                      "chart/templates/\n",
		"chart/Chart.yaml":                "apiVersion: v2\nname: web\nversion: 0.1.0\n",
		"chart/templates/deployment.yaml": privilegedDeployment,
	} {
		require.NoError(t, os.MkdirAll(filepath.Join(repo, filepath.Dir(p)), 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(repo, filepath.FromSlash(p)), []byte(content), 0o600))
	}
	params, ctx := scan.GetDefaultParameters(context.Background(), "")
	params.Path = []string{repo}
	params.RepoPath = repo
	params.OutputPath = t.TempDir()
	params.QueriesPath = []string{mustAbs(t, filepath.Join("testdata", "rules", "k8s"))}
	params.ChangedDefaultQueryPath = true
	params.SCIInfo = model.SCIInfo{RepositoryCommitInfo: model.RepositoryCommitInfo{RepositoryUrl: "test/url"}}
	params.FlagEvaluator = featureflags.NewLocalEvaluator()
	_, err := executeScan(ctx, params)
	require.NoError(t, err)
	require.Equal(t, []string{"chart/templates/deployment.yaml"}, sarifURIs(t, params.OutputPath))
}

// Test_E2EUnreadableExcludedFile checks that an excluded file the scanner cannot read does not
// fail the scan: it is read for context only.
func Test_E2EUnreadableExcludedFile(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads every file")
	}
	rules := planDirRules(t)
	repo := t.TempDir()
	bucket := "resource \"aws_s3_bucket\" \"b\" {\n  bucket = \"b\"\n}\n"
	for _, p := range []string{"infra/main.tf", "legacy/main.tf"} {
		require.NoError(t, os.MkdirAll(filepath.Join(repo, filepath.Dir(p)), 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(repo, filepath.FromSlash(p)), []byte(bucket), 0o600))
	}
	unreadable := filepath.Join(repo, "legacy", "main.tf")
	require.NoError(t, os.Chmod(unreadable, 0))
	t.Cleanup(func() { _ = os.Chmod(unreadable, 0o600) })

	params, ctx := scan.GetDefaultParameters(context.Background(), "")
	params.Path = []string{repo}
	params.RepoPath = repo
	params.OutputPath = t.TempDir()
	params.Config.OnlyPaths = []string{filepath.Join(repo, "infra")}
	params.Platform = []string{"terraform"}
	params.FlagEvaluator = featureflags.NewLocalEvaluator()
	params.SCIInfo = model.SCIInfo{
		RepositoryCommitInfo: model.RepositoryCommitInfo{RepositoryUrl: "test/url", CommitSHA: "test/hash", Branch: "test/branch"},
	}
	_, err := executeScan(ctx, params, rules)
	require.NoError(t, err)
	require.Equal(t, []string{"infra/main.tf"}, sarifURIs(t, params.OutputPath))
}

// sarifURIs returns the sorted, distinct URIs of the results of the scan written to outputPath.
func sarifURIs(t *testing.T, outputPath string) []string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(outputPath, "datadog-iac-scanner-result.sarif"))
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
			} `json:"results"`
		} `json:"runs"`
	}
	require.NoError(t, json.Unmarshal(raw, &report))
	var uris []string
	for _, r := range report.Runs[0].Results {
		if uri := r.Locations[0].PhysicalLocation.ArtifactLocation.URI; !slices.Contains(uris, uri) {
			uris = append(uris, uri)
		}
	}
	slices.Sort(uris)
	return uris
}

// Test_E2EGlobalPathFiltersKeepContext checks that a file the path filters exclude is still
// evaluated: an ignored tfvars still sets the variables of the files in scope.
func Test_E2EGlobalPathFiltersKeepContext(t *testing.T) {
	rules := planDirRules(t)
	repo := t.TempDir()
	for p, content := range map[string]string{
		"infra/main.tf": "variable \"enabled\" {\n  default = false\n}\n\n" +
			"resource \"aws_s3_bucket\" \"b\" {\n  count  = var.enabled ? 1 : 0\n  bucket = \"b\"\n}\n",
		"infra/terraform.tfvars": "enabled = true\n",
	} {
		require.NoError(t, os.MkdirAll(filepath.Join(repo, filepath.Dir(p)), 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(repo, filepath.FromSlash(p)), []byte(content), 0o600))
	}
	for name, ignorePaths := range map[string][]string{
		"no filter":      nil,
		"tfvars ignored": {filepath.Join(repo, "infra", "terraform.tfvars")},
	} {
		t.Run(name, func(t *testing.T) {
			params, ctx := scan.GetDefaultParameters(context.Background(), "")
			params.Path = []string{repo}
			params.RepoPath = repo
			params.OutputPath = t.TempDir()
			params.Config.IgnorePaths = ignorePaths
			params.Platform = []string{"terraform"}
			params.FlagEvaluator = featureflags.NewLocalEvaluator()
			params.SCIInfo = model.SCIInfo{
				RepositoryCommitInfo: model.RepositoryCommitInfo{RepositoryUrl: "test/url", CommitSHA: "test/hash", Branch: "test/branch"},
			}
			metadata, err := executeScan(ctx, params, rules)
			require.NoError(t, err)
			require.Equal(t, 1, metadata.Stats.Violations, "the bucket the tfvars enables is reported")
		})
	}
}

// Test_E2EPlanDirSARIFURI checks that SARIF locations and fingerprints drop the PlanDir prefix of its files.
func Test_E2EPlanDirSARIFURI(t *testing.T) {
	plan, err := os.ReadFile(filepath.Join("..", "fixtures", "tfplan_flag_test", "tfplan.json"))
	require.NoError(t, err)

	rules := planDirRules(t)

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
		_, err := executeScan(ctx, params, rules)
		require.NoError(t, err)

		raw, err := os.ReadFile(filepath.Join(params.OutputPath, "datadog-iac-scanner-result.sarif"))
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

// kustomizePlace is what a report holds at one file, line and rule.
type kustomizePlace struct {
	raw, rendered                     bool
	rawUnsuppressed, rendUnsuppressed bool
}

func (p *kustomizePlace) add(rendered, unsuppressed bool) {
	if rendered {
		p.rendered, p.rendUnsuppressed = true, p.rendUnsuppressed || unsuppressed
		return
	}
	p.raw, p.rawUnsuppressed = true, p.rawUnsuppressed || unsuppressed
}

// consistent is the report's rule for a place: renders report it, or the raw
// scan does (several renders may: each root's finding is its own). Both only
// when a directive suppresses what the renders report and not what the raw scan
// does, as the raw scan is not concerned by it.
func (p *kustomizePlace) consistent() bool {
	return !p.raw || !p.rendered || p.rawUnsuppressed && !p.rendUnsuppressed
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
	out, raw, metadata, _ := scanKustomizeReports(t, files, enable, expected, tweak, rules...)
	return out, raw, metadata
}

// detectedFinding is a reported finding and where it was detected: the file
// and line its identity and fixes keep, which the simple JSON report shows.
type detectedFinding struct {
	reported kustomizeFinding
	detected string
}

// scanKustomizeDetected scans files with rendering on and returns each
// finding's reported and detected locations.
func scanKustomizeDetected(t *testing.T, files map[string]string, expected []model.KustomizeIdentity) []detectedFinding {
	t.Helper()
	return scanKustomizeDetectedTweaked(t, files, expected, nil)
}

// scanKustomizeDetectedTweaked is scanKustomizeDetected with tweak applied to
// the scan parameters.
func scanKustomizeDetectedTweaked(t *testing.T, files map[string]string, expected []model.KustomizeIdentity,
	tweak func(*scan.Parameters)) []detectedFinding {
	t.Helper()
	_, raw, _, simple := scanKustomizeReports(t, files, true, expected, tweak)
	var sarif struct {
		Runs []struct {
			Results []struct {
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
			} `json:"results"`
		} `json:"runs"`
	}
	require.NoError(t, json.Unmarshal([]byte(raw), &sarif))
	var listed []struct {
		FileName    string `json:"fileName"`
		Line        int    `json:"line"`
		FingerPrint string `json:"fingerPrint"`
	}
	require.NoError(t, json.Unmarshal(simple, &listed))
	detected := map[string]string{}
	for _, f := range listed {
		detected[f.FingerPrint] = fmt.Sprintf("%s:%d", filepath.ToSlash(f.FileName), f.Line)
	}
	var out []detectedFinding
	for _, run := range sarif.Runs {
		for _, result := range run.Results {
			location := result.Locations[0].PhysicalLocation
			fingerprint := result.PartialFingerprints.DatadogFingerprint
			require.Contains(t, detected, fingerprint)
			out = append(out, detectedFinding{
				reported: kustomizeFinding{file: location.ArtifactLocation.URI, line: location.Region.StartLine},
				detected: detected[fingerprint],
			})
		}
	}
	return out
}

// scanKustomizeReports is scanKustomizeTweaked, also returning the simple JSON
// report.
func scanKustomizeReports(t *testing.T, files map[string]string, enable bool, expected []model.KustomizeIdentity,
	tweak func(*scan.Parameters), rules ...string) ([]kustomizeFinding, string, scan.ScanMetadata, []byte) {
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
	params.UseRulesCache = true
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
	seenPlaces := map[string]*kustomizePlace{}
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
			placeKey := fmt.Sprintf("%s:%d:%s", finding.URI, location.Region.StartLine, finding.RuleID)
			place := seenPlaces[placeKey]
			if place == nil {
				place = &kustomizePlace{}
				seenPlaces[placeKey] = place
			}
			place.add(category, len(result.Suppressions) == 0)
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
	for key, place := range seenPlaces {
		require.True(t, place.consistent(), "place %s is reported by the raw scan and by a render: %+v", key, *place)
	}
	var simple []byte
	for _, name := range []string{"kics-result.sarif", "kics-result.simple.json"} {
		data, err := os.ReadFile(filepath.Join(params.OutputPath, name))
		require.NoError(t, err)
		requireKustomizeReportContract(t, data, name, expectedFingerprints, suppressedFingerprints, name == "kics-result.sarif")
		simple = data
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
	return out, string(raw), metadata, simple
}

// suppressionsAt returns whether each SARIF result reported in file is
// suppressed, unsuppressed first.
func suppressionsAt(t *testing.T, raw, file string) []bool {
	t.Helper()
	var report struct {
		Runs []struct {
			Results []struct {
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct{ URI string } `json:"artifactLocation"`
					} `json:"physicalLocation"`
				} `json:"locations"`
				Suppressions []json.RawMessage `json:"suppressions"`
			} `json:"results"`
		} `json:"runs"`
	}
	require.NoError(t, json.Unmarshal([]byte(raw), &report))
	var out []bool
	for _, run := range report.Runs {
		for _, result := range run.Results {
			if result.Locations[0].PhysicalLocation.ArtifactLocation.URI == file {
				out = append(out, len(result.Suppressions) > 0)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return !out[i] && out[j] })
	return out
}

// suppressedByURI returns, for each file a SARIF result is reported in,
// whether its results carry a suppression.
func suppressedByURI(t *testing.T, raw string) map[string]bool {
	t.Helper()
	var report struct {
		Runs []struct {
			Results []struct {
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct{ URI string } `json:"artifactLocation"`
					} `json:"physicalLocation"`
				} `json:"locations"`
				Suppressions []json.RawMessage `json:"suppressions"`
			} `json:"results"`
		} `json:"runs"`
	}
	require.NoError(t, json.Unmarshal([]byte(raw), &report))
	out := map[string]bool{}
	for _, run := range report.Runs {
		for _, result := range run.Results {
			uri := result.Locations[0].PhysicalLocation.ArtifactLocation.URI
			out[uri] = out[uri] || len(result.Suppressions) > 0
		}
	}
	return out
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

	t.Run("one finding per overlay, at the entry of the overlay that loads the base", func(t *testing.T) {
		got, raw := scanKustomize(t, tree(nil), true, []model.KustomizeIdentity{devIdentity, prodIdentity})
		// As a module finding is reported at its module call: each overlay's
		// "- ../../base" line.
		require.Equal(t, []kustomizeFinding{
			{"overlays/dev/kustomization.yaml", "overlays/dev", 4}, {"overlays/prod/kustomization.yaml", "overlays/prod", 3},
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
			"dev/kustomization.yaml": "namePrefix: dev-\nresources:\n  - all.yaml\n",
			"dev/all.yaml":           "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: settings\n---\n" + privilegedDeployment,
		}, true, []model.KustomizeIdentity{{RenderRoot: "dev", ResourceID: "apps/Deployment||dev-web"}})
		// The root lists the file itself, so the finding stays in it: the
		// privileged flag is on line 17, in its second document.
		require.Equal(t, []kustomizeFinding{{"dev/all.yaml", "dev", 17}}, got)
	})

	t.Run("a generator that cannot hash keeps a container finding on the container", func(t *testing.T) {
		files := map[string]string{
			"app/kustomization.yaml": "resources:\n  - deploy.yaml\nconfigMapGenerator:\n  - name: cfg\n    literals: [A=b]\n" +
				"    options: {disableNameSuffixHash: true}\n",
			"app/deploy.yaml": privilegedDeployment,
		}
		got, _ := scanKustomize(t, files, true, []model.KustomizeIdentity{{RenderRoot: "app", ResourceID: "apps/Deployment||web"}})
		require.Equal(t, []kustomizeFinding{{"app/deploy.yaml", "app", 12}}, got)
	})

	t.Run("a hashed generator keeps a finding on the container that the container's selector names", func(t *testing.T) {
		files := map[string]string{
			"app/kustomization.yaml": "resources:\n  - deploy.yaml\nconfigMapGenerator:\n  - name: cfg\n    literals: [A=b]\n",
			"app/deploy.yaml":        privilegedDeployment,
		}
		got, _ := scanKustomize(t, files, true, []model.KustomizeIdentity{{RenderRoot: "app", ResourceID: "apps/Deployment||web"}},
			"k8s_container")
		// The rule's key ends at the container's name, which no rename writes.
		require.Equal(t, []kustomizeFinding{{"app/deploy.yaml", "app", 9}}, got)
	})

	t.Run("a container a patch adds in a list the source lacks is reported on the patch", func(t *testing.T) {
		files := map[string]string{
			"app/kustomization.yaml": "resources:\n  - deploy.yaml\npatches:\n  - path: fix.yaml\n",
			"app/deploy.yaml":        strings.Replace(privilegedDeployment, "image: nginx", "image: nginx\n          resources: {limits: {cpu: 1}}", 1),
			"app/fix.yaml": "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  template:\n    spec:\n" +
				"      initContainers:\n        - name: setup\n          image: busybox\n",
		}
		got, _ := scanKustomize(t, files, true, []model.KustomizeIdentity{{RenderRoot: "app", ResourceID: "apps/Deployment||web"}},
			"k8s_container")
		// The source holds no initContainers: the patch writes the list, so the
		// key's last selector picks its element, named on line 9 of the patch.
		require.Equal(t, []kustomizeFinding{{"app/fix.yaml", "app", 9}}, got)
	})

	t.Run("an object no name match maps stays in its own document of a multi-document file", func(t *testing.T) {
		got, _ := scanKustomize(t, map[string]string{
			"app/kustomization.yaml": "namePrefix: dev-\nconfigurations:\n  - cfg.yaml\nresources:\n  - all.yaml\n",
			"app/cfg.yaml":           "nameReference:\n  - kind: ConfigMap\n    fieldSpecs:\n      - path: metadata/name\n        kind: Deployment\n",
			"app/all.yaml":           "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: settings\n---\n" + privilegedDeployment,
		}, true, []model.KustomizeIdentity{{RenderRoot: "app", ResourceID: "apps/Deployment||dev-web"}})
		// The configuration names a name as a field, so it may rename anything:
		// the Deployment is matched to no document by name. It is the file's
		// only one, starting on line 6.
		require.Equal(t, []kustomizeFinding{{"app/all.yaml", "app", 6}}, got)
	})

	t.Run("a configuration of another kind's fields keeps the finding's line", func(t *testing.T) {
		got, _ := scanKustomize(t, map[string]string{
			"app/kustomization.yaml": "namePrefix: dev-\nresources:\n  - ../crd\n  - all.yaml\n",
			"crd/kustomization.yaml": "configurations:\n  - cfg.yaml\n",
			"crd/cfg.yaml":           "nameReference:\n  - kind: Service\n    fieldSpecs:\n      - path: spec/conversion/webhook/clientConfig/service/name\n        kind: CustomResourceDefinition\n",
			"app/all.yaml":           "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: settings\n---\n" + privilegedDeployment,
		}, true, []model.KustomizeIdentity{{RenderRoot: "app", ResourceID: "apps/Deployment||dev-web"}})
		// The configuration writes no name and no Deployment field, wherever it
		// is: the Deployment maps, and the privileged flag keeps its line.
		require.Equal(t, []kustomizeFinding{{"app/all.yaml", "app", 17}}, got)
	})

	t.Run("a configuration keeps the finding's line only when its section's flag covers its path", func(t *testing.T) {
		for path, line := range map[string]int{
			"spec/template/spec/sidecars[]/image":           17,
			"spec/template/spec/sidecars[]/securityContext": 6,
			// The escaped slash is part of the key, which is not an image.
			`spec/template/spec/sidecars[]/custom\/image`: 6,
		} {
			got, _ := scanKustomize(t, map[string]string{
				"app/kustomization.yaml": "namePrefix: dev-\nconfigurations:\n  - cfg.yaml\nresources:\n  - all.yaml\n",
				"app/cfg.yaml":           "images:\n  - path: " + path + "\n    kind: Deployment\n",
				"app/all.yaml":           "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: settings\n---\n" + privilegedDeployment,
			}, true, []model.KustomizeIdentity{{RenderRoot: "app", ResourceID: "apps/Deployment||dev-web"}})
			// An image path writes only images: the privileged flag keeps its
			// line. Any other path may write the flag: the document's start.
			require.Equal(t, []kustomizeFinding{{"app/all.yaml", "app", line}}, got, path)
		}
	})

	t.Run("a merging generator keeps another kind's finding line", func(t *testing.T) {
		got, _ := scanKustomize(t, map[string]string{
			"base/kustomization.yaml": "configMapGenerator:\n  - name: gen\n    literals: [A=b]\n",
			"app/kustomization.yaml": "resources:\n  - ../base\n  - all.yaml\n" +
				"configMapGenerator:\n  - name: gen\n    behavior: merge\n    literals: [C=d]\n",
			"app/all.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: settings\n---\n" + privilegedDeployment,
		}, true, []model.KustomizeIdentity{{RenderRoot: "app", ResourceID: "apps/Deployment||web"}})
		// A generator merges only into what generators make: the Deployment
		// maps, and the privileged flag keeps its line.
		require.Equal(t, []kustomizeFinding{{"app/all.yaml", "app", 17}}, got)
	})

	t.Run("a patch that cannot rename keeps the finding in its own document", func(t *testing.T) {
		got, _ := scanKustomize(t, map[string]string{
			"app/all.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: settings\n---\n" + privilegedDeployment,
			"app/kustomization.yaml": "resources:\n  - all.yaml\npatches:\n  - patch: |-\n" +
				"      apiVersion: apps/v1\n      kind: Deployment\n      metadata:\n        name: web\n      spec:\n        replicas: 3\n",
		}, true, []model.KustomizeIdentity{{RenderRoot: "app", ResourceID: "apps/Deployment||web"}})
		// The patch writes only the replica count: the privileged flag keeps its
		// line, 17, in the Deployment's document.
		require.Equal(t, []kustomizeFinding{{"app/all.yaml", "app", 17}}, got)
	})

	t.Run("a field a patch writes is reported on the patch's line", func(t *testing.T) {
		unprivileged := strings.Replace(privilegedDeployment, "privileged: true", "privileged: false", 1)
		fix := "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  template:\n    spec:\n" +
			"      containers:\n        - name: web\n          securityContext:\n            privileged: true\n"
		base := map[string]string{
			"base/kustomization.yaml": "resources:\n  - deployment.yaml\n",
			"base/deployment.yaml":    unprivileged,
		}
		with := func(extra map[string]string) map[string]string {
			files := map[string]string{}
			for k, v := range base {
				files[k] = v
			}
			for k, v := range extra {
				files[k] = v
			}
			return files
		}
		identity := []model.KustomizeIdentity{{RenderRoot: "overlays/dev", ResourceID: "apps/Deployment||web"}}

		// The overlay's own patch file is where the overlay is: the finding is
		// reported and detected there.
		got := scanKustomizeDetected(t, with(map[string]string{
			"overlays/dev/kustomization.yaml": "resources:\n  - ../../base\npatches:\n  - path: fix.yaml\n",
			"overlays/dev/fix.yaml":           fix,
		}), identity)
		require.Equal(t, []detectedFinding{{kustomizeFinding{file: "overlays/dev/fix.yaml", line: 11}, "overlays/dev/fix.yaml:11"}}, got)

		// So is an inline patch written as a literal block.
		got = scanKustomizeDetected(t, with(map[string]string{
			"overlays/dev/kustomization.yaml": "resources:\n  - ../../base\npatches:\n  - target: {kind: Deployment, name: web}\n" +
				"    patch: |-\n      - op: replace\n        path: /spec/template/spec/containers/0/securityContext/privileged\n        value: true\n",
		}), identity)
		require.Equal(t, []detectedFinding{{kustomizeFinding{file: "overlays/dev/kustomization.yaml", line: 8},
			"overlays/dev/kustomization.yaml:8"}}, got)

		// A base's patch is detected in its file and reported at the overlay's
		// entry, as the base's own fields are.
		got = scanKustomizeDetected(t, map[string]string{
			"base/kustomization.yaml":         "resources:\n  - deployment.yaml\npatches:\n  - path: fix.yaml\n",
			"base/deployment.yaml":            unprivileged,
			"base/fix.yaml":                   fix,
			"overlays/dev/kustomization.yaml": "resources:\n  - ../../base\n",
		}, identity)
		require.Equal(t, []detectedFinding{{kustomizeFinding{file: "overlays/dev/kustomization.yaml", line: 2}, "base/fix.yaml:11"}}, got)

		// Two patches writing the flag: which one applies last is not followed,
		// so the finding is at the start of the object's document.
		got = scanKustomizeDetected(t, with(map[string]string{
			"overlays/dev/kustomization.yaml": "resources:\n  - ../../base\npatches:\n  - path: fix.yaml\n  - path: again.yaml\n",
			"overlays/dev/fix.yaml":           fix,
			"overlays/dev/again.yaml":         fix,
		}), identity)
		require.Equal(t, []detectedFinding{{kustomizeFinding{file: "overlays/dev/kustomization.yaml", line: 2}, "base/deployment.yaml:1"}}, got)

		// A patch that renames elements: the source's element of a name is no
		// longer the rendered one.
		got = scanKustomizeDetected(t, map[string]string{
			"base/kustomization.yaml": "resources:\n  - deployment.yaml\n",
			"base/deployment.yaml": privilegedDeployment + "        - name: other\n          image: nginx\n" +
				"          securityContext:\n            privileged: false\n",
			"overlays/dev/kustomization.yaml": "resources:\n  - ../../base\npatches:\n  - target: {kind: Deployment, name: web}\n" +
				"    patch: |-\n      - op: replace\n        path: /spec/template/spec/containers/0/name\n        value: other\n" +
				"      - op: replace\n        path: /spec/template/spec/containers/1/name\n        value: third\n",
		}, identity)
		require.Equal(t, []detectedFinding{{kustomizeFinding{file: "overlays/dev/kustomization.yaml", line: 2}, "base/deployment.yaml:1"}}, got)

		// A patch file out of the scan's scope gives no location either.
		scoped, _, _ := scanKustomizeTweaked(t, with(map[string]string{
			"overlays/dev/kustomization.yaml": "resources:\n  - ../../base\npatches:\n  - path: fix.yaml\n",
			"overlays/dev/fix.yaml":           fix,
		}), true, identity, func(p *scan.Parameters) {
			p.Config.IgnorePaths = []string{filepath.Join(p.RepoPath, "overlays", "dev", "fix.yaml")}
		})
		require.Equal(t, []kustomizeFinding{{"overlays/dev/kustomization.yaml", "overlays/dev", 2}}, scoped)

		// So does a kustomization holding an inline patch.
		got = scanKustomizeDetectedTweaked(t, map[string]string{
			"base/kustomization.yaml": "resources:\n  - deployment.yaml\npatches:\n  - target: {kind: Deployment, name: web}\n" +
				"    patch: |-\n      - op: replace\n        path: /spec/template/spec/containers/0/securityContext/privileged\n        value: true\n",
			"base/deployment.yaml":            unprivileged,
			"overlays/dev/kustomization.yaml": "resources:\n  - ../../base\n",
		}, identity, func(p *scan.Parameters) {
			p.Config.IgnorePaths = []string{filepath.Join(p.RepoPath, "base", "kustomization.yaml")}
		})
		require.Equal(t, []detectedFinding{{kustomizeFinding{file: "overlays/dev/kustomization.yaml", line: 2}, "base/deployment.yaml:1"}}, got)
	})

	t.Run("an overlay's namespace and name affixes keep its patches located", func(t *testing.T) {
		unprivileged := strings.Replace(privilegedDeployment, "privileged: true", "privileged: false", 1)
		fix := func(name, field string) string {
			return "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: " + name + "\nspec:\n  template:\n    spec:\n" +
				"      containers:\n        - name: web\n          securityContext:\n            " + field + ": true\n"
		}
		files := func(deployment, overlay, patch string) map[string]string {
			return map[string]string{
				"base/kustomization.yaml":         "resources:\n  - deployment.yaml\n",
				"base/deployment.yaml":            deployment,
				"overlays/dev/kustomization.yaml": "resources:\n  - ../../base\n" + overlay + "patches:\n  - path: fix.yaml\n",
				"overlays/dev/fix.yaml":           patch,
			}
		}
		namespaced := []model.KustomizeIdentity{{RenderRoot: "overlays/dev", ResourceID: "apps/Deployment|prod|web"}}
		prefixed := []model.KustomizeIdentity{{RenderRoot: "overlays/dev", ResourceID: "apps/Deployment||prod-web"}}

		// The patch writes the flag: it is reported on the patch's line, under
		// a namespace as under a prefix.
		require.Equal(t, []detectedFinding{{kustomizeFinding{file: "overlays/dev/fix.yaml", line: 11}, "overlays/dev/fix.yaml:11"}},
			scanKustomizeDetected(t, files(unprivileged, "namespace: prod\n", fix("web", "privileged")), namespaced))
		require.Equal(t, []detectedFinding{{kustomizeFinding{file: "overlays/dev/fix.yaml", line: 11}, "overlays/dev/fix.yaml:11"}},
			scanKustomizeDetected(t, files(unprivileged, "namePrefix: prod-\n", fix("web", "privileged")), prefixed))
		// A field the patch leaves keeps the source's line.
		require.Equal(t, []detectedFinding{{kustomizeFinding{file: "overlays/dev/kustomization.yaml", line: 2}, "base/deployment.yaml:12"}},
			scanKustomizeDetected(t, files(privilegedDeployment, "namespace: prod\n", fix("web", "readOnlyRootFilesystem")), namespaced))
		// A patch naming the object by the name the overlay's own prefix gives
		// it selects nothing: Kustomize applies patches before the prefix.
		require.Equal(t, []detectedFinding{{kustomizeFinding{file: "overlays/dev/kustomization.yaml", line: 2}, "base/deployment.yaml:12"}},
			scanKustomizeDetected(t, map[string]string{
				"base/kustomization.yaml": "resources:\n  - deployment.yaml\n",
				"base/deployment.yaml":    privilegedDeployment,
				"overlays/dev/kustomization.yaml": "resources:\n  - ../../base\nnamePrefix: prod-\npatches:\n" +
					"  - target: {kind: Deployment, name: prod-web}\n    patch: |-\n      - op: replace\n" +
					"        path: /spec/template/spec/containers/0/securityContext/privileged\n        value: false\n",
			}, prefixed))
		// An ignore comment in the patch suppresses what it writes.
		got, raw := scanKustomize(t, files(unprivileged, "namespace: prod\n",
			strings.Replace(fix("web", "privileged"), "            privileged", "            # dd-iac-scan ignore-line\n            privileged", 1)), true, namespaced)
		require.Equal(t, []kustomizeFinding{{"overlays/dev/fix.yaml", "overlays/dev", 12}}, got)
		require.Equal(t, map[string]bool{"overlays/dev/fix.yaml": true}, suppressedByURI(t, raw))
	})

	t.Run("a field an images or replicas entry writes is reported on the entry's line", func(t *testing.T) {
		deployment := strings.Replace(privilegedDeployment, "          securityContext:\n            privileged: true\n", "", 1)
		base := map[string]string{
			"base/kustomization.yaml": "resources:\n  - deployment.yaml\n",
			"base/deployment.yaml":    deployment,
		}
		with := func(overlay string, extra map[string]string) map[string]string {
			files := map[string]string{"overlays/dev/kustomization.yaml": "resources:\n  - ../../base\n" + overlay}
			for k, v := range base {
				files[k] = v
			}
			for k, v := range extra {
				files[k] = v
			}
			return files
		}
		identity := []model.KustomizeIdentity{{RenderRoot: "overlays/dev", ResourceID: "apps/Deployment||web"}}
		findings := func(files map[string]string) []kustomizeFinding {
			got, _ := scanKustomize(t, files, true, identity, "k8s_transformed")
			return got
		}
		dev := "overlays/dev/kustomization.yaml"

		// The overlay's entry sets the tag: that is where the image is wrong.
		require.Equal(t, []kustomizeFinding{{dev, "overlays/dev", 5}},
			findings(with("images:\n  - name: nginx\n    newTag: latest\n", nil)))
		// An entry that fixes the tag leaves nothing to report.
		require.Empty(t, findings(with("images:\n  - name: nginx\n    newTag: \"1.2\"\n",
			map[string]string{"base/deployment.yaml": strings.Replace(deployment, "image: nginx", "image: nginx:latest", 1)})))
		// An entry of another image leaves the base's own line.
		require.Equal(t, []kustomizeFinding{{dev, "overlays/dev", 2}},
			findings(with("images:\n  - name: redis\n    newTag: \"1.2\"\n",
				map[string]string{"base/deployment.yaml": strings.Replace(deployment, "image: nginx", "image: nginx:latest", 1)})))
		// The count the overlay sets is where the replicas are wrong.
		require.Equal(t, []kustomizeFinding{{dev, "overlays/dev", 5}},
			findings(with("replicas:\n  - name: web\n    count: 9\n", nil)))
		// The last entry that sets an image is the one reported.
		require.Equal(t, []kustomizeFinding{{dev, "overlays/dev", 7}},
			findings(with("images:\n  - name: nginx\n    newTag: \"1.2\"\n  - name: nginx\n    newTag: latest\n", nil)))
	})

	t.Run("a label a labels entry writes is reported on the entry's line", func(t *testing.T) {
		deployment := strings.Replace(privilegedDeployment, "          securityContext:\n            privileged: true\n", "", 1)
		labeled := strings.Replace(deployment, "  template:\n    spec:\n", "  template:\n    metadata:\n      labels:\n        exposure: public\n    spec:\n", 1)
		files := func(source, overlay string) map[string]string {
			return map[string]string{
				"base/kustomization.yaml":         "resources:\n  - deployment.yaml\n",
				"base/deployment.yaml":            source,
				"overlays/dev/kustomization.yaml": "resources:\n  - ../../base\n" + overlay,
			}
		}
		identity := []model.KustomizeIdentity{{RenderRoot: "overlays/dev", ResourceID: "apps/Deployment||web"}}
		rules := func(p *scan.Parameters) {
			p.QueriesPath = []string{mustAbs(t, filepath.Join("testdata", "rules", "k8s_transformed"))}
		}
		dev := "overlays/dev/kustomization.yaml"

		// The overlay's entry sets the label on the pod template.
		got, _ := scanKustomize(t, files(deployment, "commonLabels:\n  exposure: public\n"), true, identity, "k8s_transformed")
		require.Equal(t, []kustomizeFinding{{dev, "overlays/dev", 4}}, got)
		// An entry of another label leaves the label at the base's line, not at
		// the object's start.
		require.Equal(t, []detectedFinding{{kustomizeFinding{file: dev, line: 2}, "base/deployment.yaml:9"}},
			scanKustomizeDetectedTweaked(t, files(labeled, "labels:\n- pairs: {team: a}\n  includeTemplates: true\n"), identity, rules))
	})

	t.Run("an intermediate overlay's patches, images and replicas are reported on their lines", func(t *testing.T) {
		unprivileged := strings.Replace(privilegedDeployment, "privileged: true", "privileged: false", 1)
		fix := "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  template:\n    spec:\n" +
			"      containers:\n        - name: web\n          securityContext:\n            privileged: true\n"
		// prod loads common, an overlay of the base: common's own fields are
		// written there, and so is what a fix edits.
		chain := func(common string, extra map[string]string) map[string]string {
			files := map[string]string{
				"base/kustomization.yaml":            "resources:\n  - deployment.yaml\n",
				"base/deployment.yaml":               unprivileged,
				"overlays/common/kustomization.yaml": "resources:\n  - ../../base\n" + common,
				"overlays/prod/kustomization.yaml":   "resources:\n  - ../common\n",
			}
			maps.Copy(files, extra)
			return files
		}
		patched := chain("patches:\n  - path: fix.yaml\n", map[string]string{"overlays/common/fix.yaml": fix})
		prod := []model.KustomizeIdentity{{RenderRoot: "overlays/prod", ResourceID: "apps/Deployment||web"}}

		require.Equal(t, []detectedFinding{{kustomizeFinding{file: "overlays/common/fix.yaml", line: 11}, "overlays/common/fix.yaml:11"}},
			scanKustomizeDetected(t, patched, prod))

		// Its images and replicas entries, on the lines that set the tag and
		// the count.
		noFlag := strings.Replace(unprivileged, "          securityContext:\n            privileged: false\n", "", 1)
		got, _ := scanKustomize(t, chain("images:\n  - name: nginx\n    newTag: latest\nreplicas:\n  - name: web\n    count: 9\n",
			map[string]string{"base/deployment.yaml": noFlag}), true, prod, "k8s_transformed")
		require.Equal(t, []kustomizeFinding{
			{"overlays/common/kustomization.yaml", "overlays/prod", 5}, {"overlays/common/kustomization.yaml", "overlays/prod", 8},
		}, got)
		// The base's own entry is where the tag is detected; the finding is
		// reported at the root's entry, as the base's fields are.
		require.Equal(t, []detectedFinding{{kustomizeFinding{file: "overlays/prod/kustomization.yaml", line: 2}, "base/kustomization.yaml:5"}},
			scanKustomizeDetectedTweaked(t, chain("", map[string]string{
				"base/deployment.yaml":    noFlag,
				"base/kustomization.yaml": "resources:\n  - deployment.yaml\nimages:\n  - name: nginx\n    newTag: latest\n",
			}), prod, func(p *scan.Parameters) {
				p.QueriesPath = []string{mustAbs(t, filepath.Join("testdata", "rules", "k8s_transformed"))}
			}))

		// Two roots that load the overlay each report its patch, under their
		// own identity.
		shared := maps.Clone(patched)
		shared["overlays/stage/kustomization.yaml"] = "namespace: stage\nresources:\n  - ../common\n"
		got, _ = scanKustomize(t, shared, true, append(prod,
			model.KustomizeIdentity{RenderRoot: "overlays/stage", ResourceID: "apps/Deployment|stage|web"}))
		require.Equal(t, []kustomizeFinding{{"overlays/common/fix.yaml", "overlays/prod", 11}, {"overlays/common/fix.yaml", "overlays/stage", 11}}, got)

		// An ignore comment in the patch suppresses it; one on the root's entry
		// no longer does, as for a patch of the root itself.
		ignored := maps.Clone(patched)
		ignored["overlays/common/fix.yaml"] = strings.Replace(fix, "            privileged", "            # dd-iac-scan ignore-line\n            privileged", 1)
		got, raw := scanKustomize(t, ignored, true, prod)
		require.Equal(t, []kustomizeFinding{{"overlays/common/fix.yaml", "overlays/prod", 12}}, got)
		require.Equal(t, map[string]bool{"overlays/common/fix.yaml": true}, suppressedByURI(t, raw))
		atEntry := maps.Clone(patched)
		atEntry["overlays/prod/kustomization.yaml"] = "resources:\n  - ../common # dd-iac-scan ignore-line\n"
		_, raw = scanKustomize(t, atEntry, true, prod)
		require.Equal(t, map[string]bool{"overlays/common/fix.yaml": false}, suppressedByURI(t, raw))

		// A patch out of the scan's scope gives no location: the finding is
		// the base's, at the root's entry.
		scoped, _, _ := scanKustomizeTweaked(t, patched, true, prod, func(p *scan.Parameters) {
			p.Config.IgnorePaths = []string{filepath.Join(p.RepoPath, "overlays", "common", "fix.yaml")}
		})
		require.Equal(t, []kustomizeFinding{{"overlays/prod/kustomization.yaml", "overlays/prod", 2}}, scoped)

		// An unrendered root that loads the patch too leaves it in the raw
		// scan: the render reports the same place, and stands for both.
		unrendered := maps.Clone(patched)
		unrendered["legacy/kustomization.yaml"] = "resources:\n  - ../base\n  - https://example.invalid/extra.yaml\n" +
			"patches:\n  - path: ../overlays/common/fix.yaml\n"
		got, _ = scanKustomize(t, unrendered, true, prod)
		require.Equal(t, []kustomizeFinding{{"overlays/common/fix.yaml", "overlays/prod", 11}}, got)

		// An overlay's kustomization linked to a file of its directory is
		// reported in the file, and judged by the scope as the link it is
		// declared by: excluded, its findings fall back to the root's entry.
		linked := chain("", map[string]string{
			"base/deployment.yaml":               noFlag,
			"overlays/common/kustomization.yaml": "symlink:settings",
			"overlays/common/settings": "resources:\n  - ../../base\nimages:\n  - name: nginx\n    newTag: latest\n" +
				"patches:\n  - target: {kind: Deployment, name: web}\n    patch: |-\n      - op: replace\n" +
				"        path: /spec/replicas\n        value: 9\n",
		})
		got, _ = scanKustomize(t, linked, true, prod, "k8s_transformed")
		require.Equal(t, []kustomizeFinding{{"overlays/common/settings", "overlays/prod", 5}, {"overlays/common/settings", "overlays/prod", 11}}, got)
		got, _, _ = scanKustomizeTweaked(t, linked, true, prod, func(p *scan.Parameters) {
			p.Config.IgnorePaths = []string{filepath.Join(p.RepoPath, "overlays", "common", "kustomization.yaml")}
		}, "k8s_transformed")
		require.Equal(t, []kustomizeFinding{{"overlays/prod/kustomization.yaml", "overlays/prod", 2}, {"overlays/prod/kustomization.yaml", "overlays/prod", 2}}, got)
	})

	t.Run("an ignore comment in a patch suppresses the finding it writes", func(t *testing.T) {
		unprivileged := strings.Replace(privilegedDeployment, "privileged: true", "privileged: false", 1)
		got, raw := scanKustomize(t, map[string]string{
			"base/kustomization.yaml": "resources:\n  - deployment.yaml\n",
			"base/deployment.yaml":    unprivileged,
			"app/kustomization.yaml":  "resources:\n  - ../base\npatches:\n  - path: fix.yaml\n",
			"app/fix.yaml": "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  template:\n    spec:\n" +
				"      containers:\n        - name: web\n          securityContext:\n            # dd-iac-scan ignore-line\n            privileged: true\n",
		}, true, []model.KustomizeIdentity{{RenderRoot: "app", ResourceID: "apps/Deployment||web"}})
		require.Equal(t, []kustomizeFinding{{"app/fix.yaml", "app", 12}}, got)
		require.Equal(t, map[string]bool{"app/fix.yaml": true}, suppressedByURI(t, raw))
	})

	t.Run("an ignore comment on an images entry suppresses the finding it writes", func(t *testing.T) {
		deployment := strings.Replace(privilegedDeployment, "          securityContext:\n            privileged: true\n", "", 1)
		got, raw := scanKustomize(t, map[string]string{
			"base/kustomization.yaml": "resources:\n  - deployment.yaml\n",
			"base/deployment.yaml":    deployment,
			"app/kustomization.yaml": "resources:\n  - ../base\nimages:\n  - name: nginx\n" +
				"    # dd-iac-scan ignore-line\n    newTag: latest\n",
		}, true, []model.KustomizeIdentity{{RenderRoot: "app", ResourceID: "apps/Deployment||web"}}, "k8s_transformed")
		require.Equal(t, []kustomizeFinding{{"app/kustomization.yaml", "app", 6}}, got)
		require.Equal(t, map[string]bool{"app/kustomization.yaml": true}, suppressedByURI(t, raw))
	})

	t.Run("an images entry that sets back what a patch changed is not reported on the patch", func(t *testing.T) {
		deployment := strings.NewReplacer("          securityContext:\n            privileged: true\n", "",
			"image: nginx", "image: nginx:latest").Replace(privilegedDeployment)
		got, raw := scanKustomize(t, map[string]string{
			"base/kustomization.yaml": "resources:\n  - deployment.yaml\n",
			"base/deployment.yaml":    deployment,
			"app/kustomization.yaml": "resources:\n  - ../base\nimages:\n  - name: nginx\n    newTag: latest\n" +
				"patches:\n  - target: {kind: Deployment, name: web}\n    patch: |-\n      - op: replace\n" +
				"        path: /spec/template/spec/containers/0/image\n        # dd-iac-scan ignore-line\n        value: nginx:1.2\n",
		}, true, []model.KustomizeIdentity{{RenderRoot: "app", ResourceID: "apps/Deployment||web"}}, "k8s_transformed")
		// The entry wrote the rendered tag, not the patch: neither the patch's
		// line nor its comment stands for the finding.
		require.Equal(t, []kustomizeFinding{{"app/kustomization.yaml", "app", 2}}, got)
		require.Equal(t, map[string]bool{"app/kustomization.yaml": false}, suppressedByURI(t, raw))
	})

	t.Run("an ignore comment in an inline patch suppresses the finding it writes", func(t *testing.T) {
		unprivileged := strings.Replace(privilegedDeployment, "privileged: true", "privileged: false", 1)
		got, raw := scanKustomize(t, map[string]string{
			"base/kustomization.yaml": "resources:\n  - deployment.yaml\n",
			"base/deployment.yaml":    unprivileged,
			"app/kustomization.yaml": "resources:\n  - ../base\npatches:\n  - target: {kind: Deployment, name: web}\n" +
				"    patch: |-\n      - op: replace\n        path: /spec/template/spec/containers/0/securityContext/privileged\n" +
				"        # dd-iac-scan ignore-line\n        value: true\n",
		}, true, []model.KustomizeIdentity{{RenderRoot: "app", ResourceID: "apps/Deployment||web"}})
		require.Equal(t, []kustomizeFinding{{"app/kustomization.yaml", "app", 9}}, got)
		require.Equal(t, map[string]bool{"app/kustomization.yaml": true}, suppressedByURI(t, raw))
	})

	t.Run("an ignore comment after templating braces in an inline patch", func(t *testing.T) {
		unprivileged := strings.Replace(privilegedDeployment, "privileged: true", "privileged: false", 1)
		got, raw := scanKustomize(t, map[string]string{
			"base/kustomization.yaml": "resources:\n  - deployment.yaml\n  - settings.yaml\n",
			"base/deployment.yaml":    unprivileged,
			"base/settings.yaml":      "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: settings\n",
			"app/kustomization.yaml": "resources:\n  - ../base\npatches:\n  - patch: |-\n" +
				"      apiVersion: v1\n      kind: ConfigMap\n      metadata:\n        name: settings\n" +
				"      data:\n        greeting: hello\n      ---\n" +
				"      apiVersion: apps/v1\n      kind: Deployment\n      metadata:\n        name: web\n" +
				"        annotations:\n          greeting: \"{{\"\n      spec:\n" +
				"        template:\n          spec:\n            containers:\n              - name: web\n" +
				"                securityContext:\n                  # dd-iac-scan ignore-line\n                  privileged: true\n",
		}, true, []model.KustomizeIdentity{{RenderRoot: "app", ResourceID: "apps/Deployment||web"}})
		require.Equal(t, []kustomizeFinding{{"app/kustomization.yaml", "app", 25}}, got)
		require.Equal(t, map[string]bool{"app/kustomization.yaml": true}, suppressedByURI(t, raw))
	})

	t.Run("a rule's path filters see the patch a finding is reported in", func(t *testing.T) {
		unprivileged := strings.Replace(privilegedDeployment, "privileged: true", "privileged: false", 1)
		files := map[string]string{
			"base/kustomization.yaml": "resources:\n  - deployment.yaml\n",
			"base/deployment.yaml":    unprivileged,
			"app/kustomization.yaml":  "resources:\n  - ../base\npatches:\n  - path: fix.yaml\n",
			"app/fix.yaml": "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  template:\n    spec:\n" +
				"      containers:\n        - name: web\n          securityContext:\n            privileged: true\n",
		}
		identity := []model.KustomizeIdentity{{RenderRoot: "app", ResourceID: "apps/Deployment||web"}}
		reported := []kustomizeFinding{{"app/fix.yaml", "app", 11}}
		for name, tc := range map[string]struct {
			rule func(patch string) config.IacRuleConfig
			want []kustomizeFinding
		}{
			"unfiltered":  {func(string) config.IacRuleConfig { return config.IacRuleConfig{} }, reported},
			"ignored":     {func(patch string) config.IacRuleConfig { return config.IacRuleConfig{IgnorePaths: []string{patch}} }, nil},
			"only listed": {func(patch string) config.IacRuleConfig { return config.IacRuleConfig{OnlyPaths: []string{patch}} }, reported},
		} {
			got, _, _ := scanKustomizeTweaked(t, files, true, identity, func(p *scan.Parameters) {
				p.Config.RuleConfigs = map[string]config.IacRuleConfig{
					"kubernetes-container-is-privileged": tc.rule(filepath.Join(p.RepoPath, "app", "fix.yaml")),
				}
			})
			require.Equal(t, tc.want, got, name)
		}
	})

	t.Run("a source's directive still suppresses the finding a patch writes", func(t *testing.T) {
		unprivileged := strings.Replace(privilegedDeployment, "privileged: true", "privileged: false", 1)
		got, raw := scanKustomize(t, map[string]string{
			"base/kustomization.yaml": "resources:\n  - deployment.yaml\n",
			"base/deployment.yaml":    "# dd-iac-scan disable=kubernetes-container-is-privileged\n" + unprivileged,
			"app/kustomization.yaml":  "resources:\n  - ../base\npatches:\n  - path: fix.yaml\n",
			"app/fix.yaml": "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  template:\n    spec:\n" +
				"      containers:\n        - name: web\n          securityContext:\n            privileged: true\n",
		}, true, []model.KustomizeIdentity{{RenderRoot: "app", ResourceID: "apps/Deployment||web"}})
		require.Equal(t, []kustomizeFinding{{"app/fix.yaml", "app", 11}}, got)
		require.Equal(t, map[string]bool{"app/fix.yaml": true}, suppressedByURI(t, raw))
	})

	t.Run("a patched render reports the file that holds the finding, not a document", func(t *testing.T) {
		got, _ := scanKustomize(t, map[string]string{
			"replaced/all.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: settings\n---\n" + privilegedDeployment,
			"replaced/kustomization.yaml": "resources:\n  - all.yaml\nreplacements:\n" +
				"  - source: {kind: ConfigMap, name: settings, fieldPath: metadata.name}\n    targets:\n" +
				"      - select: {kind: ConfigMap}\n        fieldPaths: [metadata.name]\n",
		}, true, []model.KustomizeIdentity{{RenderRoot: "replaced", ResourceID: "apps/Deployment||web"}})
		// A replacement may rename or rewrite anything, so no name or kind proves which document
		// the object came from: the finding is reported at the root entry that loads the file
		// Kustomize names, since the file's first line is the ConfigMap's.
		require.Equal(t, []kustomizeFinding{{"replaced/kustomization.yaml", "replaced", 2}}, got)
	})

	t.Run("an overlay's finding keeps its source line while it is reported at the entry", func(t *testing.T) {
		base := map[string]string{
			"base/kustomization.yaml": "resources:\n  - all.yaml\n",
			"base/all.yaml":           "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: settings\n---\n" + privilegedDeployment,
		}
		with := func(extra map[string]string) map[string]string {
			files := map[string]string{}
			for k, v := range base {
				files[k] = v
			}
			for k, v := range extra {
				files[k] = v
			}
			return files
		}
		// The privileged flag is on line 17 of base/all.yaml, in its second
		// document, which identity and fixes keep.
		got := scanKustomizeDetected(t, with(map[string]string{
			"overlays/dev/kustomization.yaml": "namePrefix: dev-\nresources:\n  - ../../base\n",
		}), []model.KustomizeIdentity{{RenderRoot: "overlays/dev", ResourceID: "apps/Deployment||dev-web"}})
		require.Equal(t, []detectedFinding{{kustomizeFinding{file: "overlays/dev/kustomization.yaml", line: 3}, "base/all.yaml:17"}}, got)
		// A replacement may rename anything, so the finding is detected at the
		// start of the file Kustomize names.
		got = scanKustomizeDetected(t, with(map[string]string{
			"overlays/replaced/kustomization.yaml": "resources:\n  - ../../base\nreplacements:\n" +
				"  - source: {kind: ConfigMap, name: settings, fieldPath: metadata.name}\n    targets:\n" +
				"      - select: {kind: ConfigMap}\n        fieldPaths: [metadata.name]\n",
		}), []model.KustomizeIdentity{{RenderRoot: "overlays/replaced", ResourceID: "apps/Deployment||web"}})
		require.Equal(t, []detectedFinding{{kustomizeFinding{file: "overlays/replaced/kustomization.yaml", line: 2}, "base/all.yaml:1"}}, got)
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
		generatedSecret := false
		for _, r := range inv.Resources {
			require.Equal(t, "kubernetes", r.Platform)
			require.Equal(t, "kubernetes", r.Provider)
			require.False(t, refs[r.ResourceRef], "resource %s listed twice", r.ResourceRef)
			refs[r.ResourceRef] = true
			if r.ResourceType == "Secret" {
				generatedSecret = true
			}
			if r.File == "base/deployment.yaml" {
				fromBase++
			}
		}
		require.True(t, generatedSecret, "Kustomize-generated resources have a provider too")
		require.Equal(t, 2, fromBase, "the shared source is one resource per render root, not one or three")
		require.NotEmpty(t, inv.FindingLinks)
		for _, link := range inv.FindingLinks {
			require.True(t, refs[link.ResourceRef], "finding links to unknown resource %s", link.ResourceRef)
		}
	})

	t.Run("inventory keeps the resources of an overlay only-paths selects", func(t *testing.T) {
		inventoryPath := filepath.Join(t.TempDir(), "inventory.json")
		got, _, _ := scanKustomizeTweaked(t, tree(nil), true, []model.KustomizeIdentity{devIdentity},
			func(p *scan.Parameters) {
				p.InventoryPath = inventoryPath
				p.Config.OnlyPaths = []string{filepath.Join(p.RepoPath, "overlays", "dev")}
			})
		require.Equal(t, []kustomizeFinding{{"overlays/dev/kustomization.yaml", "overlays/dev", 4}}, got)
		data, err := os.ReadFile(inventoryPath)
		require.NoError(t, err)
		var inv inventory.Inventory
		require.NoError(t, json.Unmarshal(data, &inv))
		refs := map[string]bool{}
		for _, r := range inv.Resources {
			refs[r.ResourceRef] = true
		}
		require.NotEmpty(t, refs, "the overlay renders the base's resources")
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
		require.Equal(t, []kustomizeFinding{{"overlays/dev/kustomization.yaml", "overlays/dev", 4}}, got)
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
			require.Equal(t, []kustomizeFinding{{"overlays/dev/kustomization.yaml", "overlays/dev", 4}}, got)
		})
	}

	// The base is not privileged, so a finding can only come from the patch.
	plainDeployment := strings.Replace(privilegedDeployment, "privileged: true", "privileged: false", 1)
	privilegedPatch := "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  template:\n" +
		"    spec:\n      containers:\n        - name: web\n          securityContext:\n            privileged: true\n"
	for name, extra := range map[string]string{
		"refused by the planner":   "  - https://example.invalid/extra.yaml\n",
		"refused as a remote base": "  - github.com/example/repo//base?ref=v1\n",
		"failing to render":        "  - missing.yaml\n",
	} {
		t.Run("a patch of a root "+name+" is scanned as written", func(t *testing.T) {
			got, _ := scanKustomize(t, map[string]string{
				"base/kustomization.yaml":           "resources:\n  - deployment.yaml\n",
				"base/deployment.yaml":              plainDeployment,
				"overlays/stage/kustomization.yaml": "resources:\n  - ../../base\n" + extra + "patches:\n  - path: privileged.yaml\n",
				"overlays/stage/privileged.yaml":    privilegedPatch,
			}, true, nil)
			require.Equal(t, []kustomizeFinding{{"overlays/stage/privileged.yaml", "", 11}}, got)
		})
	}

	t.Run("a full patch over a remote base is scanned as written", func(t *testing.T) {
		got, _ := scanKustomize(t, map[string]string{
			"overlays/stage/kustomization.yaml": "resources:\n  - github.com/example/repo//base?ref=v1\npatchesStrategicMerge:\n  - deploy.yaml\n",
			"overlays/stage/deploy.yaml":        privilegedDeployment,
		}, true, nil)
		require.Equal(t, []kustomizeFinding{{"overlays/stage/deploy.yaml", "", 12}}, got)
	})

	t.Run("a patch of a stale kustomization that Kustomize refuses is scanned as written", func(t *testing.T) {
		got, _ := scanKustomize(t, map[string]string{
			"legacy/kustomization.yaml": "resorces:\n  - x.yaml\npatches:\n  - path: ../apps/web/deployment.yaml\n",
			"apps/web/deployment.yaml":  privilegedDeployment,
		}, true, nil)
		require.Equal(t, []kustomizeFinding{{"apps/web/deployment.yaml", "", 12}}, got)
	})

	t.Run("a patch of a base an unrendered root also reaches is scanned as written", func(t *testing.T) {
		got, _ := scanKustomize(t, map[string]string{
			"base/kustomization.yaml":         "resources:\n  - deployment.yaml\npatches:\n  - path: privileged.yaml\n",
			"base/deployment.yaml":            plainDeployment,
			"base/privileged.yaml":            privilegedPatch,
			"overlays/dev/kustomization.yaml": "resources:\n  - ../../base\n",
			"legacy/kustomization.yaml":       "resources:\n  - ../base\n" + "  - https://example.invalid/extra.yaml\n",
		}, true, []model.KustomizeIdentity{{RenderRoot: "overlays/dev", ResourceID: "apps/Deployment||web"}})
		// The render of dev applies the patch too: its finding is the overlay's.
		require.Equal(t, []kustomizeFinding{{"base/privileged.yaml", "", 11}, {"overlays/dev/kustomization.yaml", "overlays/dev", 2}}, got)
	})

	for name, edge := range map[string]map[string]string{
		"that does not render": {"overlays/edge/kustomization.yaml": "resources:\n  - ../../base\n" +
			"  - https://example.invalid/extra.yaml\npatches:\n  - path: ../../shared/privileged.yaml\n"},
		"that Kustomize cannot decode": {"overlays/edge/kustomization.yaml": "resorces:\n  - ../../base\n" +
			"patches:\n  - path: ../../shared/privileged.yaml\n"},
		// The render refuses a path with an @; Kustomize's file loader reads it.
		"that names it with an @": {
			"overlays/edge/kustomization.yaml": "resources:\n  - ../../base\n  - https://example.invalid/extra.yaml\n" +
				"patches:\n  - path: ../../shared/privileged@v1.yaml\n",
			"shared/privileged@v1.yaml": "symlink:privileged.yaml",
		},
		"in a cycle no root reaches": {
			"overlays/edge/kustomization.yaml":      "resources:\n  - ../../base\n  - ../edge-loop\npatches:\n  - path: ../../shared/privileged.yaml\n",
			"overlays/edge-loop/kustomization.yaml": "resources:\n  - ../edge\n",
		},
	} {
		t.Run("a patch a rendered root shares with one "+name+" is scanned as written", func(t *testing.T) {
			// Two patches write the field: the render reports it at the object's
			// start, so only the patch scanned as written holds its line.
			tree := map[string]string{
				"base/kustomization.yaml": "resources:\n  - deployment.yaml\n",
				"base/deployment.yaml":    plainDeployment,
				"overlays/stage/kustomization.yaml": "resources:\n  - ../../base\npatches:\n" +
					"  - path: ../../shared/privileged.yaml\n  - path: second.yaml\n",
				"overlays/stage/second.yaml": privilegedPatch,
				"shared/privileged.yaml":     privilegedPatch,
			}
			maps.Copy(tree, edge)
			got, _ := scanKustomize(t, tree, true, []model.KustomizeIdentity{{RenderRoot: "overlays/stage", ResourceID: "apps/Deployment||web"}})
			// The edge overlay has no render: only the patch scanned as written
			// reports what it sets there.
			require.Contains(t, got, kustomizeFinding{"shared/privileged.yaml", "", 11})
		})
	}

	t.Run("a patch in a directory only an unrendered root reaches through an undecodable kustomization is scanned as written", func(t *testing.T) {
		got, _ := scanKustomize(t, map[string]string{
			"base/kustomization.yaml":           "resources:\n  - deployment.yaml\n",
			"base/deployment.yaml":              plainDeployment,
			"overlays/stage/kustomization.yaml": "resources:\n  - ../../base\npatches:\n  - path: ../../child/privileged.yaml\n  - path: second.yaml\n",
			"overlays/stage/second.yaml":        privilegedPatch,
			"overlays/edge/kustomization.yaml":  "resources:\n  - ../../child\n  - https://example.invalid/extra.yaml\n",
			// Kustomize refuses it, so no render builds this directory.
			"child/kustomization.yaml": "resorces:\n  - x.yaml\n",
			"child/privileged.yaml":    privilegedPatch,
		}, true, []model.KustomizeIdentity{{RenderRoot: "overlays/stage", ResourceID: "apps/Deployment||web"}})
		require.Contains(t, got, kustomizeFinding{"child/privileged.yaml", "", 11})
	})

	t.Run("a patch of a kustomization linked to an ordinary file name is not scanned as a manifest", func(t *testing.T) {
		got, _ := scanKustomize(t, map[string]string{
			"base/kustomization.yaml":           "resources:\n  - deployment.yaml\n",
			"base/deployment.yaml":              plainDeployment,
			"overlays/stage/kustomization.yaml": "symlink:settings.yaml",
			"overlays/stage/settings.yaml":      "resources:\n  - ../../base\npatches:\n  - path: privileged.yaml\n",
			"overlays/stage/privileged.yaml":    privilegedPatch,
		}, true, []model.KustomizeIdentity{{RenderRoot: "overlays/stage", ResourceID: "apps/Deployment||web"}})
		// The render covers the patch: its line is reported once, by the render.
		require.Equal(t, []kustomizeFinding{{"overlays/stage/privileged.yaml", "overlays/stage", 11}}, got)
	})

	t.Run("a component's own patch stays when only a link to it renders", func(t *testing.T) {
		component := "apiVersion: kustomize.config.k8s.io/v1alpha1\nkind: Component\npatches:\n  - path: patch.yaml\n"
		got, _ := scanKustomize(t, map[string]string{
			"base/kustomization.yaml": "resources:\n  - deployment.yaml\n",
			"base/deployment.yaml":    plainDeployment,
			"app/kustomization.yaml":  "resources:\n  - ../base\ncomponents:\n  - ../linked\n",
			// Kustomize reads the linked component's patch beside the link.
			"linked/kustomization.yaml":    "symlink:../component/kustomization.yaml",
			"linked/patch.yaml":            "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  replicas: 2\n",
			"component/kustomization.yaml": component,
			"component/patch.yaml":         privilegedPatch,
		}, true, []model.KustomizeIdentity{{RenderRoot: "app", ResourceID: "apps/Deployment||web"}})
		require.Contains(t, got, kustomizeFinding{"component/patch.yaml", "", 11})
	})

	t.Run("a patch of a rendered root beside an unrendered one is reported once, by the render", func(t *testing.T) {
		got, _ := scanKustomize(t, map[string]string{
			"base/kustomization.yaml":           "resources:\n  - deployment.yaml\n",
			"base/deployment.yaml":              plainDeployment,
			"overlays/stage/kustomization.yaml": "resources:\n  - ../../base\npatches:\n  - path: ../../shared/privileged.yaml\n",
			"shared/kustomization.yaml":         "resources:\n  - https://example.invalid/extra.yaml\n",
			"shared/privileged.yaml":            privilegedPatch,
		}, true, []model.KustomizeIdentity{{RenderRoot: "overlays/stage", ResourceID: "apps/Deployment||web"}})
		// The patch stays in the raw scan, where the unrendered root has no
		// render to fall back on, and the render reports the same line: the
		// render's finding stands for both.
		require.Equal(t, []kustomizeFinding{{"shared/privileged.yaml", "overlays/stage", 11}}, got)
	})

	t.Run("a directive that suppresses the render's finding leaves the raw scan of a shared patch reporting", func(t *testing.T) {
		got, raw := scanKustomize(t, map[string]string{
			"base/kustomization.yaml": "resources:\n  - deployment.yaml\n",
			// The object's source suppresses what the render reports. A root
			// that was not rendered is not concerned by it.
			"base/deployment.yaml":              "# dd-iac-scan disable=kubernetes-container-is-privileged\n" + plainDeployment,
			"overlays/stage/kustomization.yaml": "resources:\n  - ../../base\npatches:\n  - path: ../../shared/privileged.yaml\n",
			"shared/kustomization.yaml":         "resources:\n  - https://example.invalid/extra.yaml\n",
			"shared/privileged.yaml":            privilegedPatch,
		}, true, []model.KustomizeIdentity{{RenderRoot: "overlays/stage", ResourceID: "apps/Deployment||web"}})
		require.Equal(t, []kustomizeFinding{
			{"shared/privileged.yaml", "", 11}, {"shared/privileged.yaml", "overlays/stage", 11},
		}, got)
		require.Equal(t, []bool{false, true}, suppressionsAt(t, raw, "shared/privileged.yaml"))
	})

	t.Run("two rendered roots that share a patch each report it, under their own identity", func(t *testing.T) {
		got, _ := scanKustomize(t, map[string]string{
			"base/kustomization.yaml": "resources:\n  - deployment.yaml\n",
			"base/deployment.yaml":    plainDeployment,
			"a/kustomization.yaml":    "resources:\n  - ../base\npatches:\n  - path: ../shared/privileged.yaml\n",
			"b/kustomization.yaml":    "resources:\n  - ../base\npatches:\n  - path: ../shared/privileged.yaml\n",
			"shared/privileged.yaml":  privilegedPatch,
		}, true, []model.KustomizeIdentity{
			{RenderRoot: "a", ResourceID: "apps/Deployment||web"}, {RenderRoot: "b", ResourceID: "apps/Deployment||web"},
		})
		// Each root deploys the patch: its finding is the root's own, as the
		// findings of a base reached by two overlays are.
		require.Equal(t, []kustomizeFinding{{"shared/privileged.yaml", "a", 11}, {"shared/privileged.yaml", "b", 11}}, got)
	})

	t.Run("an inline patch of a kustomization linked to a file the scan does not list is reported there", func(t *testing.T) {
		// A file without an extension is not an inventory file, and its name
		// is not a kustomization's: the render loaded it as one.
		got, _ := scanKustomize(t, map[string]string{
			"base/kustomization.yaml": "resources:\n  - deployment.yaml\n",
			"base/deployment.yaml":    plainDeployment,
			"app/kustomization.yaml":  "symlink:settings",
			"app/settings": "resources:\n  - ../base\npatches:\n  - target: {kind: Deployment, name: web}\n" +
				"    patch: |-\n      - op: replace\n        path: /spec/template/spec/containers/0/securityContext/privileged\n        value: true\n",
		}, true, []model.KustomizeIdentity{{RenderRoot: "app", ResourceID: "apps/Deployment||web"}})
		require.Equal(t, []kustomizeFinding{{"app/settings", "app", 8}}, got)
	})

	t.Run("a patch declared by an excluded link to a file the scan does not list gives no location", func(t *testing.T) {
		files := map[string]string{
			"base/kustomization.yaml":         "resources:\n  - deployment.yaml\n",
			"base/deployment.yaml":            plainDeployment,
			"overlays/dev/kustomization.yaml": "resources:\n  - ../../base\npatches:\n  - path: fix\n",
			"overlays/dev/fix":                "symlink:../../shared/real",
			"shared/real":                     privilegedPatch,
		}
		identity := []model.KustomizeIdentity{{RenderRoot: "overlays/dev", ResourceID: "apps/Deployment||web"}}
		got, _ := scanKustomize(t, files, true, identity)
		require.Equal(t, []kustomizeFinding{{"shared/real", "overlays/dev", 11}}, got)
		// The link is out of scope, whatever its target is.
		got, _, _ = scanKustomizeTweaked(t, files, true, identity, func(p *scan.Parameters) {
			p.Config.IgnorePaths = []string{filepath.Join(p.RepoPath, "overlays", "dev", "fix")}
		})
		require.Equal(t, []kustomizeFinding{{"overlays/dev/kustomization.yaml", "overlays/dev", 2}}, got)
	})

	t.Run("a patch declared directly and through an excluded link is judged per declaration", func(t *testing.T) {
		files := map[string]string{
			"base/kustomization.yaml": "resources:\n  - web.yaml\n  - api.yaml\n",
			"base/web.yaml":           plainDeployment,
			"base/api.yaml":           strings.Replace(plainDeployment, "name: web", "name: api", 1),
			"overlays/dev/kustomization.yaml": "resources:\n  - ../../base\npatches:\n" +
				"  - path: ../../shared/privileged.yaml\n    target: {kind: Deployment, name: web}\n" +
				"  - path: fix.yaml\n    target: {kind: Deployment, name: api}\n",
			"overlays/dev/fix.yaml":  "symlink:../../shared/privileged.yaml",
			"shared/privileged.yaml": privilegedPatch,
		}
		identity := []model.KustomizeIdentity{
			{RenderRoot: "overlays/dev", ResourceID: "apps/Deployment||web"}, {RenderRoot: "overlays/dev", ResourceID: "apps/Deployment||api"},
		}
		got, _, _ := scanKustomizeTweaked(t, files, true, identity, func(p *scan.Parameters) {
			p.Config.IgnorePaths = []string{filepath.Join(p.RepoPath, "overlays", "dev", "fix.yaml")}
		})
		// The declaration through the excluded link gives no location; the
		// direct one keeps its line.
		require.Equal(t, []kustomizeFinding{
			{"overlays/dev/kustomization.yaml", "overlays/dev", 2}, {"shared/privileged.yaml", "overlays/dev", 11},
		}, got)
	})

	t.Run("an inline patch is reported when the scan path goes through a symlink", func(t *testing.T) {
		// The scan is pointed at a link to the repository, as on a system whose
		// temporary directory is one: every path the render reads is canonical,
		// and every path the report names is not.
		viaLink := func(p *scan.Parameters) {
			up := filepath.Join(t.TempDir(), "up")
			require.NoError(t, os.Symlink(filepath.Dir(p.RepoPath), up))
			repo := filepath.Join(up, filepath.Base(p.RepoPath))
			p.Path, p.RepoPath = []string{repo}, repo
		}
		got, _, _ := scanKustomizeTweaked(t, map[string]string{
			"base/kustomization.yaml": "resources:\n  - deployment.yaml\n",
			"base/deployment.yaml":    plainDeployment,
			"app/kustomization.yaml": "resources:\n  - ../base\npatches:\n  - target: {kind: Deployment, name: web}\n" +
				"    patch: |-\n      - op: replace\n        path: /spec/template/spec/containers/0/securityContext/privileged\n        value: true\n",
		}, true, []model.KustomizeIdentity{{RenderRoot: "app", ResourceID: "apps/Deployment||web"}}, viaLink)
		require.Equal(t, []kustomizeFinding{{"app/kustomization.yaml", "app", 8}}, got)
	})

	t.Run("a patch of a rendered root is not scanned as a manifest", func(t *testing.T) {
		got, _ := scanKustomize(t, map[string]string{
			"base/kustomization.yaml":           "resources:\n  - deployment.yaml\n",
			"base/deployment.yaml":              plainDeployment,
			"overlays/stage/kustomization.yaml": "resources:\n  - ../../base\npatches:\n  - path: privileged.yaml\n",
			"overlays/stage/privileged.yaml":    privilegedPatch,
		}, true, []model.KustomizeIdentity{{RenderRoot: "overlays/stage", ResourceID: "apps/Deployment||web"}})
		require.Equal(t, []kustomizeFinding{{"overlays/stage/privileged.yaml", "overlays/stage", 11}}, got)
	})

	t.Run("a failed root does not duplicate manifests it lists outside its directories", func(t *testing.T) {
		got, _ := scanKustomize(t, tree(map[string]string{
			"base/kustomization.yaml":          "resources:\n  - deployment.yaml\n  - ../shared/side.yaml\n",
			"shared/side.yaml":                 strings.Replace(privilegedDeployment, "name: web\nspec", "name: side\nspec", 1),
			"overlays/prod/kustomization.yaml": "resources:\n  - ../../base\n  - missing.yaml\n",
		}), true, []model.KustomizeIdentity{
			devIdentity,
			{RenderRoot: "overlays/dev", ResourceID: "apps/Deployment|dev|dev-side"},
		})
		// Both reach dev through its one entry.
		require.Equal(t, []kustomizeFinding{
			{"overlays/dev/kustomization.yaml", "overlays/dev", 4}, {"overlays/dev/kustomization.yaml", "overlays/dev", 4},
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
			require.Equal(t, []kustomizeFinding{{"overlays/dev/kustomization.yaml", "overlays/dev", 2}}, got)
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

	t.Run("an ignore comment on an overlay entry suppresses that overlay only", func(t *testing.T) {
		got, raw := scanKustomize(t, tree(map[string]string{
			// A line shaped like a Helm stamp does not shift the lines counted.
			"overlays/dev/kustomization.yaml": "# KICS_HELM_ID_0_0:\nnamePrefix: dev-\nnamespace: dev\nresources:\n  # dd-iac-scan ignore-line\n  - ../../base\n",
		}), true, []model.KustomizeIdentity{devIdentity, prodIdentity})
		require.Equal(t, []kustomizeFinding{
			{"overlays/dev/kustomization.yaml", "overlays/dev", 6}, {"overlays/prod/kustomization.yaml", "overlays/prod", 3},
		}, got)
		require.Equal(t, map[string]bool{"overlays/dev/kustomization.yaml": true, "overlays/prod/kustomization.yaml": false},
			suppressedByURI(t, raw))
	})

	t.Run("a root kustomization's directives outside its entries do not reach their objects", func(t *testing.T) {
		for name, root := range map[string]string{
			"document ignore-block":            "# dd-iac-scan ignore-block\nnamePrefix: app-\nresources:\n  - ../base\n",
			"ignore-block on its only key":     "# dd-iac-scan ignore-block\nresources:\n  - ../base\n",
			"document ignore-block with a BOM": "\xef\xbb\xbf# dd-iac-scan ignore-block\nresources:\n  - ../base\n",
			"document ignore-block above ---":  "# dd-iac-scan ignore-block\n---\nresources:\n  - ../base\n",
			"document ignore-block, flow":      "# dd-iac-scan ignore-block\n{resources: [../base]}\n",
			"key-level ignore-block":           "namePrefix: app-\n# dd-iac-scan ignore-block\nresources:\n  - ../base\n",
		} {
			t.Run(name, func(t *testing.T) {
				resourceID := "apps/Deployment||web"
				if strings.Contains(root, "namePrefix") {
					resourceID = "apps/Deployment||app-web"
				}
				_, raw := scanKustomize(t, map[string]string{
					"base/kustomization.yaml": "resources:\n  - deployment.yaml\n",
					"base/deployment.yaml":    privilegedDeployment,
					"app/kustomization.yaml":  root,
				}, true, []model.KustomizeIdentity{{RenderRoot: "app", ResourceID: resourceID}})
				require.Equal(t, map[string]bool{"app/kustomization.yaml": false}, suppressedByURI(t, raw))
			})
		}
	})

	t.Run("a symlinked manifest elsewhere in the root keeps its sources' exact lines", func(t *testing.T) {
		// A linked file is read and named by its own path: only a linked
		// kustomization directory makes the walk untrusted.
		ignored := strings.Replace(privilegedDeployment, "          securityContext:\n",
			"          securityContext:\n            # dd-iac-scan ignore-line\n", 1)
		got, raw := scanKustomize(t, map[string]string{
			"app/kustomization.yaml": "namePrefix: dev-\nresources:\n  - deploy.yaml\n  - link.yaml\n",
			"app/deploy.yaml":        ignored,
			"app/link.yaml":          "symlink:../shared/cm.yaml",
			"shared/cm.yaml":         "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: settings\n",
		}, true, []model.KustomizeIdentity{{RenderRoot: "app", ResourceID: "apps/Deployment||dev-web"}})
		require.Equal(t, []kustomizeFinding{{"app/deploy.yaml", "app", 13}}, got)
		require.Equal(t, map[string]bool{"app/deploy.yaml": true}, suppressedByURI(t, raw))
	})

	t.Run("the root's own generator keeps its line and ignore beside a symlinked base", func(t *testing.T) {
		// Nothing a linked base does can change where the root's own
		// generator comes from.
		got, raw := scanKustomize(t, map[string]string{
			"overlay/kustomization.yaml": "namePrefix: dev-\nresources:\n  - link\nsecretGenerator:\n" +
				"  # dd-iac-scan ignore-line\n  - name: creds\n    literals:\n      - PASSWORD=canary-e2e-literal\n",
			"overlay/link":                 "symlink:../real/base",
			"real/base/kustomization.yaml": "resources:\n  - cm.yaml\n",
			"real/base/cm.yaml":            "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: settings\n",
		}, true, []model.KustomizeIdentity{{RenderRoot: "overlay", ResourceID: "/Secret||dev-creds"}}, "k8s_secret")
		require.Equal(t, []kustomizeFinding{{"overlay/kustomization.yaml", "overlay", 6}}, got)
		require.Equal(t, map[string]bool{"overlay/kustomization.yaml": true}, suppressedByURI(t, raw))
	})

	t.Run("a root kustomization's disable directive reaches the findings reported in it", func(t *testing.T) {
		// As a caller's disable reaches the module findings reported at its
		// call: at an entry, and at the first line a render falls back to.
		disable := "# dd-iac-scan disable=kubernetes-container-is-privileged\n"
		base := map[string]string{
			"base/kustomization.yaml": "resources:\n  - deployment.yaml\n",
			"base/deployment.yaml":    privilegedDeployment,
		}
		with := func(extra map[string]string) map[string]string {
			files := map[string]string{}
			for k, v := range base {
				files[k] = v
			}
			for k, v := range extra {
				files[k] = v
			}
			return files
		}
		for _, bom := range []string{"", "\xef\xbb\xbf"} {
			_, raw := scanKustomize(t, with(map[string]string{"app/kustomization.yaml": bom + disable + "resources:\n  - ../base\n"}),
				true, []model.KustomizeIdentity{{RenderRoot: "app", ResourceID: "apps/Deployment||web"}})
			require.Equal(t, map[string]bool{"app/kustomization.yaml": true}, suppressedByURI(t, raw), "BOM %q", bom)
		}
		// Two entries reach the base, so no single one is proven: both
		// findings fall back to the first line.
		got, raw := scanKustomize(t, with(map[string]string{
			"app/kustomization.yaml": disable + "resources:\n  - ../o1\n  - ../o2\n",
			"o1/kustomization.yaml":  "namePrefix: p1-\nresources:\n  - ../base\n",
			"o2/kustomization.yaml":  "namePrefix: p2-\nresources:\n  - ../base\n",
		}), true, []model.KustomizeIdentity{
			{RenderRoot: "app", ResourceID: "apps/Deployment||p1-web"}, {RenderRoot: "app", ResourceID: "apps/Deployment||p2-web"},
		})
		require.Equal(t, []kustomizeFinding{{"app/kustomization.yaml", "app", 1}, {"app/kustomization.yaml", "app", 1}}, got)
		require.Equal(t, map[string]bool{"app/kustomization.yaml": true}, suppressedByURI(t, raw))
	})

	t.Run("an ignore comment written on a root kustomization entry suppresses its objects", func(t *testing.T) {
		for name, root := range map[string]string{
			"ignore-line on its line":         "resources:\n  - ../base # dd-iac-scan ignore-line\n",
			"ignore-line naming ignore-block": "resources:\n  # dd-iac-scan ignore-line ignore-block\n  - ../base\n",
			"under a whole-document block":    "# dd-iac-scan ignore-block\nnamePrefix: app-\nresources:\n  # dd-iac-scan ignore-line\n  - ../base\n",
		} {
			t.Run(name, func(t *testing.T) {
				resourceID := "apps/Deployment||web"
				if strings.Contains(root, "namePrefix") {
					resourceID = "apps/Deployment||app-web"
				}
				_, raw := scanKustomize(t, map[string]string{
					"base/kustomization.yaml": "resources:\n  - deployment.yaml\n",
					"base/deployment.yaml":    privilegedDeployment,
					"app/kustomization.yaml":  root,
				}, true, []model.KustomizeIdentity{{RenderRoot: "app", ResourceID: resourceID}})
				require.Equal(t, map[string]bool{"app/kustomization.yaml": true}, suppressedByURI(t, raw))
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
		require.Equal(t, []kustomizeFinding{{"overlays/dev/kustomization.yaml", "overlays/dev", 2}}, got)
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

	t.Run("helmCharts", func(t *testing.T) {
		chart := map[string]string{
			"app/charts/web/Chart.yaml":  "apiVersion: v2\nname: web\nversion: 0.1.0\n",
			"app/charts/web/values.yaml": "privileged: false\n",
			"app/charts/web/templates/deploy.yaml": "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: {{ .Release.Name }}-web\n" +
				"spec:\n  template:\n    spec:\n      containers:\n        - name: web\n          image: nginx\n" +
				"          securityContext:\n            privileged: {{ .Values.privileged }}\n",
		}
		with := func(extra map[string]string) map[string]string {
			files := map[string]string{}
			for k, v := range chart {
				files[k] = v
			}
			for k, v := range extra {
				files[k] = v
			}
			return files
		}
		unpatch := "patches:\n  - target: {kind: Deployment, name: web}\n    patch: |-\n      - op: replace\n" +
			"        path: /spec/template/spec/containers/0/securityContext/privileged\n        value: false\n"

		t.Run("a vendored chart renders with the entry's values and is reported at the entry", func(t *testing.T) {
			got, _ := scanKustomize(t, with(map[string]string{
				"app/kustomization.yaml": "namespace: prod\nresources:\n  - own.yaml\nhelmCharts:\n  - name: web\n    releaseName: rel\n" +
					"    valuesInline:\n      privileged: true\n" + unpatch,
				"app/own.yaml": privilegedDeployment,
			}), true, []model.KustomizeIdentity{{RenderRoot: "app", ResourceID: "apps/Deployment||rel-web"}})
			// The chart, whose own values are safe, is privileged as the entry
			// sets it: its object answers at the entry. The patch fixes the
			// source object next to it, which the chart's object is not.
			require.Equal(t, []kustomizeFinding{{"app/kustomization.yaml", "app", 5}}, got)
		})

		t.Run("the values of the entry can make the chart safe", func(t *testing.T) {
			// The raw scan of the chart reports its own values: the chart is
			// a chart of its own, whatever a kustomization makes of it.
			got, _ := scanKustomize(t, with(map[string]string{
				"app/charts/web/values.yaml": "privileged: true\n",
				"app/kustomization.yaml":     "helmCharts:\n  - name: web\n    valuesInline:\n      privileged: false\n",
			}), true, nil)
			require.Equal(t, []kustomizeFinding{{"app/charts/web/templates/deploy.yaml", "", 12}}, got)
		})

		t.Run("an ignore comment on the entry suppresses what the chart makes", func(t *testing.T) {
			got, raw := scanKustomize(t, with(map[string]string{
				"app/kustomization.yaml": "helmCharts:\n  # dd-iac-scan ignore-line\n  - name: web\n    valuesInline:\n      privileged: true\n",
			}), true, []model.KustomizeIdentity{{RenderRoot: "app", ResourceID: "apps/Deployment||web-web"}})
			require.Equal(t, []kustomizeFinding{{"app/kustomization.yaml", "app", 3}}, got)
			require.Equal(t, []bool{true}, suppressionsAt(t, raw, "app/kustomization.yaml"))
		})

		t.Run("every object of one entry answers at it, whatever their number", func(t *testing.T) {
			second := "---\n" + strings.Replace(chart["app/charts/web/templates/deploy.yaml"], "-web", "-worker", 1)
			got, raw := scanKustomize(t, with(map[string]string{
				"app/charts/web/templates/second.yaml": second,
				"app/kustomization.yaml":               "helmCharts:\n  # dd-iac-scan ignore-line\n  - name: web\n    releaseName: rel\n    valuesInline:\n      privileged: true\n",
			}), true, []model.KustomizeIdentity{
				{RenderRoot: "app", ResourceID: "apps/Deployment||rel-web"}, {RenderRoot: "app", ResourceID: "apps/Deployment||rel-worker"},
			})
			require.Equal(t, []kustomizeFinding{{"app/kustomization.yaml", "app", 3}, {"app/kustomization.yaml", "app", 3}}, got)
			require.Equal(t, []bool{true, true}, suppressionsAt(t, raw, "app/kustomization.yaml"))
		})

		t.Run("two releases of one chart are told apart by the release, the entry staying coarse", func(t *testing.T) {
			got, _ := scanKustomize(t, with(map[string]string{
				"app/kustomization.yaml": "helmCharts:\n  - name: web\n    releaseName: one\n    valuesInline:\n      privileged: true\n" +
					"  - name: web\n    releaseName: two\n    valuesInline:\n      privileged: true\n",
			}), true, []model.KustomizeIdentity{
				{RenderRoot: "app", ResourceID: "apps/Deployment||one-web"}, {RenderRoot: "app", ResourceID: "apps/Deployment||two-web"},
			})
			// Which of the entries made an object cannot be told from the chart's
			// name alone, so both answer at the kustomization's first line.
			require.Equal(t, []kustomizeFinding{{"app/kustomization.yaml", "app", 1}, {"app/kustomization.yaml", "app", 1}}, got)
		})

		t.Run("a chart that is not vendored leaves the root to the raw scan", func(t *testing.T) {
			got, _ := scanKustomize(t, map[string]string{
				"app/kustomization.yaml": "resources:\n  - own.yaml\nhelmCharts:\n  - name: remote\n    repo: https://example.invalid/charts\n" +
					"    version: 1.0.0\n" + unpatch,
				"app/own.yaml": privilegedDeployment,
			}, true, []model.KustomizeIdentity{})
			// Kustomize would pull the chart with helm: the scanner never does,
			// and the files stay as written.
			require.Equal(t, []kustomizeFinding{{"app/own.yaml", "", 12}}, got)
		})
	})
}

// packChart returns a packaged chart holding files.
func packChart(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, body := range files {
		require.NoError(t, tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(body))}))
		_, err := tw.Write([]byte(body))
		require.NoError(t, err)
	}
	require.NoError(t, tw.Close())
	require.NoError(t, gz.Close())
	return buf.Bytes()
}
