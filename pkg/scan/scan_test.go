package scan

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DataDog/datadog-iac-scanner/internal/scanstate"
	"github.com/DataDog/datadog-iac-scanner/internal/tracker"
	"github.com/DataDog/datadog-iac-scanner/pkg/analyzer"
	"github.com/DataDog/datadog-iac-scanner/pkg/config"
	"github.com/DataDog/datadog-iac-scanner/pkg/engine/provider"
	"github.com/DataDog/datadog-iac-scanner/pkg/engine/source"
	"github.com/DataDog/datadog-iac-scanner/pkg/featureflags"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	consolePrinter "github.com/DataDog/datadog-iac-scanner/pkg/printer"
	"github.com/DataDog/datadog-iac-scanner/pkg/resolver/kustomize"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
)

// stubQuerySource serves a fixed query slice and a trivial Rego library.
type stubQuerySource struct {
	queries []model.QueryMetadata
}

func (s *stubQuerySource) GetQueries(_ context.Context, _ *source.QueryInspectorParameters) ([]model.QueryMetadata, error) {
	return s.queries, nil
}

func (s *stubQuerySource) GetQueryLibrary(_ context.Context, platform string) (source.RegoLibraries, error) {
	return source.RegoLibraries{
		LibraryCode:      "package generic." + platform + "\n",
		LibraryInputData: "{}",
	}, nil
}

func TestKustomizeSafetyNetMetadataSerialization(t *testing.T) {
	tracker, err := tracker.NewTracker(3)
	require.NoError(t, err)
	client := &Client{ScanParams: &Parameters{}, Tracker: tracker}
	for _, tt := range []struct {
		name                 string
		tripped              bool
		duplicateDocumentIDs int
		wantIncomplete       bool
		wantSafetyNetField   bool
	}{
		{name: "tripped", tripped: true, wantSafetyNetField: true},
		{name: "not tripped", wantSafetyNetField: false},
		{name: "incomplete without trip", duplicateDocumentIDs: 1, wantIncomplete: true},
		{name: "both independent conditions", tripped: true, duplicateDocumentIDs: 1, wantIncomplete: true, wantSafetyNetField: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx, state := scanstate.WithState(context.Background())
			if tt.tripped {
				scanstate.MarkKustomizeSafetyNet(ctx)
			}
			results := withKustomizeSafetyNet(&Results{DuplicateDocumentIDs: tt.duplicateDocumentIDs}, state)
			metadata := client.generateMetadata(results, time.Unix(1, 0), time.Unix(2, 0))
			require.Equal(t, tt.wantIncomplete, metadata.Incomplete)
			require.Equal(t, tt.tripped, metadata.KustomizeSafetyNet)
			encoded, err := json.Marshal(metadata)
			require.NoError(t, err)
			var fields map[string]json.RawMessage
			require.NoError(t, json.Unmarshal(encoded, &fields))
			value, exists := fields["KustomizeSafetyNet"]
			require.Equal(t, tt.wantSafetyNetField, exists)
			if exists {
				var got bool
				require.NoError(t, json.Unmarshal(value, &got))
				require.Equal(t, tt.tripped, got)
			}
		})
	}
}

func TestKustomizeScopeAppliesGitIgnoreToSourcesOutsideWalk(t *testing.T) {
	repo, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	app := filepath.Join(repo, "app")
	require.NoError(t, os.MkdirAll(app, 0o755))
	write := func(path, content string) {
		t.Helper()
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
		require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	}
	ignored := filepath.Join(repo, "secret.yaml")
	visible := filepath.Join(repo, "visible.yaml")
	aliasTarget := filepath.Join(repo, "alias-target.yaml")
	alias := filepath.Join(app, "link.yaml")
	write(filepath.Join(repo, ".gitignore"), "secret.yaml\ngenerated/\napp/link.yaml\n")
	write(ignored, "apiVersion: v1\nkind: Secret\nmetadata: {name: ignored}\n")
	write(visible, "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: visible}\n")
	write(aliasTarget, "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: through-link}\n")
	require.NoError(t, os.Symlink(filepath.Join("..", filepath.Base(aliasTarget)), alias))
	generatedRoot := filepath.Join(repo, "generated")
	generatedKustomization := filepath.Join(generatedRoot, "kustomization.yaml")
	write(generatedKustomization, "configMapGenerator:\n- name: generated-settings\n  literals: [TOKEN=one]\n")
	write(filepath.Join(app, "kustomization.yaml"), "resources: [../secret.yaml, ../visible.yaml, ../generated, link.yaml]\n")

	analyzed, err := analyzer.Analyze(t.Context(), &analyzer.Analyzer{
		RepoPath: repo, Paths: []string{app}, Types: []string{"kubernetes"},
		GitIgnoreFileName: ".gitignore", CollectKustomizeRoots: true,
	})
	require.NoError(t, err)
	require.Equal(t, []string{filepath.ToSlash(app)}, analyzed.KustomizeRoots)
	require.NotContains(t, analyzed.ScopeExcludes, filepath.ToSlash(ignored),
		"the sibling source was not visited by the scan-root walk")
	require.NotContains(t, analyzed.Inventory, filepath.ToSlash(alias),
		"the ignored symlink is absent from the scan inventory")

	renderer := kustomize.NewRenderer(vfs.Default(), repo, 5<<20)
	defer renderer.Release()
	rendered, err := renderer.Render(t.Context(), app)
	require.NoError(t, err)
	require.Len(t, rendered.Documents, 4)
	var ignoredSource, visibleSource, generatedSource string
	var aliasDocument *model.ResolvedHelm
	for i := range rendered.Documents {
		document := &rendered.Documents[i]
		switch {
		case filepath.Clean(document.FileName) == filepath.Clean(ignored):
			ignoredSource = document.FileName
		case filepath.Clean(document.FileName) == filepath.Clean(visible):
			visibleSource = document.FileName
		case filepath.Clean(document.FileName) == filepath.Clean(generatedKustomization):
			generatedSource = document.FileName
		case filepath.Clean(document.FileName) == filepath.Clean(aliasTarget):
			aliasDocument = document
		}
	}
	require.NotEmpty(t, ignoredSource)
	require.NotEmpty(t, visibleSource)
	require.NotEmpty(t, generatedSource, "generator-origin attribution should point to the sibling Kustomization")
	require.NotNil(t, aliasDocument, "the source path should be canonicalized to its symlink target")
	require.Contains(t, aliasDocument.Kustomize.SourcePaths, alias)
	require.Contains(t, aliasDocument.Kustomize.SourcePaths, aliasTarget)

	newScope := func(disableGitIgnore bool, excludes, only []string) *provider.PathFilter {
		t.Helper()
		fsSource, err := provider.NewFileSystemSourceProvider(t.Context(), []string{app}, nil, nil)
		require.NoError(t, err)
		client := &Client{
			ScanParams: &Parameters{
				RepoPath: repo, ExcludeGitIgnore: disableGitIgnore,
				Config: config.IacConfig{OnlyPaths: only},
			},
			kustomizeRoots:    analyzed.KustomizeRoots,
			walkScopeExcludes: excludes,
		}
		require.NoError(t, client.configureKustomizeSource(fsSource, []string{app}))
		return fsSource.Kustomize().Scope
	}

	scope := newScope(false, analyzed.ScopeExcludes, nil)
	require.True(t, scope.ExcludesAny(ignoredSource), "the repository matcher must filter an ordinary rendered source outside the walk")
	require.True(t, scope.ExcludesAny(generatedSource), "the repository matcher must filter a generator origin outside the walk")
	require.False(t, scope.ExcludesAny(visibleSource), "a non-ignored sibling remains in scope")
	require.True(t, scope.ExcludesAny(aliasDocument.KnownPaths()...),
		"the lexical symlink origin stays filtered even though it was removed from inventory")

	disabled := newScope(true, nil, nil)
	require.False(t, disabled.ExcludesAny(ignoredSource), "ExcludeGitIgnore disables direct source filtering")
	require.False(t, disabled.ExcludesAny(generatedSource), "the flag also disables generator-origin filtering")
	require.False(t, disabled.ExcludesAny(aliasDocument.KnownPaths()...), "the flag disables lexical-origin gitignore filtering")

	explicit := newScope(true, []string{visible}, nil)
	require.True(t, explicit.ExcludesAny(visibleSource), "explicit excludes still apply when gitignore is disabled")
	require.False(t, explicit.ExcludesAny(ignoredSource), "gitignore is the only reason the sibling secret is excluded")
	require.False(t, explicit.ExcludesAny(generatedSource), "gitignore is the only reason the generated sibling source is excluded")

	onlyApp := newScope(false, analyzed.ScopeExcludes, []string{app})
	require.False(t, onlyApp.ExcludesAny(filepath.Join(app, "kustomization.yaml")), "only-paths keeps sources under the scanned app")
	require.True(t, onlyApp.ExcludesAny(visibleSource), "only-paths excludes sibling sources even when gitignore is active")
	require.True(t, onlyApp.ExcludesAny(ignoredSource), "only-paths still excludes the ignored sibling source")
	require.True(t, onlyApp.ExcludesAny(aliasDocument.KnownPaths()...), "only-paths still considers both symlink paths")
}

// Test_ExecuteScan runs the scan pipeline against a synthetic in-memory rule
// so the assertions are decoupled from the rule corpus.
func Test_ExecuteScan(t *testing.T) {
	const ruleID = "test-execute-scan-rule"
	rego := `package datadog

DatadogPolicy contains result if {
	input.document[i].resource.aws_s3_bucket[name]
	result := {
		"documentId": input.document[i].id,
		"resourceType": "aws_s3_bucket",
		"resourceName": name,
		"searchKey": sprintf("aws_s3_bucket[%s]", [name]),
	}
}

`
	query := model.QueryMetadata{
		Query:     ruleID,
		Content:   rego,
		InputData: "{}",
		Platform:  "terraform",
		Metadata: map[string]interface{}{
			"id":        ruleID,
			"legacyId":  ruleID,
			"queryName": "Synthetic Execute-Scan Rule",
			"severity":  "HIGH",
			"platform":  "Terraform",
			"category":  "Encryption",
		},
	}

	scanParams := Parameters{
		Path:                    []string{filepath.Join("test", "sample.tf")},
		QueriesPath:             []string{"."},
		LibrariesPath:           "assets/libraries",
		PreviewLines:            3,
		CloudProvider:           []string{"aws"},
		Platform:                []string{"Terraform"},
		ChangedDefaultQueryPath: false,
		MaxFileSizeFlag:         100,
		ScanID:                  "console",
		MaxResolverDepth:        15,
		FlagEvaluator:           featureflags.NewLocalEvaluator(),
	}

	ctx := context.Background()
	c, err := NewClient(ctx, &scanParams, &consolePrinter.Printer{})
	require.NoError(t, err)
	c.querySourceFactory = func(_ context.Context, _ []string) (source.QueriesSource, error) {
		return &stubQuerySource{queries: []model.QueryMetadata{query}}, nil
	}

	r, err := c.executeScan(ctx)
	require.NoError(t, err)
	require.NotNil(t, r)
	require.NotEmpty(t, r.Results, "expected at least one synthetic violation")

	for i, result := range r.Results {
		require.Equalf(t, model.Severity("HIGH"), model.Severity(result.Severity), "result[%d] severity", i)
		require.Equalf(t, ruleID, result.QueryID, "result[%d] query id", i)
	}
}

func TestHelmSprigKeysProduceStableDocumentIDsAndPayload(t *testing.T) {
	for field, orderingField := range map[string]string{
		"name":               "name: {{ $name }}",
		"generateName":       "generateName: {{ $name }}-",
		"sharedGenerateName": "generateName: shared-",
		"unnamed":            "namespace: default",
	} {
		t.Run(field, func(t *testing.T) {
			testHelmSprigDocumentOrder(t, orderingField)
		})
	}
}

func testHelmSprigDocumentOrder(t *testing.T, orderingField string) {
	t.Helper()
	root := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(root, "templates"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(root, "Chart.yaml"), []byte("apiVersion: v2\nname: app\nversion: 1.0.0\n"), 0o644))
	const template = `{{- $configmaps := dict "gamma" "4" "alpha" "1" "beta" "2" "delta" "3" }}
{{- range $name := keys $configmaps }}
---
apiVersion: v1
kind: ConfigMap
metadata:
  ORDERING_FIELD
data:
  value: {{ index $configmaps $name | quote }}
{{- end }}
`
	manifest := strings.Replace(template, "ORDERING_FIELD", orderingField, 1)
	require.NoError(t, os.WriteFile(filepath.Join(root, "templates", "configmaps.yaml"), []byte(manifest), 0o644))
	payloadPath := filepath.Join(t.TempDir(), "payload.json")
	var baseline []byte
	for i := range 8 {
		ctx := t.Context()
		params := &Parameters{
			Path: []string{root}, Platform: []string{"Kubernetes"}, QueriesPath: []string{"."}, LibrariesPath: "assets/libraries",
			ScanID: "stable-helm-documents", PayloadPath: payloadPath, MaxFileSizeFlag: 5, MaxResolverDepth: 15,
			PreviewLines: 3, FlagEvaluator: featureflags.NewLocalEvaluator(),
		}
		client, err := NewClient(ctx, params, &consolePrinter.Printer{})
		require.NoError(t, err)
		client.querySourceFactory = func(_ context.Context, _ []string) (source.QueriesSource, error) {
			return &stubQuerySource{}, nil
		}
		_, err = client.PerformScan(ctx)
		require.NoError(t, err)
		payload, err := os.ReadFile(payloadPath)
		require.NoError(t, err)
		if i == 0 {
			baseline = payload
		}
		require.Equal(t, baseline, payload, "render %d changed the payload or document IDs", i)
	}
	var payload struct {
		Document []struct {
			ID   string
			Data struct{ Value string }
		}
	}
	require.NoError(t, json.Unmarshal(baseline, &payload))
	var values, ids []string
	for _, document := range payload.Document {
		values = append(values, document.Data.Value)
		require.NotEmpty(t, document.ID)
		require.NotContains(t, ids, document.ID)
		ids = append(ids, document.ID)
	}
	require.Equal(t, []string{"1", "2", "3", "4"}, values)
}

func TestScanSymlinkPlaceholdersWithoutGitMetadata(t *testing.T) {
	// Exercise the same aliased root as macOS's /var -> /private/var.
	alias := filepath.Join(t.TempDir(), "alias")
	require.NoError(t, os.Symlink(t.TempDir(), alias))
	repo := filepath.Join(alias, "repo")
	require.NoError(t, os.Mkdir(repo, 0o755))
	for path, content := range map[string]string{
		"shared.tf":          `variable "acl" { default = "public-read" }`,
		"stack/variables.tf": "../shared.tf",
		"stack/missing.tf":   "./unavailable.tf",
		"stack/comment.tf":   "//variables.tf",
		"stack/main.tf": `module "linked" {
  source = "../alias"
  acl = var.acl
}
module "missing" { source = "../unavailable" }`,
		"alias":       "./actual",
		"unavailable": "./gone",
		"actual/main.tf": `variable "acl" {}
resource "aws_s3_bucket" "this" { acl = var.acl }`,
	} {
		full := filepath.Join(repo, filepath.FromSlash(path))
		require.NoError(t, os.MkdirAll(filepath.Dir(full), 0o755))
		require.NoError(t, os.WriteFile(full, []byte(content), 0o644))
	}
	query := model.QueryMetadata{
		Query: "placeholder-rule", InputData: "{}", Platform: "terraform",
		Content: `package datadog
DatadogPolicy contains result if {
  some name, i
  bucket := input.document[i].resource.aws_s3_bucket[name]
  bucket.acl == "public-read"
  result := {
    "documentId": input.document[i].id,
    "resourceType": "aws_s3_bucket",
    "resourceName": name,
    "searchKey": sprintf("aws_s3_bucket[%s].acl", [name]),
  }
}`,
		Metadata: map[string]interface{}{
			"id": "placeholder-rule", "legacyId": "placeholder-rule", "queryName": "Placeholder test",
			"severity": "HIGH", "platform": "Terraform", "category": "Encryption",
			"descriptionUrl": "https://example.com/rule", "descriptionText": "Test rule",
			"descriptionID": "placeholder-test", "cwe": "284",
		},
		Aggregation: 1,
	}
	params := Parameters{
		RepoPath: repo, Path: []string{repo}, QueriesPath: []string{"."},
		Platform: []string{"Terraform"}, CloudProvider: []string{"aws"},
		MaxFileSizeFlag: 5, ScanID: "placeholder-test", MaxResolverDepth: 15,
		PreviewLines:  3,
		FlagEvaluator: featureflags.NewLocalEvaluator(),
	}
	var logs bytes.Buffer
	log := zerolog.New(zerolog.SyncWriter(&logs)).Level(zerolog.DebugLevel)
	ctx := log.WithContext(t.Context())
	client, err := NewClient(ctx, &params, &consolePrinter.Printer{})
	require.NoError(t, err)
	client.querySourceFactory = func(context.Context, []string) (source.QueriesSource, error) {
		return &stubQuerySource{queries: []model.QueryMetadata{query}}, nil
	}
	result, err := client.Scan(ctx)
	require.NoError(t, err)
	require.NotNil(t, result)
	require.Len(t, result.Results, 1, logs.String())
	require.Equal(t, filepath.ToSlash(filepath.Join(repo, "actual", "main.tf")), filepath.ToSlash(result.Results[0].FileName))
	require.NotNil(t, result.Results[0].ModuleAttribution)
	require.Equal(t, "stack/main.tf", result.Results[0].ModuleAttribution.CallSite.Filename)
	require.NotContains(t, logs.String(), `"level":"error"`)
}

func TestScanPlaceholderUsesTargetSourceAtLogicalPath(t *testing.T) {
	for _, tt := range []struct {
		name, header string
		suppressed   bool
	}{
		{"source", "# Shared configuration", false},
		{"file directive", "# dd-iac-scan disable=remote-module-vpc-rule", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			content := tt.header + `

resource "aws_vpc" "this" {
  cidr_block = "10.0.0.0/16"
}
`
			config := filepath.Join(root, "stack", "main.tf")
			require.NoError(t, os.Mkdir(filepath.Dir(config), 0o755))
			require.NoError(t, os.WriteFile(filepath.Join(root, "shared.hcl"), []byte(content), 0o644))
			require.NoError(t, os.WriteFile(config, []byte("../shared.hcl"), 0o644))

			params := remoteModuleScanParams(root)
			params.LineInfoPayload = true
			results := executeRemoteModuleScan(t, params)
			require.Len(t, results.Results, 1)
			finding := results.Results[0]
			require.Equal(t, filepath.ToSlash(config), filepath.ToSlash(finding.FileName))
			require.Equal(t, 3, finding.Line)
			require.Equal(t, tt.suppressed, finding.IsSuppressed)
			require.NotNil(t, finding.VulnLines)
			require.Contains(t, *finding.VulnLines, model.CodeLine{Position: 3, Line: `resource "aws_vpc" "this" {`})
			require.Len(t, results.Files, 1)
			require.Equal(t, content, results.Files[0].OriginalData)
		})
	}
}

func Test_CreateQueryFilter(t *testing.T) {
	tests := []struct {
		name           string
		scanParams     Parameters
		expectedOutput source.QueryInspectorParameters
	}{
		{
			name: "test empty filter",
			scanParams: Parameters{
				Config:          config.IacConfig{},
				InputData:       "",
				BillOfMaterials: false,
			},
			expectedOutput: source.QueryInspectorParameters{
				ExcludeQueries: source.QueryFilter{},
				IncludeQueries: source.QueryFilter{},
				InputDataPath:  "",
				BomQueries:     false,
			},
		},
		{
			name: "test query filter with some fields and BoM",
			scanParams: Parameters{
				Config: config.IacConfig{
					IgnoreRules:      []string{"c065b98e-1515-4991-9dca-b602bd6a2fbb"},
					IgnoreSeverities: []string{"info"},
					OnlyCategories:   []string{"Accessibility"},
				},
				InputData:       "",
				BillOfMaterials: true,
			},
			expectedOutput: source.QueryInspectorParameters{
				ExcludeQueries: source.QueryFilter{
					ByIDs:        []string{"c065b98e-1515-4991-9dca-b602bd6a2fbb"},
					BySeverities: []string{"info"},
				},
				IncludeQueries: source.QueryFilter{
					ByCategories: []string{"Accessibility"},
				},
				InputDataPath: "",
				BomQueries:    true,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := &Client{}
			c.ScanParams = &tt.scanParams

			v := c.createQueryFilter()

			require.Equal(t, tt.expectedOutput, *v)
		})
	}
}
