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
	"github.com/DataDog/datadog-iac-scanner/pkg/config"
	"github.com/DataDog/datadog-iac-scanner/pkg/engine/source"
	"github.com/DataDog/datadog-iac-scanner/pkg/featureflags"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	consolePrinter "github.com/DataDog/datadog-iac-scanner/pkg/printer"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
)

// stubQuerySource serves a fixed query slice and a trivial Rego library.
type stubQuerySource struct {
	queries       []model.QueryMetadata
	libraries     map[string]source.RegoLibraries
	libraryErrors map[string]error
}

func (s *stubQuerySource) GetQueries(_ context.Context, _ *source.QueryInspectorParameters) ([]model.QueryMetadata, error) {
	return s.queries, nil
}

func (s *stubQuerySource) GetQueryLibrary(_ context.Context, platform string) (source.RegoLibraries, error) {
	if err := s.libraryErrors[platform]; err != nil {
		return source.RegoLibraries{}, err
	}
	if lib, ok := s.libraries[platform]; ok {
		return lib, nil
	}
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
		Platform:        []string{"Terraform"},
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
				Config:    config.IacConfig{},
				InputData: "",
			},
			expectedOutput: source.QueryInspectorParameters{
				ExcludeQueries: source.QueryFilter{},
				IncludeQueries: source.QueryFilter{},
				InputDataPath:  "",
			},
		},
		{
			name: "test query filter with some fields",
			scanParams: Parameters{
				Config: config.IacConfig{
					IgnoreRules:      []string{"c065b98e-1515-4991-9dca-b602bd6a2fbb"},
					IgnoreSeverities: []string{"info"},
					OnlyCategories:   []string{"Accessibility"},
				},
				InputData: "",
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

func TestKustomizeSettings(t *testing.T) {
	c := &Client{
		kustomizeRoots:              []string{"/repo/a"},
		kustomizeDeployedCandidates: []string{"/repo/argo.yaml"},
	}
	c.ScanParams = &Parameters{}
	c.ScanParams.RepoPath = "/repo"
	c.ScanParams.MaxFileSizeFlag = 2
	c.ScanParams.SCIInfo = model.SCIInfo{RepositoryCommitInfo: model.RepositoryCommitInfo{
		RepositoryUrl: "https://github.com/acme/repo",
	}}

	got, err := c.kustomizeSettings([]string{"/other"})
	require.NoError(t, err)
	require.Equal(t, []string{"/repo/a"}, got.Roots)
	require.Equal(t, "/repo", got.RepoPath, "the repository path wins over the scanned path")
	require.Equal(t, int64(2<<20), got.MaxFileBytes)
	require.Equal(t, []string{"/repo/argo.yaml"}, got.DeployedCandidates)
	require.Equal(t, "https://github.com/acme/repo", got.RepoURL)

	c.ScanParams.RepoPath = ""
	got, err = c.kustomizeSettings([]string{"/other"})
	require.NoError(t, err)
	require.Equal(t, "/other", got.RepoPath, "without a repository path the first scanned path stands in")

	c.ScanParams.MaxFileSizeFlag = 0
	got, err = c.kustomizeSettings(nil)
	require.NoError(t, err)
	require.Zero(t, got.MaxFileBytes, "zero means the same here as in the analyzer")
}
