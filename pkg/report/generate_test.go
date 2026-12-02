/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package report

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/test"
	"github.com/stretchr/testify/require"
)

func TestGenerateReport(t *testing.T) {
	type args struct {
		path     string
		filename string
		body     interface{}
		formats  []string
	}
	tests := []struct {
		name    string
		args    args
		wantErr bool
		remove  []string
	}{
		{
			name: "test_generate_report",
			args: args{
				path:     ".",
				filename: "result",
				body:     "",
				formats:  []string{"json"},
			},
			wantErr: false,
			remove:  []string{"result.json"},
		},
		{
			name: "test_generate_report_html_error",
			args: args{
				path:     ".",
				filename: "result",
				body:     "",
				formats:  []string{"html"},
			},
			wantErr: true,
			remove:  []string{"result.html"},
		},
		{
			name: "test_generate_report_sarif",
			args: args{
				path:     ".",
				filename: "result",
				body:     "",
				formats:  []string{"sarif"},
			},
			wantErr: false,
			remove:  []string{"result.sarif"},
		},
		{
			name: "test_generate_report_glsast",
			args: args{
				path:     ".",
				filename: "result",
				body:     "",
				formats:  []string{"glsast"},
			},
			wantErr: false,
			remove:  []string{"gl-sast-result.json"},
		},
	}

	ctx := context.Background()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := GenerateReport(ctx, tt.args.path, tt.args.filename, tt.args.body, tt.args.formats, &model.SCIInfo{})
			if (err != nil) != tt.wantErr {
				t.Errorf("GenerateReport() = %v, wantErr = %v", err, tt.wantErr)
			}
			for _, file := range tt.remove {
				err := os.Remove(filepath.Join(tt.args.path, file))
				require.NoError(t, err)
			}
		})
	}
}

// TestGenerateReport_SimpleJSON covers registry wiring for the simple-json format.
func TestGenerateReport_SimpleJSON(t *testing.T) {
	tmpDir := t.TempDir()
	ctx := context.Background()

	require.NoError(t, GenerateReport(ctx, tmpDir, "result", test.SummaryMock, []string{"simple-json"}, &model.SCIInfo{}))

	raw, err := os.ReadFile(filepath.Join(tmpDir, "result.simple.json"))
	require.NoError(t, err)

	var findings []map[string]interface{}
	require.NoError(t, json.Unmarshal(raw, &findings))
	require.NotEmpty(t, findings)

	for i, f := range findings {
		require.Contains(t, f, "queryID", "finding %d missing queryID", i)
		require.Contains(t, f, "queryName", "finding %d missing queryName", i)
		require.Contains(t, f, "severity", "finding %d missing severity", i)
		require.Contains(t, f, "fileName", "finding %d missing fileName", i)
		require.Contains(t, f, "line", "finding %d missing line", i)
		require.Contains(t, f, "fingerPrint", "finding %d missing fingerPrint", i)
	}
}

// TestGenerateReport_SimpleJSON_FiltersSuppressed ensures suppressed findings
// are excluded from simple-json output (same filtering as other non-SARIF formats).
func TestGenerateReport_SimpleJSON_FiltersSuppressed(t *testing.T) {
	tmpDir := t.TempDir()
	ctx := context.Background()

	loc := model.ResourceLocation{
		Start: model.ResourceLine{Line: 1, Col: 1},
		End:   model.ResourceLine{Line: 1, Col: 1},
	}
	summary := &model.Summary{
		Queries: model.QueryResultSlice{
			{
				QueryID:   "active-rule",
				QueryName: "active-rule",
				Severity:  model.SeverityHigh,
				Files: []model.VulnerableFile{
					{FileName: "active.tf", Line: 10, ResourceLocation: loc},
				},
			},
			{
				QueryID:   "suppressed-rule",
				QueryName: "suppressed-rule",
				Severity:  model.SeverityHigh,
				Files: []model.VulnerableFile{
					{
						FileName:                 "suppressed.tf",
						Line:                     20,
						ResourceLocation:         loc,
						IsSuppressed:             true,
						SuppressionKind:          model.SuppressionKindInSource,
						SuppressionJustification: model.SuppressionJustificationIgnoreComment,
					},
				},
			},
		},
	}

	require.NoError(t, GenerateReport(ctx, tmpDir, "result", summary, []string{"simple-json"}, &model.SCIInfo{}))

	raw, err := os.ReadFile(filepath.Join(tmpDir, "result.simple.json"))
	require.NoError(t, err)

	var findings []map[string]interface{}
	require.NoError(t, json.Unmarshal(raw, &findings))

	require.Len(t, findings, 1, "only the non-suppressed finding should appear")
	require.Equal(t, "active-rule", findings[0]["queryID"])
	require.Equal(t, "active.tf", findings[0]["fileName"])

	// Caller's summary must not be mutated
	require.Len(t, summary.Queries, 2)
	require.True(t, summary.Queries[1].Files[0].IsSuppressed)
}

// TestGenerateReport_SimpleJSON_Filenames verifies that PrintSimpleJSONReport
// produces the correct output filename for a variety of input filename shapes.
func TestGenerateReport_SimpleJSON_Filenames(t *testing.T) {
	ctx := context.Background()

	cases := []struct {
		inputFilename    string
		expectedFilename string
	}{
		{"result", "result.simple.json"},
		{"result.v2", "result.v2.simple.json"},
		{"result.simple.json", "result.simple.json"},
		{"result.sarif", "result.sarif.simple.json"},
	}

	for _, tc := range cases {
		t.Run(tc.inputFilename, func(t *testing.T) {
			dir := t.TempDir()
			require.NoError(t, GenerateReport(ctx, dir, tc.inputFilename, test.SummaryMock, []string{"simple-json"}, &model.SCIInfo{}))
			require.FileExists(t, filepath.Join(dir, tc.expectedFilename))
		})
	}
}

// TestGenerateReport_SimpleJSON_MultiFormat verifies that requesting both sarif
// and simple-json in a single GenerateReport call produces both output files.
func TestGenerateReport_SimpleJSON_MultiFormat(t *testing.T) {
	dir := t.TempDir()
	ctx := context.Background()

	require.NoError(t, GenerateReport(ctx, dir, "result", test.SummaryMock, []string{"sarif", "simple-json"}, &model.SCIInfo{}))

	require.FileExists(t, filepath.Join(dir, "result.sarif"))
	require.FileExists(t, filepath.Join(dir, "result.simple.json"))

	sarifBytes, err := os.ReadFile(filepath.Join(dir, "result.sarif"))
	require.NoError(t, err)
	require.True(t, json.Valid(sarifBytes), "result.sarif is not valid JSON")

	simpleBytes, err := os.ReadFile(filepath.Join(dir, "result.simple.json"))
	require.NoError(t, err)
	var findings []map[string]interface{}
	require.NoError(t, json.Unmarshal(simpleBytes, &findings))
	require.NotEmpty(t, findings)
}

// TestGenerateReport_FiltersSuppressedForNonSarif ensures that
// suppressed VulnerableFile entries do not leak into non-SARIF report formats
// (json, csv, gitlab_sast, etc.), while SARIF still receives them so it can
// emit the `suppressions[]` array expected by the downstream pipeline.
func TestGenerateReport_FiltersSuppressedForNonSarif(t *testing.T) {
	tmpDir := t.TempDir()

	loc := model.ResourceLocation{
		Start: model.ResourceLine{Line: 1, Col: 1},
		End:   model.ResourceLine{Line: 1, Col: 1},
	}
	summary := &model.Summary{
		Queries: model.QueryResultSlice{
			{
				QueryID:   "active-rule",
				QueryName: "active-rule",
				Severity:  model.SeverityMedium,
				Files: []model.VulnerableFile{
					{FileName: "active.tf", Line: 10, ResourceLocation: loc},
				},
			},
			{
				QueryID:   "suppressed-rule",
				QueryName: "suppressed-rule",
				Severity:  model.SeverityHigh,
				Files: []model.VulnerableFile{
					{
						FileName:                 "suppressed.tf",
						Line:                     20,
						ResourceLocation:         loc,
						IsSuppressed:             true,
						SuppressionKind:          model.SuppressionKindInSource,
						SuppressionJustification: model.SuppressionJustificationIgnoreComment,
					},
				},
			},
		},
	}

	ctx := context.Background()
	require.NoError(t, GenerateReport(ctx, tmpDir, "result", summary, []string{"json", "sarif"}, &model.SCIInfo{}))

	jsonBytes, err := os.ReadFile(filepath.Join(tmpDir, "result.json"))
	require.NoError(t, err)

	var parsed model.Summary
	require.NoError(t, json.Unmarshal(jsonBytes, &parsed))

	for _, q := range parsed.Queries {
		require.NotEqual(t, "suppressed-rule", q.QueryID,
			"non-SARIF reports must not contain suppressed rules; got query: %+v", q)
		for _, f := range q.Files {
			require.False(t, f.IsSuppressed,
				"non-SARIF reports must not contain suppressed files; got file: %+v", f)
		}
	}

	sarifBytes, err := os.ReadFile(filepath.Join(tmpDir, "result.sarif"))
	require.NoError(t, err)
	require.Contains(t, string(sarifBytes), "suppressions",
		"SARIF must still emit the suppressions array for ignored findings")
	require.Contains(t, strings.ToLower(string(sarifBytes)), "suppressed-rule",
		"SARIF must still include the suppressed rule's result")

	require.Len(t, summary.Queries, 2)
	require.Len(t, summary.Queries[1].Files, 1)
	require.True(t, summary.Queries[1].Files[0].IsSuppressed)
}
