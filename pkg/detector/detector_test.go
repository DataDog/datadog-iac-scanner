/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package detector

import (
	"context"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/platforms"
	"github.com/DataDog/datadog-iac-scanner/pkg/utils"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

type mockkindDetectLine struct {
}

type mockDefaultDetector struct {
}

func (m mockkindDetectLine) DetectLine(ctx context.Context, file *model.FileMetadata, searchKey string, outputLines int) model.VulnerabilityLines {
	return model.VulnerabilityLines{
		Line: 1,
	}
}

func (m mockDefaultDetector) DetectLine(ctx context.Context, file *model.FileMetadata, searchKey string, outputLines int) model.VulnerabilityLines {
	return model.VulnerabilityLines{
		Line: 5,
	}
}

func TestDetector_SetupLogs(t *testing.T) {
	det := initDetector()
	type args struct {
		log zerolog.Logger
	}
	tests := []struct {
		name string
		args args
	}{
		{
			name: "test_setup_logs",
			args: args{
				log: log.With().
					Str("scanID", "Test").
					Str("fileName", "Test_file_name").
					Str("queryName", "Test_Query_name").
					Logger(),
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			det.SetupLogs(&tt.args.log)
			got := det.logWithFields
			if !reflect.DeepEqual(*got, tt.args.log) {
				t.Errorf("SetupLogs() = %v, want = %v", got, tt.args.log)
			}
		})
	}
}

func TestDetector_DetectLine(t *testing.T) {
	ctx := context.Background()
	var mock mockkindDetectLine
	var defaultmock mockDefaultDetector
	det := initDetector().Add(mock, model.KindCOMMON)
	det.defaultDetector = defaultmock

	type args struct {
		file      *model.FileMetadata
		searchKey string
	}
	tests := []struct {
		name string
		args args
		want model.VulnerabilityLines
	}{
		{
			name: "test_kind_detect_line",
			args: args{
				file: &model.FileMetadata{
					Kind: model.KindCOMMON,
				},
				searchKey: "",
			},
			want: model.VulnerabilityLines{
				Line: 1,
			},
		},
		{
			name: "test_default_detect_line",
			args: args{
				file: &model.FileMetadata{
					Kind: model.KindTerraform,
				},
				searchKey: "",
			},
			want: model.VulnerabilityLines{
				Line: 5,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := det.DetectLine(ctx, tt.args.file, tt.args.searchKey)
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("DetectLine() = %v, want = %v", got, tt.want)
			}
		})
	}
}

var OriginalData0 = `resource "aws_s3_bucket" "b" {
	bucket = "my-tf-test-bucket"
	acl    = "authenticated-read"
	}`

func initDetector() *DetectLine {
	return NewDetectLine(3)
}

func TestStructuredSourceContexts(t *testing.T) {
	ctx := context.Background()
	parent := NewDetectLine(2)
	first, second := parent.ForkSourceResolver(), parent.ForkSourceResolver()
	file := func(content string) *model.FileMetadata {
		lines := strings.Split(content, "\n")
		return &model.FileMetadata{Kind: model.KindYAML, LinesOriginalData: &lines}
	}
	a, b := file("first:\n  value: true\n"), file("second: false\n")
	path := model.SourcePath{{Key: "first"}, {Key: "value"}}
	got, err := first.DetectPath(ctx, a, path)
	require.NoError(t, err)
	require.Equal(t, 2, got.Line)
	root := first.source.cur.yaml[0]
	_, err = second.DetectPath(ctx, b, model.SourcePath{{Key: "second"}})
	require.NoError(t, err)
	for range 3 {
		_, err = first.DetectPath(ctx, a, path)
		require.NoError(t, err)
		require.Same(t, root, first.source.cur.yaml[0])
	}
	require.Nil(t, parent.source.cur.yaml, "legacy detector must not acquire a source tree")
	// Each context keeps only its current source; returning to another snapshot
	// can reparse without affecting other concurrent decode contexts.
	_, err = first.DetectPath(ctx, b, model.SourcePath{{Key: "second"}})
	require.NoError(t, err)
	require.NotSame(t, root, first.source.cur.yaml[0])
	previous := first.source.cur.yaml[0]
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	_, err = first.DetectPath(canceled, a, path)
	require.ErrorIs(t, err, context.Canceled)
	require.Same(t, previous, first.source.cur.yaml[0], "cancellation must not replace the cached source")
	for _, kind := range []model.FileKind{model.KindYAML, model.KindJSON} {
		before := first.source.cur
		_, err = first.DetectPath(ctx, &model.FileMetadata{Kind: kind, OriginalData: "["}, nil)
		require.Error(t, err)
		require.Equal(t, before, first.source.cur, "a failed decode must preserve the complete current snapshot")
		got, err = first.DetectPath(ctx, b, model.SourcePath{{Key: "second"}})
		require.NoError(t, err)
		require.Equal(t, 1, got.Line)
		require.Same(t, previous, first.source.cur.yaml[0])
	}
}

func TestStructuredSourceMappingIndex(t *testing.T) {
	ctx := context.Background()
	var source strings.Builder
	for index := range 128 {
		fmt.Fprintf(&source, "property_%d: %d\n", index, index)
	}
	lines := strings.Split(source.String(), "\n")
	file := &model.FileMetadata{Kind: model.KindYAML, LinesOriginalData: &lines}
	d := NewDetectLine(2)
	for index := range 128 {
		got, err := d.DetectPath(ctx, file, model.SourcePath{{Key: fmt.Sprintf("property_%d", index)}})
		require.NoError(t, err)
		require.Equal(t, index+1, got.Line)
		if index == 0 {
			require.Len(t, d.source.cur.mappings, 1)
		}
	}
	root := d.source.cur.yaml[0]
	cached := d.source.cur.mappings[root]
	require.Len(t, cached.members, 128)
	_, err := d.DetectPath(ctx, file, model.SourcePath{{Key: "property_0"}})
	require.NoError(t, err)
	require.Same(t, cached, d.source.cur.mappings[root], "all property lookups reuse one index of borrowed source nodes")
}

func TestCISourceSnapshotCacheIdentity(t *testing.T) {
	const withCR = "# comment\rhidden: true\nvisible: true\n"
	const withoutCR = "# commenthidden: true\nvisible: true\n"
	require.Equal(t, *utils.SplitLines(withCR), *utils.SplitLines(withoutCR), "display equality cannot establish source identity")
	d := NewDetectLine(1)
	for _, tc := range []struct {
		name, source, platform string
		want                   int
	}{
		{"initial CI", withCR, platforms.CICD, 1}, {"same CI bytes", withCR, platforms.CICD, 1},
		{"different original bytes", withoutCR, platforms.CICD, 2}, {"return to original bytes", withCR, platforms.CICD, 1},
		// Both modes resolve the same original source snapshot.
		{"non-CI original source", withCR, platforms.Kubernetes, 1}, {"return to CI mode", withCR, platforms.CICD, 1},
	} {
		var raw yaml.Node
		require.NoError(t, yaml.Unmarshal([]byte(tc.source), &raw))
		f := &model.FileMetadata{Kind: model.KindYAML, FilePath: "same.yml", Platform: tc.platform, OriginalData: tc.source, YAMLSourceLine: raw.Content[0].Line}
		f.SetLazyLines()
		got, err := d.DetectPath(t.Context(), f, model.SourcePath{})
		require.NoError(t, err)
		require.Equalf(t, tc.want, got.Line, "step %s", tc.name)
	}
	// Switching source kind must not retain a stale YAML snapshot.
	jsonFile := &model.FileMetadata{Kind: model.KindJSON, OriginalData: "{\"visible\":true}\n"}
	got, err := d.DetectPath(t.Context(), jsonFile, model.SourcePath{{Key: "visible"}})
	require.NoError(t, err)
	require.Equal(t, 1, got.Line)
	require.Empty(t, d.source.cur.yaml, "the cache retains only the active source snapshot")
	require.Empty(t, d.source.cur.byLine)
	require.Empty(t, d.source.cur.textLines)
	require.Empty(t, d.source.cur.mappings)
	require.Empty(t, d.source.cur.key.source)
	jsonRoot := d.source.cur.json[0]
	_, err = d.DetectPath(t.Context(), jsonFile, model.SourcePath{{Key: "visible"}})
	require.NoError(t, err)
	require.Same(t, jsonRoot, d.source.cur.json[0], "repeated JSON lookups reuse the active snapshot")
	// Display-only CI callers cannot prove the original source coordinates.
	lines := *utils.SplitLines(withoutCR)
	for _, platform := range []string{platforms.CICD, platforms.Kubernetes} {
		file := &model.FileMetadata{Kind: model.KindYAML, Platform: platform, LinesOriginalData: &lines, YAMLSourceLine: 2}
		got, err = d.DetectPath(t.Context(), file, model.SourcePath{{Key: "visible"}})
		if platform == platforms.CICD {
			require.ErrorContains(t, err, "original CI source unavailable")
		} else {
			require.NoError(t, err)
			require.Equal(t, 2, got.Line)
		}
	}
	require.Empty(t, d.source.cur.json, "returning to YAML releases the JSON tree")
}

func TestCISourceSnapshotDocumentsAndCacheReuse(t *testing.T) {
	const source = "# header\rfirst: true\n---\nsecond: true\n"
	d := NewDetectLine(1)
	decoder := yaml.NewDecoder(strings.NewReader(source))
	for i, want := range []int{1, 3} {
		var raw yaml.Node
		require.NoError(t, decoder.Decode(&raw))
		f := &model.FileMetadata{Kind: model.KindYAML, Platform: platforms.CICD, FilePath: "same.yml", OriginalData: source, SourceDocumentIndex: i, YAMLSourceLine: raw.Content[0].Line}
		f.SetLazyLines()
		f.SetLineInfoLoader(func(context.Context, *model.FileMetadata) (map[string]interface{}, error) {
			return map[string]interface{}{}, nil
		})
		f.SetReleaseOriginalDataAfterLineInfo(true)
		require.NoError(t, f.EnsureLineInfoDocument(t.Context()))
		var cached *yaml.Node
		for range 2 {
			got, err := d.DetectPath(t.Context(), f.ShallowCopy(), model.SourcePath{})
			require.NoError(t, err)
			require.Equal(t, want, got.Line)
			if cached == nil {
				cached = d.source.cur.yaml[i]
			}
			require.Same(t, cached, d.source.cur.yaml[i], "repeated lookup reuses the parsed tree")
		}
	}
}

// TestDecodeWrittenYAMLIndexesLikeTheParser keeps the written-source document
// list aligned with the parser's document index: empty mappings and scalars
// have no index, empty sequences keep one.
func TestDecodeWrittenYAMLIndexesLikeTheParser(t *testing.T) {
	source := "{}\n---\na: 1\n---\n[]\n---\nplain\n---\nb: 2\n---\n{}\n"
	nodes, err := decodeWrittenYAML(context.Background(), source, true)
	require.NoError(t, err)
	var lines []int
	for _, n := range nodes {
		lines = append(lines, n.Line)
	}
	require.Equal(t, []int{3, 5, 9}, lines)

	nodes, err = decodeWrittenYAML(context.Background(), "{}\n---\na: 1\n", false)
	require.NoError(t, err)
	require.Len(t, nodes, 2, "an empty mapping keeps its index when line info is eager")

	// Only the documents of a rendered Kustomize source drop an empty mapping: a
	// file another platform merges, such as a Compose file with an override,
	// keeps the index its parser gives it.
	source = "{}\n---\nservices: {}\n"
	for kind, want := range map[model.FileKind]int{model.KindYAML: 2, model.KindKUSTOMIZE: 1} {
		lines := strings.Split(source, "\n")
		file := &model.FileMetadata{Kind: kind, OriginalData: source, LinesOriginalData: &lines}
		file.SetLazyLines()
		var cache sourceDocumentCache
		documents, err := cache.load(context.Background(), file)
		require.NoError(t, err)
		require.Len(t, documents, want, "documents of a %s source", kind)
	}
}
