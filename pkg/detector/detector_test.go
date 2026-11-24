/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package detector

import (
	"context"
	"fmt"
	"github.com/stretchr/testify/require"
	"reflect"
	"strings"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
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
	root := first.source.documents[0]
	_, err = second.DetectPath(ctx, b, model.SourcePath{{Key: "second"}})
	require.NoError(t, err)
	for range 3 {
		_, err = first.DetectPath(ctx, a, path)
		require.NoError(t, err)
		require.Same(t, root, first.source.documents[0])
	}
	require.Nil(t, parent.source.documents, "legacy detector must not acquire a source tree")
	// Each context keeps only its current source; returning to another snapshot
	// can reparse without affecting other concurrent decode contexts.
	_, err = first.DetectPath(ctx, b, model.SourcePath{{Key: "second"}})
	require.NoError(t, err)
	require.NotSame(t, root, first.source.documents[0])
	previous := first.source.documents[0]
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	_, err = first.DetectPath(canceled, a, path)
	require.ErrorIs(t, err, context.Canceled)
	require.Same(t, previous, first.source.documents[0], "cancellation must not replace the cached source")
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
			require.Len(t, d.source.mappings, 1)
		}
	}
	root := d.source.documents[0]
	cached := d.source.mappings[root]
	require.Len(t, cached.members, 128)
	_, err := d.DetectPath(ctx, file, model.SourcePath{{Key: "property_0"}})
	require.NoError(t, err)
	require.Same(t, cached, d.source.mappings[root], "all property lookups reuse one index of borrowed source nodes")
}

func TestKustomizeDetectLine(t *testing.T) {
	detector := NewDetectLine(3)
	base := "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  template:\n    spec:\n      containers:\n        - name: web\n          securityContext:\n            privileged: true\n"
	file := &model.FileMetadata{
		FilePath: "base/deployment.yaml", OriginalData: base, Kind: model.KindKUSTOMIZE,
		Kustomize: &model.KustomizeAttribution{Kind: "Deployment", SourceName: "web", RenderedName: "dev-web",
			RenderedNamespace: "dev"},
	}
	got := detector.DetectLine(context.Background(), file,
		"metadata.name={{dev-web}}.spec.template.spec.containers.name={{web}}.securityContext.privileged")
	if got.Line != 1 || !got.SkipInlineSuppression || got.LineWithVulnerability != "" || len(got.FileSource) != 0 {
		t.Errorf("legacy finding fallback: %+v", got)
	}

	kust := "configMapGenerator:\n  - name: settings\n    literals:\n      - SECRET=canary\n"
	gen := &model.FileMetadata{
		FilePath: "overlays/prod/kustomization.yaml", OriginalData: kust, Kind: model.KindKUSTOMIZE,
		Kustomize: &model.KustomizeAttribution{Kind: "ConfigMap", RenderedName: "settings-abc",
			Generator: &model.KustomizeGenerator{Kind: "ConfigMapGenerator", Name: "settings"}},
	}
	got = detector.DetectLine(context.Background(), gen, "metadata.name={{settings-abc}}.data.SECRET")
	if got.Line != 2 || got.LineWithVulnerability != "  - name: settings" || len(*got.VulnLines) != 1 {
		t.Errorf("generator line: %+v", got)
	}

	// A same-named property elsewhere in the kustomization is not generator
	// provenance. Report only the matching generator entry line.
	kust = "metadata:\n  name: settings\nresources:\n  - name: settings\nconfigMapGenerator:\n  - name: other\n    literals:\n      - TOKEN=other-secret\n  - name: settings\n    literals:\n      - TOKEN=generator-secret\n"
	gen.OriginalData = kust
	gen.LinesOriginalData = nil
	got = detector.DetectLine(context.Background(), gen, "data.TOKEN")
	if got.Line != 9 || got.LineWithVulnerability != "  - name: settings" || strings.Contains(got.LineWithVulnerability, "secret") {
		t.Errorf("generator section attribution: %+v", got)
	}

	for _, source := range []string{
		"configMapGenerator:\n  - {name: settings, literals: [TOKEN=inline-secret]}\n",
	} {
		gen.OriginalData = source
		gen.LinesOriginalData = nil
		got = detector.DetectLine(context.Background(), gen, "data.TOKEN")
		if got.LineWithVulnerability != "" || got.ResourceSource != "" || len(got.FileSource) != 1 || got.FileSource[0] != "" {
			t.Errorf("unsafe generator entry exposed source text for %q: %+v", source, got)
		}
	}
	gen.OriginalData = "configMapGenerator:\n  - literals:\n      - TOKEN=multiline-secret\n    name: settings\n"
	gen.LinesOriginalData = nil
	got = detector.DetectLine(context.Background(), gen, "data.TOKEN")
	if got.Line != 4 || got.LineWithVulnerability != "    name: settings" || strings.Contains(got.LineWithVulnerability, "secret") {
		t.Errorf("multiline generator name attribution: %+v", got)
	}

	gen.OriginalData = "metadata:\n  name: settings\nresources:\n  - name: settings\n"
	gen.LinesOriginalData = nil
	got = detector.DetectLine(context.Background(), gen, "data.TOKEN")
	if got.LineWithVulnerability != "" || len(*got.VulnLines) != 1 || (*got.VulnLines)[0].Line != "" {
		t.Errorf("unproven generator attribution exposed source text: %+v", got)
	}

	// Legacy findings do not infer a source location from a rendered name.
	renamed := &model.FileMetadata{
		FilePath: file.FilePath, OriginalData: strings.Replace(base, "privileged: true", "privileged: false", 1) +
			"        - name: dev-web\n          securityContext:\n            privileged: true\n",
		Kind: model.KindKUSTOMIZE, Kustomize: file.Kustomize,
	}
	got = detector.DetectLine(context.Background(), renamed,
		"metadata.name={{dev-web}}.spec.template.spec.containers.name={{dev-web}}.securityContext.privileged")
	if got.Line != 1 || !got.SkipInlineSuppression || got.LineWithVulnerability != "" {
		t.Errorf("legacy finding used an unproven anchor: %+v", got)
	}

	// An entry written on one line is not found: no source text is shown.
	flow := &model.FileMetadata{
		FilePath: gen.FilePath, Kind: model.KindKUSTOMIZE, Kustomize: gen.Kustomize,
		OriginalData: `{"configMapGenerator":[{"name":"settings","literals":["SECRET=canary"]}]}`,
	}
	got = detector.DetectLine(context.Background(), flow, "metadata.name={{settings-abc}}.data.SECRET")
	if strings.Contains(fmt.Sprintf("%+v", got), "canary") {
		t.Errorf("generator literal leaked: %+v", got)
	}
}

func TestKustomizeLegacyFindingUsesSourceFreeFallback(t *testing.T) {
	detector := NewDetectLine(1)
	cases := []struct {
		name, source, key string
		index             int
	}{
		{name: "ordinary", source: "apiVersion: v1\nkind: Pod\nmetadata:\n  name: pod\n", key: "metadata.name={{pod}}.spec.hostNetwork", index: 0},
		{name: "indexed", source: "apiVersion: v1\nkind: Pod\nspec:\n  containers:\n    - name: a\n    - name: b\n", key: "spec.containers.1.securityContext.privileged", index: 0},
		{name: "flow document", source: "--- {apiVersion: v1, kind: Pod, metadata: {name: pod}}\n", key: "metadata.name={{pod}}.spec.hostNetwork", index: 0},
		{name: "malformed source", source: "kind: Pod\nmetadata: [unterminated\n", key: "metadata.name={{pod}}.spec.hostNetwork", index: 0},
		{name: "unknown source index", source: "apiVersion: v1\nkind: Pod\nmetadata:\n  name: pod\n", key: "metadata.name={{pod}}.spec.hostNetwork", index: -1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			file := &model.FileMetadata{FilePath: "pod.yaml", OriginalData: tc.source,
				Kind: model.KindKUSTOMIZE, SourceDocumentIndex: tc.index,
				Kustomize: &model.KustomizeAttribution{Kind: "Pod", SourceName: "pod", RenderedName: "prod-pod"}}
			got := detector.DetectLine(context.Background(), file, tc.key)
			if got.Line != 1 || !got.SkipInlineSuppression || got.LineWithVulnerability != "" || len(got.FileSource) != 0 {
				t.Errorf("legacy finding fallback: %+v", got)
			}
		})
	}
}
