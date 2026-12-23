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
		// Non-CI CR handling is a known limitation preserved by this CI-only fix.
		{"current non-CI limitation", withCR, platforms.Kubernetes, 2}, {"return to CI mode", withCR, platforms.CICD, 1},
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
	require.Empty(t, d.source.originalSource, "the cache retains only the active source snapshot")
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
				cached = d.source.documents[i]
			}
			require.Same(t, cached, d.source.documents[i], "repeated lookup reuses the parsed tree")
		}
	}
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
	if got.Line != 11 || got.SkipInlineSuppression || !strings.Contains((*got.VulnLines)[len(*got.VulnLines)-1].Line+got.LineWithVulnerability, "privileged") {
		t.Errorf("a search key locates the field in the source it was rendered from: %+v", got)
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

// TestKustomizeSearchKeyLocation: a finding raised with a search key is located
// where the source file says it, searching only the document the object was
// rendered from, under the names written there. A field a transformer could have
// written, or one the source does not hold, is reported at the start of the
// object's document, without source text or inline suppression.
func TestKustomizeSearchKeyLocation(t *testing.T) {
	source := strings.Join([]string{
		"apiVersion: v1", "kind: ConfigMap", "metadata:", "  name: first", // 1-4
		"---",                                                                 // 5
		"apiVersion: apps/v1", "kind: Deployment", "metadata:", "  name: web", // 6-9
		"spec:", "  template:", "    spec:", "      containers:", // 10-13
		"        - name: web", "          securityContext:", "            privileged: true", // 14-16
		"          image: nginx",                                                // 17
		"---",                                                                   // 18
		"apiVersion: apps/v1", "kind: Deployment", "metadata:", "  name: other", // 19-22
		"spec:", "  template:", "    spec:", "      containers:", // 23-26
		"        - name: web", "          securityContext:", "            privileged: false", // 27-29
		"",
	}, "\n")
	privileged := "metadata.name={{dev-web}}.spec.template.spec.containers.name={{web}}.securityContext.privileged"
	image := "metadata.name={{dev-web}}.spec.template.spec.containers.name={{web}}.image"
	for name, tc := range map[string]struct {
		key        string
		index      int
		writers    model.KustomizeWriters
		sourceName string
		want       int
		exact      bool
	}{
		"unwritten field of the second document":               {privileged, 1, model.KustomizeWriters{}, "web", 16, true},
		"a field no transformer here can write":                {privileged, 1, model.KustomizeWriters{Images: true, Replicas: true}, "web", 16, true},
		"a field a patch could have written":                   {privileged, 1, model.KustomizeWriters{Any: true}, "web", 6, false},
		"the image under an images transformer":                {image, 1, model.KustomizeWriters{Images: true}, "web", 6, false},
		"a field absent from the source, as a scan reports it": {"metadata.name={{dev-web}}.spec.hostNetwork", 1, model.KustomizeWriters{}, "web", 10, true},
		"a field absent from the source, patched":              {"metadata.name={{dev-web}}.spec.hostNetwork", 1, model.KustomizeWriters{Any: true}, "web", 6, false},
		"the same key in the third document":                   {strings.ReplaceAll(privileged, "dev-web", "dev-other"), 2, model.KustomizeWriters{}, "other", 29, true},
		"another document's field is never borrowed":           {"metadata.name={{dev-first}}.spec.template.spec.containers.name={{web}}.securityContext.privileged", 0, model.KustomizeWriters{}, "first", 1, false},
		"object not mapped to a source document":               {privileged, -1, model.KustomizeWriters{}, "web", 1, false},
		"a name under a name transformer":                      {"metadata.name={{dev-web}}", 1, model.KustomizeWriters{Names: true}, "web", 6, false},
	} {
		t.Run(name, func(t *testing.T) {
			file := &model.FileMetadata{FilePath: "base/all.yaml", OriginalData: source, Kind: model.KindKUSTOMIZE,
				SourceDocumentIndex: tc.index, Kustomize: &model.KustomizeAttribution{Kind: "Deployment", SourceName: tc.sourceName,
					RenderedName: "dev-" + tc.sourceName, Writers: tc.writers}}
			got := NewDetectLine(3).DetectLine(context.Background(), file, tc.key)
			require.Equal(t, tc.want, got.Line)
			require.Equal(t, "base/all.yaml", got.ResolvedFile)
			if tc.exact {
				require.False(t, got.SkipInlineSuppression, "an exact line honors an ignore comment on it")
				require.NotEmpty(t, *got.VulnLines, "the source excerpt is shown")
				return
			}
			require.True(t, got.SkipInlineSuppression, "a document-level location has no line to ignore")
			require.Empty(t, got.LineWithVulnerability, "no excerpt is shown for a location that is not the field")
		})
	}
}

// TestSearchKeySteps: a search key reads as the path patches are matched
// against, its wrapped keys restored and a last selector naming its field.
func TestSearchKeySteps(t *testing.T) {
	key := func(k string) model.KustomizePatchStep { return model.KustomizePatchStep{Key: k} }
	for searchKey, want := range map[string][]model.KustomizePatchStep{
		"metadata.name={{web}}.data.{{app.conf}}":   {key("data"), key("app.conf")},
		"metadata.name={{web}}.spec.replicas={{3}}": {key("spec"), key("replicas")},
		"metadata.name={{web}}.spec.containers.name={{web}}.image": {key("spec"), key("containers"),
			{Kind: model.PatchName, Key: "web"}, key("image")},
		"metadata.name={{web}}.spec.ports.port={{80}}.protocol": {key("spec"), key("ports"), {Kind: model.PatchAnyElement, Key: "port"}, key("protocol")},
		"metadata.name={{web}}.spec.items.{{example.com/role}}={{primary}}.protocol": {key("spec"), key("items"), {Kind: model.PatchAnyElement, Key: "example.com/role"}, key("protocol")},
		"metadata.name={{web}}.spec.containers[1].image":        {key("spec"), key("containers"), {Kind: model.PatchIndex, Index: 1}, key("image")},
	} {
		require.Equal(t, want, searchKeySteps(searchKey), searchKey)
	}
}

// TestKustomizePatchedLastNameSelector: a key ending in a name selector points
// at the name of the element it picks under a list of the source, which a
// write elsewhere in that element leaves alone, and at the field it names under
// a mapping, which a patch may set.
func TestKustomizePatchedLastNameSelector(t *testing.T) {
	const source = "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  template:\n    spec:\n" +
		"      containers:\n        - name: web\n          image: nginx\n      serviceAccountName: web\n" +
		"---\napiVersion: rbac.authorization.k8s.io/v1\nkind: RoleBinding\nmetadata:\n  name: binding\nroleRef:\n  name: admin\n"
	patch := []string{"apiVersion: rbac.authorization.k8s.io/v1", "kind: RoleBinding", "metadata:", "  name: binding",
		"roleRef:", "  # dd-iac-scan ignore-line", "  name: admin"}
	key := func(k string) model.KustomizePatchStep { return model.KustomizePatchStep{Key: k} }
	web := model.KustomizePatchStep{Kind: model.PatchElement, Index: 0, Key: "web"}
	for name, tc := range map[string]struct {
		kind, object, searchKey string
		index                   int
		node                    model.KustomizePatchNode
		file                    string
		line                    int
	}{
		"a container's name, beside an image an images entry writes": {"Deployment", "web",
			"metadata.name={{web}}.spec.template.spec.containers.name={{web}}", 0,
			model.KustomizePatchNode{Path: []model.KustomizePatchStep{key("spec"), key("template"), key("spec"), key("containers"), web, key("image")},
				Kind: model.PatchSet, Group: 1, File: "/abs/fix.yaml", Line: 1}, "base/all.yaml", 9},
		"a role reference's name a patch sets": {"RoleBinding", "binding",
			"metadata.name={{binding}}.roleRef.name={{admin}}", 1,
			model.KustomizePatchNode{Path: []model.KustomizePatchStep{key("roleRef"), key("name")},
				Kind: model.PatchSet, Group: 1, File: "/abs/fix.yaml", Line: 7}, "overlays/dev/fix.yaml", 7},
	} {
		t.Run(name, func(t *testing.T) {
			file := &model.FileMetadata{FilePath: "base/all.yaml", OriginalData: source, Kind: model.KindKUSTOMIZE, SourceDocumentIndex: tc.index,
				Kustomize: &model.KustomizeAttribution{Kind: tc.kind, SourceName: tc.object, RenderedName: tc.object,
					Patches: &model.KustomizePatches{Nodes: []model.KustomizePatchNode{tc.node}, Sources: map[string]*model.KustomizePatchSource{
						"/abs/fix.yaml": {Lines: patch, Path: "overlays/dev/fix.yaml", Comments: &model.FileComments{IgnoreLines: []int{7}}}}}}}
			got := NewDetectLine(3).DetectLine(context.Background(), file, tc.searchKey)
			require.Equal(t, tc.file, got.ResolvedFile)
			require.Equal(t, tc.line, got.Line)
			require.False(t, got.SkipInlineSuppression, "an exact line honors an ignore comment on it")
		})
	}
}

// TestKustomizePatchedLocation: a field one patch sets is detected on the
// patch's line, in its file, under its comments; one a patch merges into is
// the source's when the source holds it, else the patch's; a field no patch
// touches keeps the source's line, and an uncertain one the object's start.
func TestKustomizePatchedLocation(t *testing.T) {
	base := "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  template:\n    spec:\n" +
		"      containers:\n        - name: web\n          image: nginx\n          securityContext:\n            privileged: false\n"
	patch := []string{"apiVersion: apps/v1", "kind: Deployment", "metadata:", "  name: web", "spec:", "  template:", "    spec:",
		"      containers:", "        - name: web", "          securityContext:", "            privileged: true",
		"          resources:", "            limits: {cpu: 1}"}
	key := func(k string) model.KustomizePatchStep { return model.KustomizePatchStep{Key: k} }
	web := model.KustomizePatchStep{Kind: model.PatchElement, Index: 0, Key: "web"}
	at := func(steps ...model.KustomizePatchStep) []model.KustomizePatchStep {
		return append([]model.KustomizePatchStep{key("spec"), key("template"), key("spec"), key("containers")}, steps...)
	}
	comments := &model.FileComments{IgnoreLines: []int{11}}
	patched := func(path string, overlay bool) *model.KustomizePatches {
		node := func(p []model.KustomizePatchStep, kind model.KustomizePatchNodeKind, line int) model.KustomizePatchNode {
			return model.KustomizePatchNode{Path: p, Kind: kind, Group: 1, File: "/abs/fix.yaml", Line: line, Overlay: overlay}
		}
		return &model.KustomizePatches{
			Nodes: []model.KustomizePatchNode{
				node(at(), model.PatchMerge, 8), node(at(web), model.PatchMerge, 9),
				node(at(web, key("securityContext")), model.PatchMerge, 10),
				node(at(web, key("securityContext"), key("privileged")), model.PatchSet, 11),
				node(at(web, key("resources")), model.PatchMerge, 12),
				node(at(web, key("resources"), key("limits")), model.PatchSet, 13),
			},
			Sources: map[string]*model.KustomizePatchSource{"/abs/fix.yaml": {Lines: patch, Path: path, Comments: comments}},
		}
	}
	file := func(p *model.KustomizePatches) *model.FileMetadata {
		return &model.FileMetadata{FilePath: "base/deploy.yaml", OriginalData: base, Kind: model.KindKUSTOMIZE,
			Kustomize: &model.KustomizeAttribution{Kind: "Deployment", SourceName: "web", RenderedName: "web", Patches: p}}
	}
	container := "metadata.name={{web}}.spec.template.spec.containers.name={{web}}."
	indexed := func(fields ...string) model.SourcePath {
		path := model.SourcePath{{Key: "spec"}, {Key: "template"}, {Key: "spec"}, {Key: "containers"}, {Index: 0, IsIndex: true}}
		for _, f := range fields {
			path = append(path, model.PathSegment{Key: f})
		}
		return path
	}
	for name, tc := range map[string]struct {
		patches *model.KustomizePatches
		key     string
		path    model.SourcePath
		file    string
		line    int
		overlay bool
	}{
		"a field the root's patch sets":      {patched("overlays/dev/fix.yaml", true), "securityContext.privileged", indexed("securityContext", "privileged"), "overlays/dev/fix.yaml", 11, true},
		"a field a base's patch sets":        {patched("base/fix.yaml", false), "securityContext.privileged", indexed("securityContext", "privileged"), "base/fix.yaml", 11, false},
		"a patch out of the scan's scope":    {patched("", true), "securityContext.privileged", indexed("securityContext", "privileged"), "base/deploy.yaml", 1, false},
		"a field no patch touches":           {patched("overlays/dev/fix.yaml", true), "image", indexed("image"), "base/deploy.yaml", 10, false},
		"a mapping the source holds":         {patched("overlays/dev/fix.yaml", true), "securityContext", indexed("securityContext"), "base/deploy.yaml", 11, false},
		"a mapping only the patch holds":     {patched("overlays/dev/fix.yaml", true), "resources", indexed("resources"), "overlays/dev/fix.yaml", 12, true},
		"an object without followed patches": {nil, "securityContext.privileged", indexed("securityContext", "privileged"), "base/deploy.yaml", 12, false},
	} {
		t.Run(name, func(t *testing.T) {
			check := func(got model.VulnerabilityLines) {
				t.Helper()
				require.Equal(t, tc.file, got.ResolvedFile)
				require.Equal(t, tc.line, got.Line)
				require.Equal(t, tc.overlay, got.KustomizeOverlayPatch)
				if tc.file == "base/deploy.yaml" {
					require.Nil(t, got.ReportedComments)
					return
				}
				require.Same(t, comments, got.ReportedComments, "the patch file's comments govern the finding")
				require.Equal(t, patch[tc.line-1], got.LineWithVulnerability)
				require.False(t, got.SkipInlineSuppression)
			}
			check(NewDetectLine(3).DetectLine(context.Background(), file(tc.patches), container+tc.key))
			got, err := NewDetectLine(3).DetectPath(context.Background(), file(tc.patches), tc.path)
			require.NoError(t, err)
			check(got)
		})
	}
	t.Run("a line in an inline patch whose comments were not read", func(t *testing.T) {
		p := patched("overlays/dev/kustomization.yaml", true)
		src := p.Sources["/abs/fix.yaml"]
		src.Embedded = []model.KustomizePatchText{{Offset: 7, Text: "a\nb\nc\nd", Unread: true}}
		got := NewDetectLine(3).DetectLine(context.Background(), file(p), container+"securityContext.privileged")
		require.Equal(t, "base/deploy.yaml", got.ResolvedFile)
		require.Equal(t, 1, got.Line, "no exact line without the comments that may suppress it")
		src.Embedded[0].Offset = 11
		got = NewDetectLine(3).DetectLine(context.Background(), file(p), container+"securityContext.privileged")
		require.Equal(t, 11, got.Line, "a line before the patch text is its holder's")
	})
	t.Run("a field a deletion may reach", func(t *testing.T) {
		p := patched("overlays/dev/fix.yaml", true)
		p.Nodes = append(p.Nodes, model.KustomizePatchNode{Path: at(web), Kind: model.PatchOpaque, Group: 2, File: "/abs/fix.yaml"})
		got := NewDetectLine(3).DetectLine(context.Background(), file(p), container+"image")
		require.Equal(t, 1, got.Line)
		require.True(t, got.SkipInlineSuppression)
		got, err := NewDetectLine(3).DetectPath(context.Background(), file(p), indexed("image"))
		require.NoError(t, err)
		require.Equal(t, 1, got.Line, "the object's start, not the source's line a deletion may have removed")
		require.True(t, got.SkipInlineSuppression)
	})
}

// TestKustomizeSearchKeyOnlyClaimsWhatItMatched: the line of a search key is
// claimed only for the field the key names. An element picked by index is
// resolved in the source document, never by the first element a text search
// finds; a selector the source does not hold, such as a namespace only the
// render has, or an index it does not reach, is reported at the object.
func TestKustomizeSearchKeyOnlyClaimsWhatItMatched(t *testing.T) {
	source := strings.Join([]string{
		"apiVersion: v1", "kind: Pod", "metadata:", "  name: pod", // 1-4
		"spec:", "  containers:", // 5-6
		"    # dd-iac-scan ignore-line",                                            // 7
		"    - name: first", "      securityContext:", "        privileged: false", // 8-10
		"    - name: second", "      securityContext:", "        privileged: true", // 11-13
		"",
	}, "\n")
	pod := "metadata.name={{dev-pod}}."
	for name, tc := range map[string]struct {
		key       string
		namespace [2]string // rendered, source
		writers   model.KustomizeWriters
		want      int // the line of the field; zero when it is reported at the object
	}{
		"an indexed element is the one the index names": {pod + "spec.containers.1.securityContext.privileged", [2]string{}, model.KustomizeWriters{}, 13},
		"a bracket index names the same element":        {pod + "spec.containers[1].securityContext.privileged", [2]string{}, model.KustomizeWriters{}, 13},
		"the first element by index":                    {pod + "spec.containers.0.securityContext.privileged", [2]string{}, model.KustomizeWriters{}, 10},
		"an index the source does not reach":            {pod + "spec.containers.5.securityContext.privileged", [2]string{}, model.KustomizeWriters{}, 0},
		"an index with a selector is not resolved by position": {pod + "spec.containers.name={{second}}.ports.0.containerPort",
			[2]string{}, model.KustomizeWriters{}, 0},
		"a namespace only the render has is not searched": {pod + "metadata.namespace={{dev}}.spec.containers.name={{second}}.securityContext.privileged",
			[2]string{"dev", ""}, model.KustomizeWriters{Namespaces: true}, 13},
		"a namespace the source names but does not hold": {pod + "metadata.namespace={{dev}}.spec.containers.name={{second}}.securityContext.privileged",
			[2]string{"dev", "prod"}, model.KustomizeWriters{Namespaces: true}, 0},
		"an element the source does not hold":       {pod + "spec.containers.name={{third}}.securityContext.privileged", [2]string{}, model.KustomizeWriters{}, 0},
		"a name reference under a name transformer": {pod + "spec.serviceAccountName", [2]string{}, model.KustomizeWriters{Names: true}, 0},
	} {
		t.Run(name, func(t *testing.T) {
			file := &model.FileMetadata{FilePath: "pod.yaml", OriginalData: source, Kind: model.KindKUSTOMIZE,
				SourceDocumentIndex: 0, Kustomize: &model.KustomizeAttribution{Kind: "Pod", SourceName: "pod", RenderedName: "dev-pod",
					RenderedNamespace: tc.namespace[0], SourceNamespace: tc.namespace[1], Writers: tc.writers}}
			got := NewDetectLine(3).DetectLine(context.Background(), file, tc.key)
			if tc.want > 0 {
				require.Equal(t, tc.want, got.Line)
				require.False(t, got.SkipInlineSuppression, "an exact line honors an ignore comment on it")
				return
			}
			require.Equal(t, 1, got.Line, "reported at the start of the object's document")
			require.True(t, got.SkipInlineSuppression, "a document-level location has no line to ignore")
			require.Empty(t, got.LineWithVulnerability)
		})
	}
}

// TestKustomizeSearchKeyFallsBackToTheFile: when the source document cannot be
// identified, the finding is on the file, without source text or suppression.
func TestKustomizeSearchKeyFallsBackToTheFile(t *testing.T) {
	cases := []struct {
		name, source string
		index        int
	}{
		{name: "malformed source", source: "kind: Pod\nmetadata: [unterminated\n", index: 0},
		{name: "unknown source index", source: "apiVersion: v1\nkind: Pod\nmetadata:\n  name: pod\n", index: -1},
		{name: "index past the documents", source: "apiVersion: v1\nkind: Pod\nmetadata:\n  name: pod\n", index: 3},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			file := &model.FileMetadata{FilePath: "pod.yaml", OriginalData: tc.source,
				Kind: model.KindKUSTOMIZE, SourceDocumentIndex: tc.index,
				Kustomize: &model.KustomizeAttribution{Kind: "Pod", SourceName: "pod", RenderedName: "prod-pod"}}
			got := NewDetectLine(1).DetectLine(context.Background(), file, "metadata.name={{pod}}.spec.hostNetwork")
			require.Equal(t, 1, got.Line)
			require.True(t, got.SkipInlineSuppression)
			require.Empty(t, got.LineWithVulnerability)
			require.Empty(t, got.FileSource)
		})
	}
}

// TestKustomizeExactPathOnlyWithoutWriters: a written path is exact only
// when no patch or transformer above the document could have written the field.
func TestKustomizeExactPathOnlyWithoutWriters(t *testing.T) {
	source := "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  template:\n    spec:\n      containers:\n" +
		"        - name: c\n          securityContext:\n            privileged: false\n"
	path := model.SourcePath{{Key: "spec"}, {Key: "template"}, {Key: "spec"}, {Key: "containers"},
		{Index: 0, IsIndex: true}, {Key: "securityContext"}, {Key: "privileged"}}
	run := func(writers model.KustomizeWriters) model.VulnerabilityLines {
		t.Helper()
		file := &model.FileMetadata{FilePath: "deploy.yaml", OriginalData: source, Kind: model.KindKUSTOMIZE,
			SourceDocumentIndex: 0, Kustomize: &model.KustomizeAttribution{Kind: "Deployment", Writers: writers}}
		got, err := NewDetectLine(1).DetectPath(context.Background(), file, path)
		require.NoError(t, err)
		return got
	}

	exact := run(model.KustomizeWriters{})
	require.Equal(t, 11, exact.Line, "nothing can have changed the field: report where it is written")
	require.Contains(t, exact.LineWithVulnerability, "privileged: false")
	require.False(t, exact.SkipInlineSuppression)

	for name, writers := range map[string]model.KustomizeWriters{
		"patch or json6902 patch": {Any: true},
	} {
		patched := run(writers)
		require.Equal(t, 1, patched.Line, name)
		require.Empty(t, patched.LineWithVulnerability, "%s: a patched field has no trustworthy source excerpt", name)
		require.True(t, patched.SkipInlineSuppression, name)
	}
	unrelated := run(model.KustomizeWriters{Images: true, Replicas: true})
	require.Equal(t, 11, unrelated.Line, "an images or replicas transformer cannot write privileged")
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

func TestSearchKeyFields(t *testing.T) {
	key := func(k string) model.PathSegment { return model.PathSegment{Key: k} }
	for searchKey, want := range map[string]model.SourcePath{
		"metadata.name={{web}}.spec.volumes.name={{v}}.image.reference": {key("spec"), key("volumes"), key("image"), key("reference")},
		"metadata.name={{web}}.metadata.namespace={{ns}}.spec.volumes.name={{v}}.image.reference": {
			key("spec"), key("volumes"), key("image"), key("reference"),
		},
		// A key that ends in the object's name points at the name.
		"metadata.name={{web}}": {key("metadata"), key("name")},
	} {
		require.Equal(t, want, searchKeyFields(searchKey), searchKey)
	}
}
