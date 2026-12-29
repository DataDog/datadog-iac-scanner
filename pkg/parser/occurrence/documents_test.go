/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package occurrence

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/platforms"

	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	jsonparser "github.com/DataDog/datadog-iac-scanner/pkg/parser/json"
	parseryaml "github.com/DataDog/datadog-iac-scanner/pkg/parser/yaml"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/yaml/cicd"
	yamlparser "github.com/DataDog/datadog-iac-scanner/pkg/parser/yaml/default"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
	"github.com/stretchr/testify/require"
)

func TestYAMLDocumentLines(t *testing.T) {
	content := `# leading comment
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
---
---
# an empty document above
apiVersion: v1
kind: ConfigMap
data:
  script: |
    echo one
    echo two

...
---
apiVersion: v1
kind: Service
metadata:
  name: web
`
	require.Equal(t, []lineRange{{2, 5}, {9, 14}, {18, 21}}, parseYAMLFile(content, false).ranges)
	require.Empty(t, parseYAMLFile("# only a comment\n", false).ranges)
	require.Equal(t, []lineRange{{3, 3}, {7, 7}, {9, 9}},
		parseYAMLFile("{}\n---\nfirst: {}\n---\n{}\n---\n[]\n---\nlast: {}\n", false).ranges,
		"runtime lazy parsing drops empty mappings but retains empty sequences")

	require.Equal(t, []lineRange{{1, 1}}, parseYAMLFile("a: b\n---\nc: [\n", false).ranges, "documents before a syntax error are kept, as the parser keeps them")
	require.Equal(t, []lineRange{{1, 1}, {5, 5}}, parseYAMLFile("a: 1\n---\njust a string\n---\nb: 2\n", false).ranges,
		"a scalar document is skipped, as the parser skips it")
	for _, tt := range []struct {
		platform, first, second, name1, name2 string
	}{
		{platforms.Kubernetes, "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: first}\n", "apiVersion: v1\nkind: Service\nmetadata: {name: second}\n", "first", "second"},
		{platforms.DockerCompose, "services: {first: {image: nginx}}\n", "services: {second: {image: nginx}}\n", "first", "second"},
		{platforms.CloudFormation, "Resources: {First: {Type: AWS::S3::Bucket}}\n", "Resources: {Second: {Type: AWS::SQS::Queue}}\n", "First", "Second"},
		{platforms.CICD, "on: push\njobs: {first: {runs-on: ubuntu-latest}}\n", "on: push\njobs: {second: {runs-on: ubuntu-latest}}\n", "first", "second"},
	} {
		t.Run(tt.platform, func(t *testing.T) {
			source := "{}\n---\n" + tt.first + "---\n{}\n---\n[]\n---\n" + tt.second
			_, docs, _, _, err := (&yamlparser.Parser{}).Parse(model.WithLazyLineInfo(context.Background()), []byte(source), "inventory.yml", 0)
			require.NoError(t, err)
			require.Len(t, docs, 3, "empty sequences remain in the runtime document list")
			var files model.FileMetadatas
			for _, doc := range docs {
				files = append(files, &model.FileMetadata{ID: "doc", FilePath: "inventory.yml", OriginalData: source, Platform: tt.platform, Document: doc})
			}
			rows := collectDocumentResources(files)
			require.Len(t, rows, 2)
			require.Equal(t, tt.name1, rows[0].ResourceName)
			require.Equal(t, tt.name2, rows[1].ResourceName)
			require.Equal(t, 0, rows[0].DocumentIndex)
			require.Equal(t, 2, rows[1].DocumentIndex)
			secondStart := strings.Count("{}\n---\n"+tt.first+"---\n{}\n---\n[]\n---\n", "\n") + 1
			offset := 0
			if tt.platform == platforms.CICD {
				offset = 1 // jobs follow the workflow's on key
			}
			require.Equal(t, lineRange{3 + offset, 2 + strings.Count(tt.first, "\n")},
				lineRange{rows[0].Source.Start.Line, rows[0].Source.End.Line})
			require.Equal(t, lineRange{secondStart + offset, secondStart + strings.Count(tt.second, "\n") - 1},
				lineRange{rows[1].Source.Start.Line, rows[1].Source.End.Line})
		})
	}
}

func TestSplitChartPath(t *testing.T) {
	for path, want := range map[string]string{
		"/repo/charts/api/templates/deployment.yaml":     "/repo/charts/api",
		"/repo/charts/api/charts/redis/templates/s.yaml": "/repo/charts/api/charts/redis", // a subchart's template belongs to the subchart
		"/repo/charts/api/crds/crd.yaml":                 "/repo/charts/api",
		"templates/deployment.yaml":                      ".", // a chart at the root of relative paths
		"crds/crd.yaml":                                  ".",
	} {
		dir, ok := splitChartPath(path)
		require.True(t, ok, path)
		require.Equal(t, want, dir, path)
	}
	_, ok := splitChartPath("/repo/k8s/web.yaml")
	require.False(t, ok)
}

func TestDocumentResourcesInterleavedFiles(t *testing.T) {
	a := "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: a0\n---\napiVersion: v1\nkind: Secret\nmetadata:\n  name: a1\n"
	b := "apiVersion: v1\nkind: Service\nmetadata:\n  name: b0\n---\n\napiVersion: v1\nkind: Pod\nmetadata:\n  name: b1\n"
	doc := func(path, content, id, kind, name string) *model.FileMetadata {
		return &model.FileMetadata{ID: id, FilePath: path, OriginalData: content, Platform: platforms.Kubernetes,
			Document: model.Document{"apiVersion": "v1", "kind": kind, "metadata": map[string]interface{}{"name": name}}}
	}
	// Concurrent parsers store the documents of two files mixed.
	files := model.FileMetadatas{
		doc("a.yaml", a, "a0", "ConfigMap", "a0"),
		doc("b.yaml", b, "b0", "Service", "b0"),
		nil,
		doc("a.yaml", a, "a1", "Secret", "a1"),
		doc("b.yaml", b, "b1", "Pod", "b1"),
	}
	lines := make(map[string]lineRange)
	for _, r := range collectDocumentResources(files) {
		require.Equal(t, r.DocumentID, r.ResourceName)
		lines[r.DocumentID] = lineRange{r.Source.Start.Line, r.Source.End.Line}
	}
	require.Equal(t, map[string]lineRange{
		"a0": {1, 4}, "a1": {6, 9},
		"b0": {1, 4}, "b1": {7, 10},
	}, lines, "each document gets its own lines")
}

// A raw template of an unrendered chart is listed under its resolved name, as
// its findings are; the row's path keeps the name as written. A plain manifest
// with literal braces is left alone.
func TestKubernetesNamesOfUnrenderedHelmTemplates(t *testing.T) {
	const written = "{{ .Release.Name }}-{{ .Values.env }}"
	source := "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: " + written + "\n"
	doc := func(chart *model.UnrenderedChart) *model.FileMetadata {
		return &model.FileMetadata{ID: "d", FilePath: "cm.yaml", OriginalData: source, Platform: platforms.Kubernetes,
			UnrenderedHelm: chart,
			Document:       model.Document{"apiVersion": "v1", "kind": "ConfigMap", "metadata": map[string]interface{}{"name": written}}}
	}
	rows := collectDocumentResources(model.FileMetadatas{doc(&model.UnrenderedChart{Chart: "web", Release: "web"})})
	require.Len(t, rows, 1)
	require.Equal(t, "web-<.Values.env>", rows[0].ResourceName)
	require.Contains(t, rows[0].ResourcePath, written)

	rows = collectDocumentResources(model.FileMetadatas{doc(nil)})
	require.Len(t, rows, 1)
	require.Equal(t, written, rows[0].ResourceName)
}

func TestKeyedOccurrencePaths(t *testing.T) {
	compose := "services:\n  web:\n    image: nginx\n  web.api:\n    image: api\n"
	stack := "Resources:\n  Queue:\n    Type: AWS::SQS::Queue\n"
	files := model.FileMetadatas{
		{ID: "compose", FilePath: "compose.yaml", OriginalData: compose, Platform: platforms.DockerCompose,
			Document: model.Document{"services": map[string]interface{}{
				"web": map[string]interface{}{"image": "nginx"}, "web.api": map[string]interface{}{"image": "api"}}}},
		{ID: "stack", FilePath: "stack.yaml", OriginalData: stack, Platform: platforms.CloudFormation,
			Document: model.Document{"Resources": map[string]interface{}{
				"Queue": map[string]interface{}{"Type": "AWS::SQS::Queue"}}}},
	}
	paths := make(map[string]model.SourcePath)
	for _, r := range collectDocumentResources(files) {
		paths[r.ResourcePath] = r.StructuralPath
	}
	require.Equal(t, map[string]model.SourcePath{
		"services.web":     {{Key: "services"}, {Key: "web"}},
		"services.web.api": {{Key: "services"}, {Key: "web.api"}},
		"Queue":            {{Key: "Resources"}, {Key: "Queue"}},
	}, paths, "a key with a dot occupies one path segment")
}

func TestCloudFormationForEachRows(t *testing.T) {
	const source = `Transform: AWS::LanguageExtensions
Resources:
  Fn::ForEach::Buckets:
    - Name
    - !Ref Names
    - Bucket${Name}:
        Type: AWS::S3::Bucket

  Plain:
    Type: AWS::SQS::Queue
  Fn::ForEach::Regions:
    - Region
    - !Ref Regions
    - Fn::ForEach::Tiers${Region}:
        - Tier
        - !Ref Tiers
        - Archive${Region}${Tier}:
            Type: AWS::S3::Bucket
  Fn::ForEach::Unknown:
    - Name
    - !Ref NoDefault
    - Missing${Name}:
        Type: AWS::S3::Bucket
Outputs:
  Name:
    Value: plain
Parameters:
  Names:
    Type: CommaDelimitedList
    Default: Blue,Green
  Regions:
    Type: CommaDelimitedList
    Default: East,West
  Tiers:
    Type: CommaDelimitedList
    Default: App
`
	f := lazyCloudFormationFile(t, source)
	resources, ok := f.Document["Resources"].(map[string]interface{})
	require.True(t, ok)
	require.Contains(t, resources, "Fn::ForEach::Unknown")
	require.Contains(t, resources, "BucketGreen")

	rows := collectDocumentResources(model.FileMetadatas{f})

	got := make(map[string]lineRange)
	for _, row := range rows {
		got[row.ResourcePath] = lineRange{row.Source.Start.Line, row.Source.End.Line}
	}
	require.Equal(t, map[string]lineRange{
		"BucketBlue": {3, 7}, "BucketGreen": {3, 7}, "Plain": {9, 10},
		"ArchiveEastApp": {11, 18}, "ArchiveWestApp": {11, 18},
	}, got)
	for _, row := range rows {
		if row.ResourcePath != "Plain" {
			require.Equal(t, 2, row.LegacyCollectionLine)
		}
	}
	t.Run("flow-style loops on the same line", testCloudFormationForEachRowsOnSameLine)
}

func testCloudFormationForEachRowsOnSameLine(t *testing.T) {
	// Both loop keys start on line 3. Only the second spans later lines.
	const source = `Transform: AWS::LanguageExtensions
Resources: {
  "Fn::ForEach::Buckets": [Name, !Ref Names, {"Bucket${Name}": {Type: "AWS::S3::Bucket"}}], "Fn::ForEach::Queues": [
    Name, !Ref Names, {"Queue${Name}": {
      Type: "AWS::SQS::Queue"
    }}
  ]
}
Parameters:
  Names:
    Type: CommaDelimitedList
    Default: Blue
`
	f := lazyCloudFormationFile(t, source)
	require.Nil(t, f.LineInfoDocument)
	rows := collectDocumentResources(model.FileMetadatas{f})
	require.Nil(t, f.LineInfoDocument, "inventory leaves the original line metadata unloaded")

	require.Len(t, rows, 2)
	got := make(map[string]lineRange, len(rows))
	for _, row := range rows {
		got[row.ResourcePath] = lineRange{row.Source.Start.Line, row.Source.End.Line}
	}
	require.Equal(t, map[string]lineRange{"BucketBlue": {3, 3}, "QueueBlue": {3, 3}}, got)
}

func TestCloudFormationJSONForEachRows(t *testing.T) {
	const source = `{
  "Transform": "AWS::LanguageExtensions",
  "Resources": {
    "Fn::ForEach::Buckets": ["Name", ["Blue", "Green"], {
      "Bucket${Name}": {"Type": "AWS::S3::Bucket"}
    }],
    "Plain": {"Type": "AWS::SQS::Queue"}
  },
  "Outputs": {}
}
`
	p := &jsonparser.Parser{}
	_, docs, _, _, err := p.Parse(context.Background(), []byte(source), "stack.json", 1)
	require.NoError(t, err)
	require.Len(t, docs, 1)
	resources, ok := docs[0]["Resources"].(map[string]interface{})
	require.True(t, ok)
	require.Contains(t, resources, "Fn::ForEach::Buckets")
	rows := collectDocumentResources(model.FileMetadatas{
		{ID: "stack", FilePath: "stack.json", OriginalData: source,
			Document: docs[0], Kind: model.KindJSON, Platform: platforms.CloudFormation},
	})
	require.Len(t, rows, 1)
	require.Equal(t, "Plain", rows[0].ResourcePath)
}

func TestKubernetesListDocuments(t *testing.T) {
	list := "apiVersion: v1\nkind: List\nitems:\n  - apiVersion: v1\n    kind: ConfigMap\n    metadata:\n      name: settings\n"
	allow := "apiVersion: acme.io/v1\nkind: AllowList\nmetadata:\n  name: trusted\nitems:\n  - foo\n"
	object := func(kind, name string) map[string]interface{} {
		return map[string]interface{}{"apiVersion": "v1", "kind": kind, "metadata": map[string]interface{}{"name": name}}
	}
	files := model.FileMetadatas{
		{ID: "list", FilePath: "k8s/list.yaml", OriginalData: list, Platform: platforms.Kubernetes,
			Document: model.Document{"apiVersion": "v1", "kind": "List", "items": []interface{}{object("ConfigMap", "settings")}}},
		{ID: "rendered", FilePath: "chart/templates/list.yaml", OriginalData: list, Platform: platforms.Kubernetes, Kind: model.KindHELM,
			Document: model.Document{"apiVersion": "v1", "kind": "List", "items": []interface{}{object("ConfigMap", "a"), object("Service", "b")}}},
		// A typed list's members take its kind and version; a list in a list
		// holds objects too.
		{ID: "pods", FilePath: "k8s/pods.yaml", OriginalData: list, Platform: platforms.Kubernetes,
			Document: model.Document{"apiVersion": "v1", "kind": "PodList", "items": []interface{}{
				map[string]interface{}{"metadata": map[string]interface{}{"name": "web"}}}}},
		{ID: "nested", FilePath: "k8s/nested.yaml", OriginalData: list, Platform: platforms.Kubernetes,
			Document: model.Document{"apiVersion": "v1", "kind": "List", "items": []interface{}{
				map[string]interface{}{"apiVersion": "v1", "kind": "List", "items": []interface{}{object("ConfigMap", "inner")}}}}},
		// A named object whose kind ends in List is one object.
		{ID: "allow", FilePath: "k8s/allow.yaml", OriginalData: allow, Platform: platforms.Kubernetes,
			Document: model.Document{"apiVersion": "acme.io/v1", "kind": "AllowList",
				"metadata": map[string]interface{}{"name": "trusted"}, "items": []interface{}{"foo"}}},
	}
	item := func(i int) model.SourcePath {
		return model.SourcePath{{Key: "items"}, {Index: i, IsIndex: true}}
	}
	got := make(map[string]model.SourcePath)
	for _, r := range collectDocumentResources(files) {
		got[r.File+"|"+r.ResourcePath] = r.StructuralPath
		if r.Helm != nil {
			require.Zero(t, r.LegacySource.Start.Line, "rendered list members lack distinct written spans")
		}
	}
	require.Equal(t, map[string]model.SourcePath{
		"k8s/list.yaml|v1/ConfigMap//settings":         item(0),
		"chart/templates/list.yaml|v1/ConfigMap//a":    item(0),
		"chart/templates/list.yaml|v1/Service//b":      item(1),
		"k8s/allow.yaml|acme.io/v1/AllowList//trusted": nil,
		"k8s/pods.yaml|v1/Pod//web":                    item(0),
		"k8s/nested.yaml|v1/ConfigMap//inner":          append(item(0), item(0)...),
	}, got)
}

func TestKustomizeOccurrencesUseAttributedSourceDocument(t *testing.T) {
	source := `apiVersion: v1
kind: Pod
metadata:
  name: z
---
apiVersion: v1
kind: Pod
metadata:
  name: a
`
	object := func(name string) model.Document {
		return model.Document{"apiVersion": "v1", "kind": "Pod", "metadata": map[string]interface{}{"name": name}}
	}
	files := model.FileMetadatas{
		// Kustomize's legacy sort emits a before z even though z is source doc 0.
		{ID: "a", FilePath: "pods.yaml", OriginalData: source, Kind: model.KindKUSTOMIZE,
			SourceDocumentIndex: 1, Platform: platforms.Kubernetes, Document: object("a")},
		{ID: "z", FilePath: "pods.yaml", OriginalData: source, Kind: model.KindKUSTOMIZE,
			SourceDocumentIndex: 0, Platform: platforms.Kubernetes, Document: object("z")},
	}
	rows := collectDocumentResources(files)
	require.Len(t, rows, 2)
	require.Equal(t, []string{"a", "z"}, []string{rows[0].ResourceName, rows[1].ResourceName})
	// Occurrence order remains rendered order, while spans follow source indexes.
	require.Equal(t, []int{0, 1}, []int{rows[0].DocumentIndex, rows[1].DocumentIndex})
	require.Equal(t, []lineRange{{6, 9}, {1, 4}}, []lineRange{
		{rows[0].Source.Start.Line, rows[0].Source.End.Line},
		{rows[1].Source.Start.Line, rows[1].Source.End.Line},
	})

	for _, tc := range []struct {
		name, original string
		index          int
	}{
		{name: "unknown source index", original: source, index: -1},
		{name: "rendered list item does not align to source list root", original: "apiVersion: v1\nkind: List\nitems:\n- apiVersion: v1\n  kind: Pod\n  metadata: {name: a}\n", index: 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			file := &model.FileMetadata{ID: "rendered", FilePath: "pods.yaml", OriginalData: tc.original,
				Kind: model.KindKUSTOMIZE, SourceDocumentIndex: tc.index, Platform: platforms.Kubernetes,
				Document: object("rendered")}
			got := collectDocumentResources(model.FileMetadatas{file})
			require.Len(t, got, 1)
			require.Equal(t, model.ResourceLocation{Start: model.ResourceLine{Line: 1}}, got[0].Source,
				"unknown or structurally unaligned source must not borrow another document's range: "+
					"it is at the first line of its file, as findings are")
		})
	}
}

func TestKustomizeGeneratedObjectsAreAtTheirGeneratorEntry(t *testing.T) {
	kustomization := `resources:
- base
configMapGenerator:
- name: first
  literals:
  - a=1
- name: second
  literals:
  - b=2
secretGenerator:
- name: second
`
	configMap := model.Document{"apiVersion": "v1", "kind": "ConfigMap", "metadata": map[string]interface{}{"name": "second-hash"}}
	row := func(generator *model.KustomizeGenerator, callSite *model.SourceLocation) *model.ResourceOccurrence {
		file := &model.FileMetadata{ID: "generated", FilePath: "kustomization.yaml", OriginalData: kustomization,
			Kind: model.KindKUSTOMIZE, SourceDocumentIndex: -1, Platform: platforms.Kubernetes, Document: configMap,
			Kustomize: &model.KustomizeAttribution{RenderRoot: "/repo", Generator: generator, CallSite: callSite}}
		rows := collectDocumentResources(model.FileMetadatas{file})
		require.Len(t, rows, 1)
		return &rows[0]
	}
	caller := &model.SourceLocation{Filename: "kustomization.yaml", LineStart: 2, LineEnd: 2}
	lines := func(o *model.ResourceOccurrence) [2]int { return [2]int{o.Source.Start.Line, o.Source.End.Line} }

	// The entry at the recorded position, which is not the first of its name.
	got := row(&model.KustomizeGenerator{Kind: "ConfigMapGenerator", Name: "second", Entry: 2}, caller)
	require.Equal(t, [2]int{7, 9}, lines(got))
	require.Equal(t, caller, got.Kustomize.CallSite)
	// A position that names another entry is not trusted: the name decides.
	require.Equal(t, [2]int{7, 9}, lines(row(&model.KustomizeGenerator{Kind: "ConfigMapGenerator", Name: "second", Entry: 1}, caller)))

	// No entry is proven: the lines are unknown behind a caller, and the first
	// line of the file where findings put the object otherwise.
	cleared := &model.KustomizeGenerator{Kind: "ConfigMapGenerator"}
	require.Equal(t, [2]int{}, lines(row(cleared, caller)))
	require.Equal(t, [2]int{1, 0}, lines(row(cleared, nil)))
	// Unless the file holds a single entry of the kind, which then is the one.
	require.Equal(t, [2]int{11, 11}, lines(row(&model.KustomizeGenerator{Kind: "SecretGenerator"}, caller)))
}

func TestKustomizeRenamedObjectIsAtTheOnlyDocumentOfItsFile(t *testing.T) {
	file := func(path, original string, a model.KustomizeAttribution) *model.ResourceOccurrence {
		f := &model.FileMetadata{ID: "renamed", FilePath: path, OriginalData: original, Kind: model.KindKUSTOMIZE,
			SourceDocumentIndex: -1, Platform: platforms.Kubernetes, Kustomize: &a,
			Document: model.Document{"apiVersion": "batch/v1", "kind": "Job",
				"metadata": map[string]interface{}{"name": "init-hash"}}}
		rows := collectDocumentResources(model.FileMetadatas{f})
		require.Len(t, rows, 1)
		return &rows[0]
	}
	caller := &model.SourceLocation{Filename: "kustomization.yaml", LineStart: 2, LineEnd: 2}
	job := "# comment\napiVersion: batch/v1\nkind: Job\nmetadata:\n  name: init\n"
	only := file("job.yaml", job, model.KustomizeAttribution{CallSite: caller})
	require.Equal(t, [2]int{2, 5}, [2]int{only.Source.Start.Line, only.Source.End.Line})
	// Several documents tell nothing, unless the render proves one.
	two := job + "---\napiVersion: v1\nkind: Pod\nmetadata:\n  name: p\n"
	require.Zero(t, file("jobs.yaml", two, model.KustomizeAttribution{CallSite: caller}).Source.Start.Line)
	require.Equal(t, 7, file("jobs.yaml", two, model.KustomizeAttribution{CallSite: caller, ObjectDocument: 2}).Source.Start.Line)
	// A kustomization holds no object.
	require.Zero(t, file("kustomization.yaml", "resources: [a]\n", model.KustomizeAttribution{CallSite: caller}).Source.Start.Line)
}

func TestCommentStart(t *testing.T) {
	for written, want := range map[string]string{
		"{{ .Name }} # deployment-time name": "{{ .Name }} ",
		"{{ .Name }}":                        "{{ .Name }}",
		"web#1 # note":                       "web#1 ",
		`{{ default "a #b" .X }} # note`:     `{{ default "a #b" .X }} `,
		`'it''s' # note`:                     `'it''s' `,
	} {
		runes := []rune(written)
		require.Equal(t, want, string(runes[:commentStart(runes)]), written)
	}
}

func TestAnsibleTaskPaths(t *testing.T) {
	f := &model.FileMetadata{FilePath: "site.yaml", Platform: platforms.Ansible,
		Document: model.Document{"playbooks": []interface{}{map[string]interface{}{
			"hosts": "all",
			"tasks": []interface{}{
				map[string]interface{}{"ansible.builtin.shell": "echo one"},
				map[string]interface{}{"block": []interface{}{map[string]interface{}{"shell": "echo two"}}},
			},
		}}},
	}
	rows := collectDocumentResources(model.FileMetadatas{f})
	require.Len(t, rows, 2)
	require.Equal(t, "ansible.builtin.shell", rows[0].ResourceType)
	require.Equal(t, "shell", rows[1].ResourceType)
	require.Equal(t, model.SourcePath{{Key: "playbooks"}, {Index: 0, IsIndex: true},
		{Key: "tasks"}, {Index: 0, IsIndex: true}}, rows[0].StructuralPath)
	require.Equal(t, model.SourcePath{{Key: "playbooks"}, {Index: 0, IsIndex: true},
		{Key: "tasks"}, {Index: 1, IsIndex: true}, {Key: "block"}, {Index: 0, IsIndex: true}}, rows[1].StructuralPath)
}

func lazyCloudFormationFile(t *testing.T, source string) *model.FileMetadata {
	t.Helper()
	ctx := context.Background()
	p := &yamlparser.Parser{}
	_, docs, _, _, err := p.Parse(model.WithLazyLineInfo(ctx), []byte(source), "stack.yaml", 1)
	require.NoError(t, err)
	require.Len(t, docs, 1)
	f := &model.FileMetadata{ID: "stack", FilePath: "stack.yaml", OriginalData: source,
		Document: docs[0], Kind: model.KindYAML, Platform: platforms.CloudFormation}
	f.SetLineInfoLoader(func(ctx context.Context, fm *model.FileMetadata) (map[string]interface{}, error) {
		_, annotated, _, _, err := p.Parse(model.WithLineInfoOnly(ctx), []byte(fm.OriginalData), fm.FilePath, 1)
		if err != nil {
			return nil, err
		}
		return annotated[0], nil
	})
	return f
}

// collectDocumentResources collects the parsed occurrences.
func collectDocumentResources(files model.FileMetadatas) []model.ResourceOccurrence {
	var rows []model.ResourceOccurrence
	Documents(context.Background(), files, func(_ *model.FileMetadata, r *model.ResourceOccurrence) { rows = append(rows, *r) })
	return rows
}

func TestGitLabDeclaredJobOccurrences(t *testing.T) {
	for _, tt := range []struct {
		name, source string
		spans        []lineRange
	}{
		{"empty mapping before jobs", "{}\n---\nbuild: {script: echo ok}\n", []lineRange{{3, 3}}},
		{"empty mapping between jobs", "build: {}\n---\n{}\n---\nbuild: {}\n", []lineRange{{1, 1}, {5, 5}}},
		{"repeated declaration ranges", "build:\n  script: echo first\n\n# another declaration\nbuild:\n  script: echo second\n", []lineRange{{1, 2}, {5, 6}}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, docs, _, _, err := (&yamlparser.Parser{}).Parse(model.WithLazyLineInfo(context.Background()), []byte(tt.source), ".gitlab-ci.yml", 0)
			require.NoError(t, err)
			var files model.FileMetadatas
			for _, doc := range docs {
				files = append(files, &model.FileMetadata{ID: "doc", FilePath: ".gitlab-ci.yml", OriginalData: tt.source, Platform: platforms.CICD, Document: doc})
			}
			rows := collectDocumentResources(files)
			var spans []lineRange
			for _, row := range rows {
				require.Equal(t, "build", row.ResourceName)
				spans = append(spans, lineRange{row.Source.Start.Line, row.Source.End.Line})
			}
			require.Equal(t, tt.spans, spans)
		})
	}

	content := "# pipeline\ninclude: missing.yml\ndefault: {image: alpine}\n" +
		".base: &base {script: echo template}\n" +
		"build: {extends: .base}\n" +
		"release: {trigger: other/project}\n" +
		"artifacts: {}\nhooks: *base\n" +
		"id: {script: echo id}\nfile: {script: echo file}\n" +
		"_dd_lines: {script: echo lines}\n_parsed_run: {script: echo parsed}\n" +
		"'build.api[0]': {rules: [{when: never}]}\n" +
		"scalar: nope\nsequence: []\n" +
		"---\n# second document\nnext: {script: echo next}\n"
	_, docs, _, _, err := (&yamlparser.Parser{}).Parse(context.Background(), []byte(content), ".gitlab-ci.yml", 0)
	require.NoError(t, err)
	var files model.FileMetadatas
	for _, doc := range docs {
		files = append(files, &model.FileMetadata{ID: "doc", FilePath: ".gitlab-ci.yml",
			OriginalData: content, Platform: platforms.CICD, Document: doc})
	}
	rows := collectDocumentResources(files)
	require.Len(t, rows, 10)
	wantLines := map[string]int{"build": 5, "release": 6, "artifacts": 7, "hooks": 8, "id": 9,
		"file": 10, "_dd_lines": 11, "_parsed_run": 12, "build.api[0]": 13, "next": 18}
	for _, row := range rows {
		require.Equal(t, "gitlab_ci_job", row.ResourceType)
		require.Equal(t, ".gitlab-ci.yml", row.File)
		require.Equal(t, wantLines[row.ResourceName], row.Source.Start.Line, row.ResourceName)
		require.Equal(t, row.Source.Start.Line, row.Source.End.Line)
		require.Equal(t, row.ResourceName, row.ResourcePath)
		require.Equal(t, model.SourcePath{{Key: row.ResourceName}}, row.StructuralPath)
	}
	for _, global := range []string{"default", "include", "stages", "variables", "workflow", "spec",
		"image", "services", "cache", "before_script", "after_script", "types"} {
		source := global + ": {}\njob: {}\n"
		f := &model.FileMetadata{FilePath: ".gitlab-ci.yaml", OriginalData: source, Platform: platforms.CICD, Document: model.Document{"job": map[string]interface{}{}}}
		got := collectDocumentResources(model.FileMetadatas{f})
		require.Len(t, got, 1, global)
		require.Equal(t, "job", got[0].ResourceName)
	}
}

func TestAzureDoesNotEmitGitHubJobOccurrences(t *testing.T) {
	for _, tc := range []struct {
		source string
		count  int
	}{
		{"jobs: [{job: build, steps: [{script: echo ok}]}]\n", 1},
		{"jobs: {build: {steps: [{run: echo literal}]}}\n", 0},
		{"stages: [{stage: build, jobs: [{job: build}]}]\n", 2},
		{"steps: [{script: echo ok}]\n", 0},
		{"extends: {template: other.yml}\n", 0},
	} {
		for _, path := range []string{"azure-pipelines.yml", "ci/azure-pipelines.yaml"} {
			for _, ctx := range []context.Context{t.Context(), model.WithLazyLineInfo(t.Context())} {
				_, docs, _, _, err := (&yamlparser.Parser{}).Parse(ctx, []byte(tc.source), path, 0)
				require.NoError(t, err)
				var files model.FileMetadatas
				for _, doc := range docs {
					files = append(files, &model.FileMetadata{ID: "doc", FilePath: path, OriginalData: tc.source, Platform: platforms.CICD, Document: doc})
				}
				rows := collectDocumentResources(files)
				require.Len(t, rows, tc.count)
				for _, row := range rows {
					require.NotEqual(t, "github_actions_job", row.ResourceType)
				}
			}
		}
	}
}

func azureResources(t testing.TB, source string, lazy bool) []model.ResourceOccurrence {
	t.Helper()
	metadata := &model.YAMLParseMetadata{}
	ctx := model.WithYAMLParseMetadata(context.Background(), metadata)
	if lazy {
		ctx = model.WithLazyLineInfo(ctx)
	}
	_, docs, _, _, err := (&cicd.Parser{}).Parse(ctx, []byte(source), "azure-pipelines.yml", 0)
	require.NoError(t, err)
	before, err := json.Marshal(docs)
	require.NoError(t, err)
	var files model.FileMetadatas
	for i, doc := range docs {
		files = append(files, &model.FileMetadata{ID: fmt.Sprint(i), FilePath: "azure-pipelines.yml", OriginalData: source, Kind: model.KindYAML, Platform: platforms.CICD, Document: doc, YAMLSourceLine: metadata.DocumentSourceLine(doc)})
	}
	rows := collectDocumentResources(files)
	after, err := json.Marshal(docs)
	require.NoError(t, err)
	require.Equal(t, string(before), string(after), "enumeration preserves native rule input")
	return rows
}

func TestAzureWrittenDeclarationsAndSpans(t *testing.T) {
	const source = "stages:\n  - stage: Build\n    jobs:\n      - template: jobs.yml\n      - job: same\n        steps: []\n      # sibling separator\n      - deployment: same\n        environment: prod\n    variables: {jobs: [{job: hidden}]}\n  - stage: Test\n    jobs:\n      - job: same\n        displayName: not-the-id\nvariables: {stage: hidden}\n"
	for _, lazy := range []bool{false, true} {
		rows := azureResources(t, source, lazy)
		require.Len(t, rows, 5)
		paths := []string{"stages[0].jobs[1]", "stages[0].jobs[2]", "stages[0]", "stages[1].jobs[0]", "stages[1]"}
		spans := []lineRange{{5, 6}, {8, 9}, {2, 10}, {13, 14}, {11, 14}}
		kinds := []string{"job", "deployment_job", "stage", "job", "stage"}
		for i, row := range rows {
			require.Equal(t, paths[i], row.ResourcePath)
			require.Equal(t, "azure_pipelines_"+kinds[i], row.ResourceType)
			require.Equal(t, spans[i], lineRange{row.Source.Start.Line, row.Source.End.Line})
			require.Equal(t, row.Source, row.LegacySource)
			require.Empty(t, row.Provider)
		}
		require.Equal(t, model.SourcePath{{Key: "stages"}, {Index: 0, IsIndex: true}, {Key: "jobs"}, {Index: 2, IsIndex: true}}, rows[1].StructuralPath)
		rows[0].StructuralPath[0].Key = "mutated"
		require.Equal(t, "stages", rows[1].StructuralPath[0].Key)
	}
}

func TestAzureUnsupportedAndAmbiguousSourceBoundaries(t *testing.T) {
	for _, tc := range []struct {
		source       string
		paths, names []string
	}{
		{"jobs: [{job: same}, {job: same}, {deployment: same}, {job: '${{ parameters.name }}'}]", []string{"jobs[0]", "jobs[1]", "jobs[2]", "jobs[3]"}, []string{"same", "same", "same", "${{ parameters.name }}"}},
		{"jobs: [{template: x}, {'${{ if parameters.run }}': [{job: hidden}]}, {job: visible}]", []string{"jobs[2]"}, []string{"visible"}},
		{"jobs: [{displayName: wrong, job: hidden}, {job: ''}, {job: null}, {job: 4}, {job: []}, {job: a, deployment: b}, {job: a, job: b}, {job: ok}]", []string{"jobs[7]"}, []string{"ok"}},
		{".base: &base {job: hidden}\njobs: [*base, &anchored {job: hidden}, !custom {job: hidden}, {<<: *base}, {job: ok}]", []string{"jobs[4]"}, []string{"ok"}},
		{"jobs: [!!map {job: hidden}, {job: !!str hidden}, {job: ok}]", []string{"jobs[2]"}, []string{"ok"}},
		{"jobs: &jobs [{job: hidden}]", nil, nil},
		{"jobs: !custom [{job: hidden}]", nil, nil},
		{"jobs: [{job: hidden}]\njobs: [{job: duplicate}]", nil, nil},
		{"jobs: [{job: hidden}]\nsteps: []", nil, nil},
		{"stages: []\njobs: [{job: hidden}]", nil, nil},
		{"extends: {template: x}\njobs: [{job: hidden}]", nil, nil},
		{"steps: [{script: echo ok}]", nil, nil},
		{"extends: {template: x}", nil, nil},
		{"variables: {jobs: [{job: hidden}]}\nresources: {jobs: [{job: hidden}]}", nil, nil},
		{"stages: [{stage: visible, jobs: [{job: hidden}], jobs: [{job: duplicate}]}]", []string{"stages[0]"}, []string{"visible"}},
	} {
		t.Run(tc.source, func(t *testing.T) {
			for _, lazy := range []bool{false, true} {
				rows := azureResources(t, tc.source, lazy)
				var paths, names []string
				for _, row := range rows {
					paths = append(paths, row.ResourcePath)
					names = append(names, row.ResourceName)
				}
				require.Equal(t, tc.paths, paths)
				require.Equal(t, tc.names, names)
			}
		})
	}
}

func TestAzureDocumentAlignment(t *testing.T) {
	const source = "{}\n---\nscalar\n---\njobs: [{job: first}]\n---\n[]\n---\nstages: [{stage: second, jobs: [{job: child}]}]\n"
	for _, lazy := range []bool{false, true} {
		collapsed := azureResources(t, "# header\u2028jobs: [{job: first}]\u2028---\u2028jobs:\n- job: second\n", lazy)
		require.Len(t, collapsed, 2)
		require.Equal(t, "first", collapsed[0].ResourceName)
		require.Equal(t, "second", collapsed[1].ResourceName)
		require.Equal(t, "0", collapsed[0].DocumentID)
		require.Equal(t, "1", collapsed[1].DocumentID)
		require.Equal(t, 1, collapsed[0].Source.Start.Line)
		require.Equal(t, 1, collapsed[0].Source.End.Line)
		require.Equal(t, 2, collapsed[1].Source.Start.Line)
		require.Equal(t, 2, collapsed[1].Source.End.Line)
		rows := azureResources(t, source, lazy)
		require.Len(t, rows, 3)
		require.Equal(t, 5, rows[0].Source.Start.Line)
		expectedIndex := 0
		if !lazy {
			expectedIndex = 1
		}
		require.Equal(t, expectedIndex, rows[0].DocumentIndex)
		require.Equal(t, fmt.Sprint(expectedIndex), rows[0].DocumentID)
		require.Equal(t, 9, rows[1].Source.Start.Line)
		require.Equal(t, 9, rows[2].Source.Start.Line)
		require.Equal(t, rows[1].DocumentIndex, rows[2].DocumentIndex)
		require.Less(t, rows[0].DocumentIndex, rows[1].DocumentIndex)
		for _, dropped := range []string{"<<: {}", "<<: [{}, {}]", "<<: [&empty {}, *empty]"} {
			kept := azureResources(t, "jobs: [{job: visible}]\n---\n"+dropped+"\n", lazy)
			require.Len(t, kept, 1, "a trailing converted-empty document cannot remove a valid declaration")
			require.Equal(t, "visible", kept[0].ResourceName)
			require.Equal(t, 1, kept[0].Source.Start.Line)
		}
	}
}

func BenchmarkAzureWrittenInventory(b *testing.B) {
	for _, n := range []int{100, 1000, 10000} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			var s strings.Builder
			s.WriteString("stages:\n")
			for i := 0; i < n; i++ {
				fmt.Fprintf(&s, "- stage: S%d\n  jobs: [{template: ignored.yml}, {job: J%d}, {deployment: D%d}]\n", i, i, i)
			}
			source := s.String()
			_, docs, _, _, err := (&cicd.Parser{}).Parse(model.WithLazyLineInfo(context.Background()), []byte(source), "azure-pipelines.yml", 0)
			require.NoError(b, err)
			files := model.FileMetadatas{&model.FileMetadata{ID: "bench", FilePath: "azure-pipelines.yml", OriginalData: source, Kind: model.KindYAML, Platform: platforms.CICD, Document: docs[0]}}
			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				rows := collectDocumentResources(files)
				if len(rows) != 3*n {
					b.Fatal(len(rows))
				}
			}

		})
	}
}

func TestAzureFlowDeclarationRanges(t *testing.T) {
	for _, lazy := range []bool{false, true} {
		for _, prefix := range []string{"", "{}\n---\n"} {
			source := prefix + "jobs: [{job: first,\n steps: [{script: echo safe}],\n condition: true}, {job: second, steps: [{script: echo unsafe}]}]\n"
			rows := azureResources(t, source, lazy)
			require.Len(t, rows, 2)
			offset := strings.Count(prefix, "\n")
			require.Equal(t, lineRange{1 + offset, 3 + offset}, lineRange{rows[0].Source.Start.Line, rows[0].Source.End.Line})
			require.Equal(t, lineRange{3 + offset, 3 + offset}, lineRange{rows[1].Source.Start.Line, rows[1].Source.End.Line})
		}
	}
}

func TestCIProvidersDocumentOwnershipModes(t *testing.T) {
	for _, path := range []string{".github/workflows/build.yml", ".gitlab-ci.yml", "azure-pipelines.yml"} {
		for _, lazy := range []bool{false, true} {
			for _, gap := range []string{"{}", "<<: {}", "<<: [{}, {}]", "<<: [&empty {}, *empty]", "scalar", "null", "[]"} {
				t.Run(fmt.Sprint(path, lazy, gap), func(t *testing.T) {
					body := "jobs: {first: {runs-on: ubuntu-latest}}\n"
					if path == ".gitlab-ci.yml" {
						body = "first: {script: echo safe}\n"
					}
					if path == "azure-pipelines.yml" {
						body = "jobs: [{job: first}]\n"
					}
					source := gap + "\n---\n" + body + "---\n" + gap + "\n---\n" + body + "---\n" + gap + "\n"
					metadata := &model.YAMLParseMetadata{}
					ctx := model.WithYAMLParseMetadata(context.Background(), metadata)
					if lazy {
						ctx = model.WithLazyLineInfo(ctx)
					}
					_, docs, _, _, err := (&cicd.Parser{}).Parse(ctx, []byte(source), path, 0)
					require.NoError(t, err)
					var files model.FileMetadatas
					expectedIDs := []string{}
					for i, doc := range docs {
						line := metadata.DocumentSourceLine(doc)
						require.Positive(t, line)
						files = append(files, &model.FileMetadata{ID: fmt.Sprint(i), FilePath: path, OriginalData: source, Platform: platforms.CICD, Kind: model.KindYAML, Document: doc, YAMLSourceLine: line})
						if line == 3 || line == 7 {
							expectedIDs = append(expectedIDs, fmt.Sprint(i))
						}
					}
					// Native provenance remains valid independently of caller context.
					rows := collectDocumentResources(files)
					require.Len(t, rows, 2)
					for i, row := range rows {
						require.Equal(t, expectedIDs[i], row.DocumentID)
						require.Equal(t, fmt.Sprint(row.DocumentIndex), row.DocumentID)
						require.Equal(t, 3+i*4, row.Source.Start.Line)
						require.Equal(t, 3+i*4, row.Source.End.Line)
					}
				})
			}
		}
	}
}

func TestCIUnicodeIgnoreLineDoesNotCoverPreviousTextLine(t *testing.T) {
	for _, tc := range []struct{ path, body, first string }{
		{".github/workflows/a.yml", "jobs:\n  first: {steps: [{run: curl unsafe | sh}]}\n  # dd-iac-scan ignore-line\u2028  second: {steps: [{run: echo safe}]}\n", "jobs"},
		{".gitlab-ci.yml", "first: {script: curl unsafe | sh}\n# dd-iac-scan ignore-line\u2028second: {script: echo safe}\n", "first"},
		{"azure-pipelines.yml", "jobs:\n- job: first\n  steps: [{script: curl unsafe | sh}]\n# dd-iac-scan ignore-line\u2028- job: second\n  steps: [{script: echo safe}]\n", "jobs"},
	} {
		for _, lazy := range []bool{false, true} {
			metadata := &model.YAMLParseMetadata{}
			ctx := model.WithYAMLParseMetadata(t.Context(), metadata)
			if lazy {
				ctx = model.WithLazyLineInfo(ctx)
			}
			source := "# header" + strings.Repeat("\u2028", 20) + "\n" + tc.body
			_, docs, ignore, _, err := (&cicd.Parser{}).Parse(ctx, []byte(source), tc.path, 0)
			require.NoError(t, err)
			require.Len(t, docs, 1)
			require.Equal(t, 22, metadata.DocumentSourceLine(docs[0]))
			require.Equal(t, 2, metadata.DocumentTextLine(docs[0]))
			unsafe := strings.Count(source[:strings.Index(source, "curl unsafe")], "\n") + 1
			suppressed := strings.Count(source[:strings.Index(source, "second")], "\n") + 1
			require.NotContains(t, ignore, unsafe, "a Unicode break does not make the directive own a previous text line")
			require.Contains(t, ignore, suppressed)
			if !lazy {
				markers := docs[0]["_dd_lines"].(map[string]*model.LineObject)
				require.Equal(t, 2, markers["_dd_"+tc.first].Line)
			}
		}
	}
}

// TestYAMLDocumentIndexMatchesParser compares the inventory's document list
// with the runtime parser's, with empty mappings and sequences before, between
// and after real documents.
func TestYAMLDocumentIndexMatchesParser(t *testing.T) {
	doc := func(n string) string { return "apiVersion: v1\nkind: Service\nmetadata:\n  name: " + n + "\n" }
	for name, content := range map[string]string{
		"empty mapping first":   "{}\n---\n" + doc("a") + "---\n" + doc("b"),
		"empty mapping between": doc("a") + "---\n{}\n---\n" + doc("b"),
		"empty mapping last":    doc("a") + "---\n" + doc("b") + "---\n{}\n",
		"empty sequence first":  "[]\n---\n" + doc("a") + "---\n" + doc("b"),
		"empty sequence mid":    doc("a") + "---\n[]\n---\n" + doc("b"),
		"empty sequence last":   doc("a") + "---\n" + doc("b") + "---\n[]\n",
		"null and scalar":       "null\n---\n" + doc("a") + "---\nplain\n---\n" + doc("b"),
		"all together":          "{}\n---\n[]\n---\n" + doc("a") + "---\n{}\n---\n[]\n---\n" + doc("b") + "---\n{}\n",
	} {
		t.Run(name, func(t *testing.T) {
			_, docs, _, _, err := parseryaml.Parse(model.WithLazyLineInfo(context.Background()), vfs.NewMemFS(nil),
				[]byte(content), "f.yaml", 0)
			require.NoError(t, err)
			require.Len(t, parseYAMLFile(content, false).ranges, len(docs))
		})
	}
}
