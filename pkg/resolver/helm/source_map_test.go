package helm

import (
	"context"
	"io/fs"
	"sort"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
	"github.com/stretchr/testify/require"
	"helm.sh/helm/v3/pkg/chart"
	"helm.sh/helm/v3/pkg/releaseutil"
)

const testChartYAML = "apiVersion: v2\nname: app\nversion: 1.0.0\n"

func renderChartErr(t *testing.T, files map[string]string) ([]model.ResolvedHelm, error) {
	t.Helper()
	root := t.TempDir()
	if _, ok := files["Chart.yaml"]; !ok {
		files["Chart.yaml"] = testChartYAML
	}
	writeTree(t, root, files)
	got, err := (&Resolver{}).Resolve(context.Background(), root)
	return got.File, err
}

// renderChart renders a chart made of files, with a default Chart.yaml.
func renderChart(t *testing.T, files map[string]string) []model.ResolvedHelm {
	t.Helper()
	got, err := renderChartErr(t, files)
	require.NoError(t, err)
	return got
}

type panicOnReadDirFS struct{ vfs.FS }

func (panicOnReadDirFS) ReadDir(string) ([]fs.DirEntry, error) { panic("boom") }

// A panic while rendering is returned as an error, never swallowed as an empty
// successful result.
func TestResolveReturnsPanicAsError(t *testing.T) {
	memfs := vfs.NewMemFS(map[string][]byte{
		"chart/Chart.yaml":        []byte(testChartYAML),
		"chart/templates/cm.yaml": []byte("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm\n"),
	})
	got, err := NewResolver(panicOnReadDirFS{memfs}).Resolve(context.Background(), "chart")
	require.ErrorContains(t, err, "panic during resolve of chart: boom")
	require.Empty(t, got.File)
}

// Every rendered line is mapped to the template line that wrote its first
// character: text, or the action whose output it is. A trimmed action is
// marked before the whitespace it trims, so its output lines are its own; a
// dead branch writes no line.
func TestSourceMapMarksTextAndActions(t *testing.T) {
	files := map[string]string{
		"templates/_helpers.tpl": "{{- define \"lbl\" -}}\napp: x\nteam: y\n{{- end -}}\n",
		"templates/cm.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: {{ .Values.name }}\n  labels:\n" +
			"    {{- include \"lbl\" . | nindent 4 }}\n{{- if .Values.off }}\ndead: x\n{{- end }}\ndata:\n" +
			"{{- range list \"a\" \"b\" }}\n  {{ . }}: v\n{{- end }}\n",
		"values.yaml": "name: web\noff: false\n",
	}
	got := findResolvedBySuffix(t, renderChart(t, files), "templates/cm.yaml")
	require.Equal(t, "\n# Source: app/templates/cm.yaml\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: web\n  labels:\n"+
		"    app: x\n    team: y\ndata:\n  a: v\n  b: v\n", string(got.Content))
	require.Equal(t, origins("", "", "1:0", "2:0", "3:0", "4:2", "5:2", "6:4a", "6:4a", "10:0", "12:2a", "12:2a", ""), got.SourceMap)
}

// A template another one hashes through .Template.BasePath is mapped in a
// render where only it is marked, so the hash stays the one Helm computes.
func TestSourceMapOfTemplateIncludedByPath(t *testing.T) {
	files := map[string]string{
		"templates/cm.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm\n",
		"templates/pod.yaml": "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\n  annotations:\n" +
			"    checksum: {{ include (print $.Template.BasePath \"/cm.yaml\") . | sha256sum }}\n",
	}
	resolved := renderChart(t, files)
	cm := findResolvedBySuffix(t, resolved, "templates/cm.yaml")
	require.Equal(t, origins("", "", "1:0", "2:0", "3:0", "4:2", ""), cm.SourceMap)
	pod := findResolvedBySuffix(t, resolved, "templates/pod.yaml")
	require.Equal(t, origins("", "", "1:0", "2:0", "3:0", "4:2", "5:2", "6:4", ""), pod.SourceMap)
}

// No map is used unless the marked render, markers removed, is the scanned
// document: a finding there has no line rather than a guessed one.
func TestSourceMapFailsClosed(t *testing.T) {
	t.Run("output differs from the scanned document", func(t *testing.T) {
		_, ok := mapDocuments("apiVersion: v1\nkind: Pod\n", nil, nil, []string{"apiVersion: v1\nkind: Service"}, nil)
		require.False(t, ok)
	})
	t.Run("values hold the marker runes", func(t *testing.T) {
		files := map[string]string{
			"templates/cm.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm\ndata:\n  k: {{ .Values.k }}\n",
			"values.yaml":       "k: a\ue000b\n",
		}
		got := findingLocation(t, files, "templates/cm.yaml", "kind: ConfigMap", "data.k")
		require.Equal(t, -1, got.Line)
		// Its file-level fallback is no line of the template to ignore.
		require.True(t, got.SkipInlineSuppression)
	})
	t.Run("one document of a template renders differently", func(t *testing.T) {
		files := map[string]string{
			"templates/two.yaml": "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\n---\napiVersion: v1\nkind: ConfigMap\n" +
				"metadata:\n  name: c\n  annotations:\n    id: {{ tpl .Values.id . | quote }}\n",
			"values.yaml": "id: '{{ uuidv4 }}'\n",
		}
		require.Equal(t, 4, findingLine(t, files, "templates/two.yaml", "kind: Pod", "metadata.name"))
		require.Equal(t, -1, findingLine(t, files, "templates/two.yaml", "kind: ConfigMap", "metadata.name"))
	})
}

// A template another one includes by its name may have its output tested: it
// is mapped in a render where it alone is marked, so the test takes the branch
// Helm takes.
func TestSourceMapOfTemplateWhoseOutputIsTested(t *testing.T) {
	files := map[string]string{
		"templates/cm.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm\n",
		"templates/pod.yaml": `{{- if contains "metadata:\n  name: cm" (include "app/templates/cm.yaml" .) }}` +
			"\napiVersion: v1\nkind: Pod\nmetadata:\n  name: p\n{{- else }}\napiVersion: v1\nkind: Pod\nmetadata:\n  name: p\n{{- end }}\n",
	}
	require.Equal(t, 5, findingLine(t, files, "templates/pod.yaml", "kind: Pod", "metadata.name"))
	require.Equal(t, 4, findingLine(t, files, "templates/cm.yaml", "kind: ConfigMap", "metadata.name"))
}

// A template is never marked in a render with one it may include, even
// through a third: B tests A's output, and C hashes B's.
func TestSourceMapOfChainedIncludes(t *testing.T) {
	pod := "\napiVersion: v1\nkind: Pod\nmetadata:\n  name: p\n"
	files := map[string]string{
		"templates/a.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm\n",
		"templates/b.yaml": `{{- if contains "metadata:\n  name: cm" (include "app/templates/a.yaml" .) }}` + pod +
			"{{- else }}" + pod + "{{- end }}\n",
		"templates/c.yaml": "apiVersion: v1\nkind: Secret\nmetadata:\n  name: s\n  annotations:\n" +
			"    checksum: {{ include \"app/templates/b.yaml\" . | sha256sum }}\n",
	}
	require.Equal(t, 5, findingLine(t, files, "templates/b.yaml", "kind: Pod", "metadata.name"))
	require.Equal(t, 4, findingLine(t, files, "templates/a.yaml", "kind: ConfigMap", "metadata.name"))
	require.Equal(t, 6, findingLine(t, files, "templates/c.yaml", "kind: Secret", "metadata.annotations.checksum"))
}

// A template that calls a named helper is never marked with a template the
// helper includes, wherever the helper is defined.
func TestSourceMapOfTemplateTestedThroughHelper(t *testing.T) {
	pod := "\napiVersion: v1\nkind: Pod\nmetadata:\n  name: p\n"
	files := map[string]string{
		"templates/helpers.tpl": `{{- define "app.hasCM" -}}{{ contains "metadata:\n  name: cm" (include "app/templates/cm.yaml" .) }}{{- end -}}`,
		"templates/cm.yaml":     "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm\n",
		"templates/pod.yaml":    `{{- if eq (include "app.hasCM" .) "true" }}` + pod + "{{- else }}" + pod + "{{- end }}\n",
	}
	require.Equal(t, 5, findingLine(t, files, "templates/pod.yaml", "kind: Pod", "metadata.name"))
	require.Equal(t, 4, findingLine(t, files, "templates/cm.yaml", "kind: ConfigMap", "metadata.name"))
}

// A literal that names both a helper and a template by its path names both:
// the caller is never marked with the template.
func TestSourceMapOfIncludeNamingHelperAndTemplate(t *testing.T) {
	pod := "\napiVersion: v1\nkind: Pod\nmetadata:\n  name: p\n"
	files := map[string]string{
		"templates/_helpers.tpl": `{{- define "/cm.yaml" -}}x{{- end -}}`,
		"templates/cm.yaml":      "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm\n",
		"templates/pod.yaml": `{{- if contains "metadata:\n  name: cm" (include (print $.Template.BasePath "/cm.yaml") .) }}` +
			pod + "{{- else }}" + pod + "{{- end }}\n",
	}
	require.Equal(t, 5, findingLine(t, files, "templates/pod.yaml", "kind: Pod", "metadata.name"))
}

// A template still unmapped after a render that marked it with others is
// rendered again on its own, even when one of them stays unmapped too: X
// tests Y's output through a value the include graph cannot read, and Y
// writes a random value.
func TestSourceMapRetriesTemplateOnItsOwn(t *testing.T) {
	files := map[string]string{
		"templates/y.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: y\n---\napiVersion: v1\nkind: Secret\n" +
			"metadata:\n  name: r\n  annotations:\n    id: {{ tpl .Values.id . | quote }}\n",
		"templates/x.yaml": `{{- if contains "metadata:\n  name: y" (tpl (.Values.t | b64dec) .) }}` +
			"\napiVersion: v1\nkind: Pod\nmetadata:\n  name: a\n{{- else }}\napiVersion: v1\nkind: Pod\nmetadata:\n  name: b\n{{- end }}\n",
		"values.yaml": "id: '{{ uuidv4 }}'\nt: e3sgaW5jbHVkZSAiYXBwL3RlbXBsYXRlcy95LnlhbWwiIC4gfX0=\n",
	}
	require.Equal(t, 5, findingLine(t, files, "templates/x.yaml", "kind: Pod", "metadata.name"))
	require.Equal(t, 4, findingLine(t, files, "templates/y.yaml", "kind: ConfigMap", "metadata.name"))
}

// A template that includes a name computed from the values is mapped in a
// render where it alone is marked; each of its documents keeps its map.
func TestSourceMapOfComputedInclude(t *testing.T) {
	files := map[string]string{
		"templates/y.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: y\n",
		"templates/x.yaml": "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\n---\napiVersion: v1\nkind: Secret\n" +
			"metadata:\n  name: s\ndata:\n  y: {{ include (printf \"%s/templates/%s\" .Chart.Name .Values.t) . | b64enc }}\n",
		"values.yaml": "t: y.yaml\n",
	}
	require.Equal(t, 4, findingLine(t, files, "templates/x.yaml", "kind: Pod", "metadata.name"))
	require.Equal(t, 11, findingLine(t, files, "templates/x.yaml", "kind: Secret", "data.y"))
}

// A marked render leaves out the templates no marked one includes, but not
// what one of them sets for the others: Helm renders b.yaml before a.yaml.
func TestSourceMapOfTemplateReadingWhatAnotherSets(t *testing.T) {
	files := map[string]string{
		"templates/b.yaml": `{{- $_ := set $ "name" "set" }}`,
		"templates/a.yaml": "apiVersion: v1\nkind: Pod\nmetadata:\n  name: {{ $.name | default \"plain\" }}\n",
	}
	require.Equal(t, 4, findingLine(t, files, "templates/a.yaml", "kind: Pod", "metadata.name"))
}

// Documents of one content are mapped only when the marked render wrote as
// many as the scan has, in the same order: otherwise which one is which is
// unknown.
func TestSourceMapOfRepeatedDocuments(t *testing.T) {
	docs, ok := mapDocuments("a: 1\n---\na: 2\n", nil, nil, []string{"a: 2", "a: 2"}, nil)
	require.False(t, ok)
	require.Empty(t, docs)
	docs, ok = mapDocuments("a: 1\n---\na: 2\n---\na: 2\n", nil, nil, []string{"a: 1", "a: 2", "a: 2"}, nil)
	require.True(t, ok)
	require.Len(t, docs, 3)
	// Helm keeps the order of documents of one kind: when it differs, which
	// of the repeated ones is which is unknown.
	a, b := "kind: K\nx: a", "kind: K\nx: b"
	docs, ok = mapDocuments(b+"\n---\n"+a+"\n---\n"+a+"\n", nil, nil, []string{a, a, b}, nil)
	require.True(t, ok)
	require.Len(t, docs, 1)
	require.Equal(t, b, docs[0].content)
	// Documents of another kind may move.
	c := "kind: L\nx: c"
	docs, ok = mapDocuments(c+"\n---\n"+a+"\n---\n"+a+"\n", nil, nil, []string{a, a, c}, nil)
	require.True(t, ok)
	require.Len(t, docs, 3)
	// A hook the scan leaves out is no document of the order; identical
	// hooks are never told apart.
	hook := "kind: K\nmetadata:\n  annotations:\n    helm.sh/hook: test\nx: h"
	docs, ok = mapDocuments(hook+"\n---\n"+a+"\n---\n"+a+"\n", nil, nil, []string{a, a}, nil)
	require.True(t, ok)
	require.Len(t, docs, 2)
	_, ok = mapDocuments(hook+"\n---\n"+hook+"\n", nil, nil, []string{hook, hook}, nil)
	require.False(t, ok)
}

// Helm trims the whitespace that ends a CRD document: its last line still
// maps to the file's.
func TestCRDSourceMapOfTrimmedLastLine(t *testing.T) {
	s := &sourceMetadata{original: []byte("apiVersion: v1\nkind: X\nmetadata:\n  name: w   \n")}
	got := s.crdSourceMap("# Source: app/crds/w.yaml\napiVersion: v1\nkind: X\nmetadata:\n  name: w")
	require.Equal(t, model.HelmSourceMap{{}, {Line: 1}, {Line: 2}, {Line: 3}, {Line: 4, Col: 2}}, got)
}

// A template may include what the helpers it calls include, and nothing that
// only other templates' helpers do: the deployments of two subcharts may be
// marked with each other's ConfigMap.
func TestIncludedTemplatesFollowsHelpers(t *testing.T) {
	sub := func(name string) *chart.Chart {
		return &chart.Chart{Metadata: &chart.Metadata{Name: name}, Templates: []*chart.File{
			{Name: "templates/_helpers.tpl", Data: []byte(`{{- define "` + name + `.cm" -}}{{ include (print $.Template.BasePath "/cm.yaml") . | sha256sum }}{{- end -}}`)},
			{Name: "templates/cm.yaml", Data: []byte("kind: ConfigMap\n")},
			{Name: "templates/deploy.yaml", Data: []byte(`checksum: {{ include "` + name + `.cm" . }}` + "\n")},
		}}
	}
	root := &chart.Chart{Metadata: &chart.Metadata{Name: "app"}}
	root.AddDependency(sub("a"), sub("b"))
	files := renderedTemplates(root)
	includes := includedTemplates(root, files, nil).included
	deployA, cmA, cmB := files["app/charts/a/templates/deploy.yaml"], files["app/charts/a/templates/cm.yaml"], files["app/charts/b/templates/cm.yaml"]
	require.Equal(t, map[*chart.File]bool{cmA: true}, includes[deployA])
	require.Empty(t, includes[cmB])
	require.Len(t, independentSets([]*chart.File{deployA, files["app/charts/b/templates/deploy.yaml"], cmA, cmB}, includes), 2)
}

// Documents are split as Helm splits them, at the offsets they start at.
func TestSplitWithOffsetsSplitsAsHelm(t *testing.T) {
	for _, output := range []string{
		"", "  \n", "a: 1", "\n\na: 1\n", "---\na: 1\n---\n", "a: 1\n---\nb: 2", "a: 1\n  ---  \nb: 2\n",
		"a: |\n  x---y\n---\nb: 2", "a: 1\n--- # c\nb: 2", "a: 1\r\n---\r\nb: 2\r\n", "a: 1\n---\n\n---\nb: 2",
		"a: 1\n----\nb: 2", "---", "a: 1\n---b: 2\n", " \t---\na: 1",
	} {
		split := releaseutil.SplitManifests(output)
		keys := mapKeys(split)
		sort.Sort(releaseutil.BySplitManifestsOrder(keys))
		pieces := splitWithOffsets(output)
		require.Len(t, pieces, len(keys), "%q", output)
		for i, key := range keys {
			require.Equal(t, split[key], pieces[i].content, "%q", output)
			require.Equal(t, pieces[i].content, output[pieces[i].offset:pieces[i].offset+len(pieces[i].content)], "%q", output)
		}
	}
}
