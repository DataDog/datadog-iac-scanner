package helm

import (
	"context"
	"io/fs"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
	"github.com/stretchr/testify/require"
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
		_, ok := mapDocuments("apiVersion: v1\nkind: Pod\n", nil, nil, []string{"apiVersion: v1\nkind: Service"})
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

// A document another template's markers reached, through an include no
// string names, is mapped again in a render where only its template is
// marked; its template's other documents keep their maps.
func TestSourceMapRetriesUnmappedDocuments(t *testing.T) {
	files := map[string]string{
		"templates/y.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: y\n",
		"templates/x.yaml": "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\n---\napiVersion: v1\nkind: Secret\n" +
			"metadata:\n  name: s\ndata:\n  y: {{ include (printf \"%s/templates/%s\" .Chart.Name .Values.t) . | b64enc }}\n",
		"values.yaml": "t: y.yaml\n",
	}
	require.Equal(t, 4, findingLine(t, files, "templates/x.yaml", "kind: Pod", "metadata.name"))
	require.Equal(t, 11, findingLine(t, files, "templates/x.yaml", "kind: Secret", "data.y"))
}

// Documents of one content are mapped only when the marked render wrote as
// many as the scan has: otherwise which one is which is unknown.
func TestSourceMapOfRepeatedDocuments(t *testing.T) {
	docs, ok := mapDocuments("a: 1\n---\na: 2\n", nil, nil, []string{"a: 2", "a: 2"})
	require.False(t, ok)
	require.Empty(t, docs)
	docs, ok = mapDocuments("a: 1\n---\na: 2\n---\na: 2\n", nil, nil, []string{"a: 1", "a: 2", "a: 2"})
	require.True(t, ok)
	require.Len(t, docs, 3)
}

// Helm trims the whitespace that ends a CRD document: its last line still
// maps to the file's.
func TestCRDSourceMapOfTrimmedLastLine(t *testing.T) {
	s := &sourceMetadata{original: []byte("apiVersion: v1\nkind: X\nmetadata:\n  name: w   \n")}
	got := s.crdSourceMap("# Source: app/crds/w.yaml\napiVersion: v1\nkind: X\nmetadata:\n  name: w")
	require.Equal(t, model.HelmSourceMap{{}, {Line: 1}, {Line: 2}, {Line: 3}, {Line: 4, Col: 2}}, got)
}
