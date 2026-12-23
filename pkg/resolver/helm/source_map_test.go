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
		require.Equal(t, -1, findingLine(t, files, "templates/cm.yaml", "kind: ConfigMap", "data.k"))
	})
}
