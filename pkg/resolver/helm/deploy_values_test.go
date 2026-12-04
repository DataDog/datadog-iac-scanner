package helm

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"helm.sh/helm/v3/pkg/chart"
)

func testChart(values map[string]interface{}, templates map[string]string, deps ...*chart.Chart) *chart.Chart {
	ch := &chart.Chart{
		Metadata: &chart.Metadata{Name: "app", Version: "1.0.0", APIVersion: "v2"},
		Values:   values,
	}
	for name, body := range templates {
		ch.Templates = append(ch.Templates, &chart.File{Name: "templates/" + name, Data: []byte(body)})
	}
	ch.SetDependencies(deps...)
	return ch
}

func TestWithDeployTimeValues(t *testing.T) {
	tests := []struct {
		name     string
		defaults map[string]interface{}
		template string
		want     map[string]interface{}
	}{
		{
			name:     "the map a field is read from, not the value read",
			template: `{{ .Values.global.oci.registry }}`,
			want:     map[string]interface{}{"global": map[string]interface{}{"oci": map[string]interface{}{}}},
		},
		{
			name:     "a root context variable reads like a field",
			template: `{{ $.Values.a.b.c }}`,
			want:     map[string]interface{}{"a": map[string]interface{}{"b": map[string]interface{}{}}},
		},
		{
			name:     "a variable bound to a path stands for it",
			template: `{{ $g := .Values.global }}{{ $g.oci.registry }}`,
			want:     map[string]interface{}{"global": map[string]interface{}{"oci": map[string]interface{}{}}},
		},
		{
			name:     "a value alone needs nothing",
			template: `{{ .Values.name }}{{ if .Values.enabled }}x{{ end }}`,
			want:     map[string]interface{}{},
		},
		{
			name:     "what the chart sets is kept",
			defaults: map[string]interface{}{"global": map[string]interface{}{"oci": map[string]interface{}{"registry": "r"}}},
			template: `{{ .Values.global.oci.registry }}{{ .Values.global.cni.enabled }}`,
			want:     map[string]interface{}{"global": map[string]interface{}{"cni": map[string]interface{}{}}},
		},
		{
			name:     "an explicit null is as absent as none",
			defaults: map[string]interface{}{"a": nil},
			template: `{{ .Values.a.b }}`,
			want:     map[string]interface{}{"a": map[string]interface{}{}},
		},
		{
			name:     "a value that is not a map is left to fail",
			defaults: map[string]interface{}{"a": "text"},
			template: `{{ .Values.a.b }}`,
			want:     map[string]interface{}{},
		},
		{
			name:     "required gets a placeholder naming it",
			template: `{{ required "set it" .Values.team }}{{ .Values.x | required "set it" }}`,
			want:     map[string]interface{}{"team": ".Values.team", "x": ".Values.x"},
		},
		{
			name:     "required also stops at an empty string",
			defaults: map[string]interface{}{"team": ""},
			template: `{{ required "set it" .Values.team }}`,
			want:     map[string]interface{}{"team": ".Values.team"},
		},
		{
			name:     "a string a function takes is empty, a boolean false, a map empty",
			template: `{{ .Values.digest | trunc -64 }}{{ ternary "a" "b" .Values.arm }}{{ hasKey .Values.images "k" }}`,
			want: map[string]interface{}{
				"digest": "", "arm": false, "images": map[string]interface{}{},
			},
		},
		{
			name:     "a function taking anything leaves the value absent",
			template: `{{ default "x" .Values.name }}{{ quote .Values.other }}{{ toYaml .Values.res }}`,
			want:     map[string]interface{}{},
		},
		{
			name:     "a path read with fields stays a map",
			template: `{{ .Values.a | trunc 3 }}{{ .Values.a.b }}`,
			want:     map[string]interface{}{"a": map[string]interface{}{}},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ch := testChart(tc.defaults, map[string]string{"t.yaml": tc.template})
			vals := map[string]interface{}{}
			got, err := withDeployTimeValues(ch, vals)
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
			require.Empty(t, vals, "the values given are not modified")
		})
	}
}

func TestWithDeployTimeValues_Dependencies(t *testing.T) {
	// A library's helper runs with the context of whichever chart includes it.
	lib := testChart(nil, map[string]string{"_h.tpl": `{{ define "lib.x" }}{{ .Values.image.tag | trunc 5 }}{{ .Values.global.oci.registry }}{{ end }}`})
	lib.Metadata.Name = "lib"
	parent := testChart(nil, map[string]string{"t.yaml": `{{ include "lib.x" . }}`}, lib)
	parent.Metadata.Dependencies = []*chart.Dependency{{Name: "lib"}}

	got, err := withDeployTimeValues(parent, map[string]interface{}{})
	require.NoError(t, err)
	// The parent's values, where the helper reads them, and the library's own.
	require.Equal(t, map[string]interface{}{
		"image":  map[string]interface{}{"tag": ""},
		"global": map[string]interface{}{"oci": map[string]interface{}{}},
		"lib": map[string]interface{}{
			"image": map[string]interface{}{"tag": ""},
		},
	}, got)

	// Helm keys the values of an aliased dependency by its alias.
	parent.Metadata.Dependencies = []*chart.Dependency{{Name: "lib", Alias: "first"}, {Name: "lib", Alias: "second"}}
	got, err = withDeployTimeValues(parent, map[string]interface{}{})
	require.NoError(t, err)
	require.Contains(t, got, "first")
	require.Contains(t, got, "second")
	require.NotContains(t, got, "lib")
}

func TestWithDeployTimeValues_Deterministic(t *testing.T) {
	ch := testChart(nil, map[string]string{
		"a.yaml": `{{ .Values.x.y }}{{ .Values.z.w }}{{ required "r" .Values.q }}{{ .Values.d | trunc 2 }}`,
		"b.yaml": `{{ .Values.m.n.o }}{{ ternary 1 2 .Values.flag }}`,
	})
	first, err := withDeployTimeValues(ch, map[string]interface{}{})
	require.NoError(t, err)
	for range 20 {
		again, err := withDeployTimeValues(ch, map[string]interface{}{})
		require.NoError(t, err)
		require.Equal(t, first, again)
	}
}

// What the charts already define is never replaced by a completion, whatever
// the dependency is called and wherever a global is set.
func TestWithDeployTimeValues_KeepsWhatChartsDefine(t *testing.T) {
	lib := testChart(
		map[string]interface{}{
			"image":  map[string]interface{}{"tag": "stable"},
			"global": map[string]interface{}{"enabled": true},
		},
		map[string]string{"t.yaml": `{{ .Values.image.tag | trunc 5 }}{{ ternary 1 2 .Values.global.enabled }}{{ .Values.missing.x }}`})
	lib.Metadata.Name = "lib"
	parent := testChart(nil, map[string]string{"t.yaml": `x`}, lib)
	parent.Metadata.Dependencies = []*chart.Dependency{{Name: "lib", Alias: "first"}}

	got, err := withDeployTimeValues(parent, map[string]interface{}{})
	require.NoError(t, err)
	first, _ := got["first"].(map[string]interface{})
	image, _ := first["image"].(map[string]interface{})
	require.NotContains(t, image, "tag", "the aliased dependency's own default stands")
	require.NotContains(t, got, "global", "a global a dependency sets is not set again above it")
	require.Contains(t, first, "missing", "what is missing is still completed")
}

// Reads of one path with types no value satisfies are settled the same way
// on every run.
func TestWithDeployTimeValues_ConflictingTypesAreStable(t *testing.T) {
	ch := testChart(nil, map[string]string{"a.yaml": strings.Repeat(
		`{{ define "h1" }}{{ .Values.x | trunc 3 }}{{ end }}{{ define "h2" }}{{ ternary 1 2 .Values.x }}{{ end }}{{ define "h3" }}{{ .Values.x | trunc 2 }}{{ end }}`, 1)})
	first, err := withDeployTimeValues(ch, map[string]interface{}{})
	require.NoError(t, err)
	for range 50 {
		again, err := withDeployTimeValues(ch, map[string]interface{}{})
		require.NoError(t, err)
		require.Equal(t, first, again)
	}
}
