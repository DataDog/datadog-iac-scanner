package helm

import (
	"testing"

	"github.com/stretchr/testify/require"
)

const unknownPod = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n" +
	"  {{- if .Values.security.enabled }}\n  securityContext:\n    runAsNonRoot: true\n  {{- end }}\n" +
	"  hostNetwork: true\n  containers:\n  - name: c\n    image: {{ .Values.image.repository }}\n"

// A chart its own values do not render renders with the values its CI files
// set, and its findings are reported as with any values.
func TestRenderWithCIValues(t *testing.T) {
	files := map[string]string{
		"templates/pod.yaml":     unknownPod,
		"ci/default-values.yaml": "security:\n  enabled: false\nimage:\n  repository: nginx\n",
	}
	got := findResolvedBySuffix(t, renderChart(t, files), "templates/pod.yaml")
	require.False(t, got.UnknownValues)
	require.Contains(t, string(got.Content), "image: nginx")
	at := findingLocation(t, files, "templates/pod.yaml", "kind: Pod", "metadata.name={{p}}.spec.securityContext")
	require.False(t, at.DependsOnUnknown)
	require.Equal(t, 5, at.Line)
}

// A chart that renders only once the maps its templates read are created is
// scanned, but a finding that depends on what they would hold is not.
func TestUnknownValuesAreNotFlagged(t *testing.T) {
	files := map[string]string{"templates/pod.yaml": unknownPod}
	got := findResolvedBySuffix(t, renderChart(t, files), "templates/pod.yaml")
	require.True(t, got.UnknownValues)
	for key, line := range map[string]int{
		"metadata.name={{p}}.spec.hostNetwork":                 10,
		"metadata.name={{p}}.metadata.name":                    4,
		"metadata.name={{p}}.spec.securityContext":             -1,
		"metadata.name={{p}}.spec.containers.name={{c}}.image": -1,
		// The container holds an unknown: what is missing from it may
		// be there with the real values.
		"metadata.name={{p}}.spec.containers.name={{c}}.securityContext": -1,
		"metadata.name={{p}}.spec.containers.name={{c}}":                 -1,
	} {
		at := findingLocation(t, files, "templates/pod.yaml", "kind: Pod", key)
		require.Equal(t, line < 0, at.DependsOnUnknown, key)
		if line > 0 {
			require.Equal(t, line, at.Line, key)
		}
	}
}
