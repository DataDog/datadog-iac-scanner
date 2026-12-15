package scan

import (
	"path/filepath"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/engine/provider"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/modules/modulegraph"
	"github.com/stretchr/testify/require"
)

func TestOutOfScopeFunc(t *testing.T) {
	root := t.TempDir()
	filter, err := provider.ExpandPathFilter(nil, []string{filepath.Join(root, "infra")})
	require.NoError(t, err)
	require.Nil(t, outOfScopeFunc(nil, nil, root), "no filter, nothing out of scope")

	out := outOfScopeFunc(filter, model.NewPlanDir(root, filepath.Join(root, "plans")), root)
	require.False(t, out(filepath.Join(root, "infra", "main.tf")))
	require.True(t, out(filepath.Join(root, "modules", "main.tf")))
	require.False(t, out("infra/main.tf"), "a relative path is resolved against the repository")
	require.True(t, out("modules/main.tf"))
	require.False(t, out(filepath.Join(root, "plans", "tfplan.json")), "plans under the plan dir are in scope")
	require.True(t, out(filepath.Join(root, "plans", "extra.tf")), "other files there keep the filters")
	require.False(t, out("infra/main.tf"), "the cached decision")
	require.True(t, out(filepath.Join(root, "plans", "main.tofu.json")), "an OpenTofu configuration is not a plan")

	// A rendered file of a packaged chart is known by its virtual path and its archive.
	ignore, err := provider.ExpandPathFilter([]string{filepath.Join(root, "charts", "dep.tgz")}, nil)
	require.NoError(t, err)
	outIgnored := outOfScopeFunc(ignore, nil, root)
	rendered := filepath.Join(root, "charts", "dep", "templates", "deployment.yaml")
	require.False(t, outIgnored(rendered))
	require.True(t, outIgnored(rendered, filepath.Join(root, "charts", "dep.tgz")), "an ignored archive excludes its rendered files")
}

// A chart's render failure is in scope when any file of the chart is, in content-push scans too.
func TestChartOutOfScope(t *testing.T) {
	paths := []string{"chart/Chart.yaml", "chart/templates/cm.yaml", "other/main.tf"}
	for name, tc := range map[string]struct {
		ignore, only []string
		out          bool
	}{
		"no filter":                     {out: false},
		"only-paths naming a template":  {only: []string{"chart/templates/cm.yaml"}, out: false},
		"only Chart.yaml ignored":       {ignore: []string{"chart/Chart.yaml"}, out: false},
		"chart ignored":                 {ignore: []string{"chart"}, out: true},
		"only-paths globbing .tf files": {only: []string{"**/*.tf"}, out: true},
	} {
		t.Run(name, func(t *testing.T) {
			c := &Client{inMemory: true, inMemoryPaths: paths}
			c.outOfScope = outOfScopeFunc(provider.NewPatternFilter(tc.ignore, tc.only), nil, "")
			require.Equal(t, tc.out, c.chartOutOfScope()("chart"))
		})
	}
}

// A failure in a fetched module is kept even when its cache lies in an excluded repository folder.
func TestInScopeModuleFailures(t *testing.T) {
	root := t.TempDir()
	filter, err := provider.ExpandPathFilter(nil, []string{filepath.Join(root, "main.tf")})
	require.NoError(t, err)
	c := &Client{outOfScope: outOfScopeFunc(filter, nil, root)}
	vpc := filepath.Join(root, ".terraform", "modules", "vpc")
	failures := []modulegraph.ResolutionFailure{
		{CallerFile: filepath.Join(root, "main.tf"), Source: "in-scope-root"},
		{CallerFile: filepath.Join(root, "ignored", "main.tf"), Source: "excluded-root"},
		{CallerFile: filepath.Join(vpc, "main.tf"), CallerPackageRoot: vpc, Source: "fetched"},
	}
	var kept []string
	for _, f := range c.inScopeModuleFailures(failures) {
		kept = append(kept, f.Source)
	}
	require.Equal(t, []string{"in-scope-root", "fetched"}, kept)
}
