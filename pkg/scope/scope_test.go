/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package scope

import (
	"path/filepath"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/engine/provider"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/stretchr/testify/require"
)

func TestExcludes(t *testing.T) {
	root := t.TempDir()
	filter, err := provider.ExpandPathFilter(nil, []string{filepath.Join(root, "infra")})
	require.NoError(t, err)
	var none *Scope
	require.False(t, none.Excludes("anything"), "a nil scope excludes nothing")
	require.False(t, New(nil, nil, nil, nil, root).Excludes("anything"), "no filter, nothing excluded")

	s := New(filter, nil, filter, model.NewPlanDir(root, filepath.Join(root, "plans")), root)
	require.False(t, s.Excludes(filepath.Join(root, "infra", "main.tf")))
	require.True(t, s.Excludes(filepath.Join(root, "modules", "main.tf")))
	require.False(t, s.Excludes("infra/main.tf"), "a relative path is resolved against the repository")
	require.True(t, s.Excludes("modules/main.tf"))
	require.False(t, s.Excludes(filepath.Join(root, "plans", "tfplan.json")), "plans under the plan dir are in scope")
	require.True(t, s.Excludes(filepath.Join(root, "plans", "extra.tf")), "other files there keep the filters")
	require.False(t, s.Excludes("infra/main.tf"), "the cached decision")
	require.True(t, s.Excludes(filepath.Join(root, "plans", "main.tofu.json")), "an OpenTofu configuration is not a plan")

	fetched := filepath.Join(root, ".terraform", "modules", "vpc")
	require.True(t, s.Excludes(filepath.Join(fetched, "main.tf")))
	s.SetExternalPaths([]string{fetched})
	require.False(t, s.Excludes(filepath.Join(fetched, "main.tf")), "a fetched module matches no filter")
	require.True(t, s.IsExternal(filepath.Join(fetched, "main.tf")))

	// A rendered file of a packaged chart is known by its virtual path and its archive.
	ignore, err := provider.ExpandPathFilter([]string{filepath.Join(root, "charts", "dep.tgz")}, nil)
	require.NoError(t, err)
	ignored := New(ignore, ignore, ignore, nil, root)
	rendered := filepath.Join(root, "charts", "dep", "templates", "deployment.yaml")
	require.False(t, ignored.Excludes(rendered))
	require.True(t, ignored.Excludes(rendered, filepath.Join(root, "charts", "dep.tgz")), "an ignored archive excludes its rendered files")
}

// A chart's render failure is hidden only when ignore-paths excludes the chart.
func TestExcludesChart(t *testing.T) {
	for name, tc := range map[string]struct {
		ignore []string
		only   []string
		out    bool
	}{
		"no filter":               {out: false},
		"chart ignored":           {ignore: []string{"apps/web"}, out: true},
		"parent folder ignored":   {ignore: []string{"apps"}, out: true},
		"only Chart.yaml ignored": {ignore: []string{"apps/web/Chart.yaml"}, out: false},
		"only-paths elsewhere":    {only: []string{"infra"}, out: false},
	} {
		t.Run(name, func(t *testing.T) {
			s := New(provider.NewPatternFilter(tc.ignore, tc.only), provider.NewPatternFilter(tc.ignore, nil), nil, nil, "")
			require.Equal(t, tc.out, s.ExcludesChart("apps/web"))
		})
	}
}

// Only a parsed plan under the plan dir is exempt from the filters, not any .json there.
func TestExcludesFindingPlanDir(t *testing.T) {
	root := t.TempDir()
	filter, err := provider.ExpandPathFilter(nil, []string{filepath.Join(root, "infra")})
	require.NoError(t, err)
	s := New(filter, nil, filter, model.NewPlanDir(root, filepath.Join(root, "plans")), root)
	path := filepath.Join(root, "plans", "deploy.json")
	v := &model.Vulnerability{FileName: path}

	plan := &model.FileMetadata{FilePath: path, Kind: model.KindTerraformPlan}
	require.False(t, s.ExcludesFinding(plan, v))
	other := &model.FileMetadata{FilePath: path, Kind: model.KindJSON}
	require.True(t, s.ExcludesFinding(other, v))
}

// An overlay renders unless the filters exclude its folder.
func TestRendersOverlay(t *testing.T) {
	root := t.TempDir()
	var none *Scope
	require.True(t, none.RendersOverlay("apps/web"))
	s := New(nil, nil, nil, nil, root)
	require.True(t, s.RendersOverlay("apps/web"), "no render filter renders all")
	s.SetRenderFilter(provider.NewPathFilter([]string{filepath.Join(root, "legacy")}, []string{filepath.Join(root, "apps", "web", "templates")}))
	require.True(t, s.RendersOverlay("apps/web"), "an only path inside the chart")
	require.False(t, s.RendersOverlay("apps/api"), "outside every only path")
	require.False(t, s.RendersOverlay("legacy/web"), "ignored")

	s.SetRenderFilter(provider.NewLexicalPathFilter([]string{"**/Chart.yaml"}, nil))
	require.True(t, s.RendersOverlay(filepath.Join(root, "overlays", "prod")), "an ignored Chart.yaml is not an overlay's")
}
