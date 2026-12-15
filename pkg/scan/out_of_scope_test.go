package scan

import (
	"path/filepath"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/engine/provider"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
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
