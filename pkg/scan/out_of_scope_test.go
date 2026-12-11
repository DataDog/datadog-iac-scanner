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
}
