package scan

import (
	"context"
	"path/filepath"
	"slices"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/engine/provider"
	"github.com/DataDog/datadog-iac-scanner/pkg/scope"
	"github.com/stretchr/testify/require"
)

// Module discovery keeps the files of folders holding an in-scope file, excluded ones included.
func TestInScopeFolders(t *testing.T) {
	root := t.TempDir()
	filter, err := provider.ExpandPathFilter([]string{filepath.Join(root, "ignored"), filepath.Join(root, "app", "legacy.tf")}, nil)
	require.NoError(t, err)
	c := &Client{scope: scope.New(filter, nil, filter, nil, root)}
	files := []string{
		filepath.Join(root, "app", "main.tf"),
		filepath.Join(root, "app", "legacy.tf"),
		filepath.Join(root, "ignored", "main.tf"),
	}
	require.Equal(t, files[:2], c.inScopeFolders(slices.Clone(files)))
}

// An overlay the filters exclude is not rendered.
func TestConfigureKustomizeSourceSkipsExcludedOverlays(t *testing.T) {
	root := t.TempDir()
	app, legacy := filepath.Join(root, "app"), filepath.Join(root, "legacy")
	s := scope.New(nil, nil, nil, nil, root)
	s.SetRenderFilter(provider.NewPathFilter(nil, []string{app}))
	c := &Client{ScanParams: &Parameters{RepoPath: root}, scope: s, kustomizeRoots: []string{app, legacy}}
	fsSource, err := provider.NewFileSystemSourceProvider(context.Background(), []string{root}, nil, nil)
	require.NoError(t, err)
	require.NoError(t, c.configureKustomizeSource(fsSource, []string{root}))
	require.Equal(t, []string{app}, fsSource.Kustomize().Roots)
}
