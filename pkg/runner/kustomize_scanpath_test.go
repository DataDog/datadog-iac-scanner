package runner

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestScanPath(t *testing.T) {
	repo := filepath.FromSlash("/private/var/repo")
	link := filepath.FromSlash("/var/repo")
	name, ok := scanPath(link, repo, filepath.FromSlash("/private/var/repo/app/kustomization.yaml"))
	require.True(t, ok)
	require.Equal(t, filepath.FromSlash("/var/repo/app/kustomization.yaml"), name)

	name, ok = scanPath(link, repo, repo)
	require.True(t, ok)
	require.Equal(t, link, name)

	for _, outside := range []string{"/private/var/other/k.yaml", "/private/var/repo-x/k.yaml", "/etc/k.yaml"} {
		_, ok = scanPath(link, repo, filepath.FromSlash(outside))
		require.False(t, ok, outside)
	}
	// A directory named like a parent traversal is inside the repository.
	name, ok = scanPath(link, repo, filepath.FromSlash("/private/var/repo/..a/k.yaml"))
	require.True(t, ok)
	require.Equal(t, filepath.FromSlash("/var/repo/..a/k.yaml"), name)
}
