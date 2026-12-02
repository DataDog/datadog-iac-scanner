package pathutil

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestStatWithin(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "root")
	file := filepath.Join(root, "a", "f.json")
	outside := filepath.Join(dir, "outside.json")
	require.NoError(t, os.MkdirAll(filepath.Dir(file), 0o755))
	require.NoError(t, os.WriteFile(file, []byte("{}"), 0o600))
	require.NoError(t, os.WriteFile(outside, []byte("{}"), 0o600))
	require.NoError(t, os.Symlink(file, filepath.Join(root, "in.json")))
	require.NoError(t, os.Symlink(outside, filepath.Join(root, "out.json")))

	info, err := StatWithin(root, filepath.Join(root, "in.json"))
	require.NoError(t, err)
	require.True(t, info.Mode().IsRegular())
	info, err = StatWithin(root, filepath.Join(root, "a"))
	require.NoError(t, err)
	require.True(t, info.IsDir())
	for _, p := range []string{filepath.Join(root, "out.json"), outside, filepath.Join(root, "missing.json")} {
		_, err := StatWithin(root, p)
		require.Error(t, err, p)
	}
}
