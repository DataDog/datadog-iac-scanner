package pathutil

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRegularFileWithin(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "root")
	file := filepath.Join(root, "a", "f.json")
	outside := filepath.Join(dir, "outside.json")
	require.NoError(t, os.MkdirAll(filepath.Dir(file), 0o755))
	require.NoError(t, os.WriteFile(file, []byte("{}"), 0o600))
	require.NoError(t, os.WriteFile(outside, []byte("{}"), 0o600))
	require.NoError(t, os.Symlink(file, filepath.Join(root, "in.json")))
	require.NoError(t, os.Symlink(outside, filepath.Join(root, "out.json")))

	require.NoError(t, RegularFileWithin(root, file))
	require.NoError(t, RegularFileWithin(root, filepath.Join(root, "in.json")))
	require.Error(t, RegularFileWithin(root, filepath.Join(root, "out.json")))
	require.Error(t, RegularFileWithin(root, outside))
	require.Error(t, RegularFileWithin(root, filepath.Join(root, "a")))
	require.Error(t, RegularFileWithin(root, filepath.Join(root, "missing.json")))
}
