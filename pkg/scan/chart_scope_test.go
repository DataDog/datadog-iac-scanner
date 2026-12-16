package scan

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// An archive member is named at the path it renders at, under each alias of its chart; one
// escaping the charts folder is skipped.
func TestArchiveMembers(t *testing.T) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, name := range []string{"dep/Chart.yaml", "dep/templates/cm.yaml", "../escape.yaml", "/abs.yaml"} {
		require.NoError(t, tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: 1, Typeflag: tar.TypeReg}))
		_, err := tw.Write([]byte("x"))
		require.NoError(t, err)
	}
	require.NoError(t, tw.Close())
	require.NoError(t, gz.Close())
	chartsDir := filepath.Join(t.TempDir(), "charts")
	require.NoError(t, os.MkdirAll(chartsDir, 0o755))
	archive := filepath.Join(chartsDir, "dep-0.1.0.tgz")
	require.NoError(t, os.WriteFile(archive, buf.Bytes(), 0o600))

	require.Equal(t, []string{
		filepath.Join(chartsDir, "dep", "Chart.yaml"),
		filepath.Join(chartsDir, "dep", "templates", "cm.yaml"),
	}, archiveMembers(archive, chartsDir, nil))
	require.Equal(t, []string{
		filepath.Join(chartsDir, "cache", "Chart.yaml"),
		filepath.Join(chartsDir, "queue", "Chart.yaml"),
		filepath.Join(chartsDir, "cache", "templates", "cm.yaml"),
		filepath.Join(chartsDir, "queue", "templates", "cm.yaml"),
	}, archiveMembers(archive, chartsDir, map[string][]string{"dep": {"cache", "queue"}}), "aliases")
	require.Empty(t, archiveMembers(filepath.Join(chartsDir, "missing.tgz"), chartsDir, nil))
}
