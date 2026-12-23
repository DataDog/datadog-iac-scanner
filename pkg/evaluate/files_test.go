/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2026 Datadog, Inc.
 */
package evaluate

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestReadFileIn(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "file.json"), []byte("{}"), 0o600))
	require.NoError(t, os.Mkdir(filepath.Join(dir, "dir.json"), 0o700))
	require.NoError(t, os.Symlink("/etc/hosts", filepath.Join(dir, "outside.json")))
	require.NoError(t, os.Symlink(os.DevNull, filepath.Join(dir, "device.json")))

	data, err := ReadFileIn(dir, "file.json")
	require.NoError(t, err)
	require.Equal(t, "{}", string(data))
	for _, rel := range []string{"../x.json", "/etc/hosts", "outside.json", "device.json", "dir.json"} {
		_, err := ReadFileIn(dir, rel)
		require.Error(t, err, rel)
	}
	_, err = ReadFileIn(dir, "missing.json")
	require.ErrorIs(t, err, os.ErrNotExist)
}
