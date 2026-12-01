/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2026 Datadog, Inc.
 */
package utils

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSizeExemption(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "repo")
	write := func(p string) string {
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
		require.NoError(t, os.WriteFile(p, []byte("{}"), 0o600))
		return p
	}
	exact := write(filepath.Join(root, "exact.json"))
	nested := write(filepath.Join(root, "envs", "prod", "tfplan.json"))
	other := write(filepath.Join(root, "envs", "prod", "main.json"))
	outside := write(filepath.Join(dir, "outside.json"))
	escape := filepath.Join(root, "envs", "escape", "tfplan.json")
	require.NoError(t, os.MkdirAll(filepath.Dir(escape), 0o755))
	require.NoError(t, os.Symlink(outside, escape))
	inside := filepath.Join(root, "envs", "link", "tfplan.json")
	require.NoError(t, os.MkdirAll(filepath.Dir(inside), 0o755))
	require.NoError(t, os.Symlink(nested, inside))

	e, err := NewSizeExemption(root, []string{exact, filepath.Join(root, "**", "tfplan.json")})
	require.NoError(t, err)
	for path, want := range map[string]int{
		exact:   -1,
		nested:  -1,
		inside:  -1,
		other:   5,
		escape:  5,
		outside: 5,
	} {
		require.Equal(t, want, e.MaxFileSize(path, 5), path)
	}

	var none *SizeExemption
	require.Equal(t, 5, none.MaxFileSize(exact, 5))
}
