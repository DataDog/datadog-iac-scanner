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

func TestWorkspaceVerify(t *testing.T) {
	for name, change := range map[string]func(t *testing.T, repo string){
		"untouched": func(*testing.T, string) {},
		"changed": func(t *testing.T, repo string) {
			require.NoError(t, os.WriteFile(filepath.Join(repo, "main.tf"), []byte("changed"), 0o600))
		},
		"added": func(t *testing.T, repo string) {
			require.NoError(t, os.WriteFile(filepath.Join(repo, "app", "extra.tf"), nil, 0o600))
		},
		"removed": func(t *testing.T, repo string) {
			require.NoError(t, os.Remove(filepath.Join(repo, "main.tf")))
		},
		"relinked": func(t *testing.T, repo string) {
			require.NoError(t, os.Remove(filepath.Join(repo, "link")))
			require.NoError(t, os.Symlink("app", filepath.Join(repo, "link")))
		},
		"skipped path written": func(t *testing.T, repo string) {
			require.NoError(t, os.WriteFile(filepath.Join(repo, "out", "result.json"), nil, 0o600))
		},
	} {
		t.Run(name, func(t *testing.T) {
			repo := t.TempDir()
			require.NoError(t, os.MkdirAll(filepath.Join(repo, "app"), 0o700))
			require.NoError(t, os.MkdirAll(filepath.Join(repo, "out"), 0o700))
			require.NoError(t, os.WriteFile(filepath.Join(repo, "main.tf"), []byte("resource"), 0o600))
			require.NoError(t, os.WriteFile(filepath.Join(repo, "app", "cdk.json"), []byte("{}"), 0o600))
			require.NoError(t, os.Symlink("main.tf", filepath.Join(repo, "link")))

			w, err := NewWorkspace(repo, t.TempDir(), "out")
			require.NoError(t, err)
			defer func() { require.NoError(t, w.Remove()) }()
			copied, err := os.ReadFile(filepath.Join(w.Root, "app", "cdk.json"))
			require.NoError(t, err)
			require.Equal(t, "{}", string(copied))

			// What runs in the copy never touches the repository.
			require.NoError(t, os.WriteFile(filepath.Join(w.Root, "main.tf"), []byte("in the copy"), 0o600))

			change(t, repo)
			err = w.Verify()
			if name == "untouched" || name == "skipped path written" {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, ErrRepositoryModified)
			}
		})
	}
}

func TestWorkspaceLinks(t *testing.T) {
	repo := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(repo, "main.tf"), nil, 0o600))
	require.NoError(t, os.Symlink(filepath.Join(repo, "main.tf"), filepath.Join(repo, "absolute")))
	require.NoError(t, os.Symlink("main.tf", filepath.Join(repo, "relative")))
	outside := t.TempDir()
	require.NoError(t, os.Symlink(outside, filepath.Join(repo, "outside")))

	w, err := NewWorkspace(repo, t.TempDir(), "")
	require.NoError(t, err)
	defer func() { require.NoError(t, w.Remove()) }()
	for name, want := range map[string]string{
		// A link into the repository points into the copy, never the repository.
		"absolute": filepath.Join(w.Root, "main.tf"),
		"relative": "main.tf",
		"outside":  outside,
	} {
		got, err := os.Readlink(filepath.Join(w.Root, name))
		require.NoError(t, err)
		require.Equal(t, want, got, name)
	}
}
