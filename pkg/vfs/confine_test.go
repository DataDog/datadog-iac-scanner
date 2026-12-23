/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package vfs

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestConfineRead(t *testing.T) {
	outside := t.TempDir()
	outsideFile := filepath.Join(outside, "secret.env")
	require.NoError(t, os.WriteFile(outsideFile, []byte("SECRET=1\n"), 0o600))

	repo := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(repo, ".git"), 0o700))
	sub := filepath.Join(repo, "app")
	shared := filepath.Join(repo, "shared")
	require.NoError(t, os.MkdirAll(sub, 0o700))
	require.NoError(t, os.MkdirAll(shared, 0o700))
	insideFile := filepath.Join(shared, "common.env")
	require.NoError(t, os.WriteFile(insideFile, []byte("OK=1\n"), 0o600))
	siblingFile := filepath.Join(sub, "local.env")
	require.NoError(t, os.WriteFile(siblingFile, []byte("LOCAL=1\n"), 0o600))

	escapeLink := filepath.Join(sub, "escape.env")
	require.NoError(t, os.Symlink(outsideFile, escapeLink))
	escapeDirLink := filepath.Join(sub, "escape_dir")
	require.NoError(t, os.Symlink(outside, escapeDirLink))
	internalLink := filepath.Join(sub, "internal.env")
	require.NoError(t, os.Symlink(insideFile, internalLink))

	ctx := WithReadRoot(t.Context(), repo)

	t.Run("allows files within read root", func(t *testing.T) {
		for _, target := range []string{
			siblingFile,
			insideFile,
			internalLink,
		} {
			require.NoError(t, ConfineRead(ctx, DiskFS{}, sub, target), "target=%q", target)
		}
	})

	t.Run("rejects escapes outside read root", func(t *testing.T) {
		for _, target := range []string{
			outsideFile,
			escapeLink,
			filepath.Join(escapeDirLink, "secret.env"),
			filepath.Join(escapeDirLink, "missing.env"),
		} {
			require.ErrorIs(t, ConfineRead(ctx, DiskFS{}, sub, target), ErrOutsideRoot, "target=%q", target)
		}
	})

	t.Run("falls back to repository root when context has no read root", func(t *testing.T) {
		require.NoError(t, ConfineRead(t.Context(), DiskFS{}, sub, insideFile))
		require.ErrorIs(t, ConfineRead(t.Context(), DiskFS{}, sub, outsideFile), ErrOutsideRoot)
	})

	t.Run("falls back to base dir without git or read root", func(t *testing.T) {
		standalone := t.TempDir()
		nested := filepath.Join(standalone, "nested")
		require.NoError(t, os.MkdirAll(nested, 0o700))
		parentFile := filepath.Join(standalone, "parent.env")
		require.NoError(t, os.WriteFile(parentFile, []byte("P=1\n"), 0o600))

		require.ErrorIs(t, ConfineRead(t.Context(), DiskFS{}, nested, parentFile), ErrOutsideRoot)
	})

	t.Run("handles relative roots with absolute targets and symlinks", func(t *testing.T) {
		work := t.TempDir()
		appDir := filepath.Join(work, "app")
		require.NoError(t, os.MkdirAll(appDir, 0o700))
		inApp := filepath.Join(appDir, "ok.env")
		require.NoError(t, os.WriteFile(inApp, []byte("OK=1\n"), 0o600))
		absLink := filepath.Join(appDir, "abs-link.env")
		require.NoError(t, os.Symlink(inApp, absLink))
		parentFile := filepath.Join(work, "secret.env")
		require.NoError(t, os.WriteFile(parentFile, []byte("S=1\n"), 0o600))

		t.Chdir(work)
		relCtx := WithReadRoot(t.Context(), "app")

		// Absolute target and absolute symlink inside relative root "app".
		require.NoError(t, ConfineRead(relCtx, DiskFS{}, "app", inApp))
		require.NoError(t, ConfineRead(relCtx, DiskFS{}, "app", filepath.Join("app", "abs-link.env")))
		got, err := Confine(DiskFS{}, "app", "app", inApp)
		require.NoError(t, err)
		require.Equal(t, inApp, got)
		got, err = Confine(DiskFS{}, "app", "app", "abs-link.env")
		require.NoError(t, err)
		require.Equal(t, filepath.Join("app", "abs-link.env"), got)

		// Resolved parent file "secret.env" (from filepath.Join("app", "../secret.env"))
		// must be rejected rather than re-joined under "app".
		require.ErrorIs(t, ConfineRead(relCtx, DiskFS{}, "app", "secret.env"), ErrOutsideRoot)
	})

	t.Run("in-memory FS without read root allows relative lookups", func(t *testing.T) {
		mem := NewMemFS(map[string][]byte{"app/compose.yaml": []byte(""), "shared/a.env": []byte("A=1")})
		require.NoError(t, ConfineRead(t.Context(), mem, "app", "shared/a.env"))
	})
}

// A confinement to the filesystem root serves the files below it.
func TestConfineToFilesystemRoot(t *testing.T) {
	file := filepath.Join(t.TempDir(), "a.yaml")
	require.NoError(t, os.WriteFile(file, []byte("a: 1\n"), 0o600))
	root := filepath.VolumeName(file) + string(filepath.Separator)
	_, _, ok := ConfineTo(t.Context(), DiskFS{}, root).Resolve(file)
	require.True(t, ok)
}
