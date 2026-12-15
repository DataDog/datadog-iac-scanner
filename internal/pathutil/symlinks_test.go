package pathutil

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// EvalSymlinksCached answers as filepath.EvalSymlinks does, for any order of
// calls sharing a cache: real directories and files, relative, absolute and
// chained links to directories and files, links whose target climbs with ..,
// and missing paths under real or linked directories.
func TestEvalSymlinksCachedMatchesEvalSymlinks(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	mk := func(p string) { require.NoError(t, os.MkdirAll(filepath.Join(root, p), 0o755)) }
	ln := func(target, p string) { require.NoError(t, os.Symlink(target, filepath.Join(root, p))) }
	mk("real/a/b")
	require.NoError(t, os.WriteFile(filepath.Join(root, "real/f"), nil, 0o600))
	ln("real", "rel")
	ln(filepath.Join(root, "real/a"), "abs")
	ln("rel", "chain")
	ln("real/f", "file")
	ln("../real/a", "real/a/b/up")
	paths := []string{
		"", "real", "real/a/b", "rel/a/b", "abs/b", "chain/a", "file", "real/a/b/up/b",
		"chain/a/b/up", "missing", "rel/missing", "chain/a/missing/deeper",
	}
	for _, order := range [][]string{paths, reversed(paths)} {
		ctx := WithResolvedPathCache(context.Background())
		for _, p := range order {
			full := filepath.Join(root, p)
			want, wantErr := filepath.EvalSymlinks(full)
			got, gotErr := EvalSymlinksCached(ctx, full)
			assert.Equal(t, wantErr != nil, gotErr != nil, "%s: %v vs %v", p, wantErr, gotErr)
			assert.Equal(t, want, got, p)
		}
	}
}

func reversed(s []string) []string {
	out := make([]string, len(s))
	for i, v := range s {
		out[len(s)-1-i] = v
	}
	return out
}
