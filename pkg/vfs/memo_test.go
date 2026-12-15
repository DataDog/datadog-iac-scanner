/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package vfs

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// countingFS counts the reads of each path that reach its FS.
type countingFS struct {
	FS
	mu    sync.Mutex
	reads map[string]int
}

func (c *countingFS) count(op, name string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reads[op+" "+name]++
}

func (c *countingFS) ReadFile(name string) ([]byte, error) {
	c.count("file", name)
	return c.FS.ReadFile(name)
}

func (c *countingFS) ListsWhole() bool { return ListsWhole(c.FS) }

func (c *countingFS) ReadDir(name string) ([]fs.DirEntry, error) {
	c.count("dir", name)
	return c.FS.ReadDir(name)
}

// On disk, a Memo answers a file its directory does not list as missing
// without opening it: the listing of a directory is the whole of it there. A
// name the listing holds in another case is read, since the disk may not tell
// cases apart. Over another FS, such as one a client pushed, whose listing
// need not be whole, every missing file is read, so the FS records it.
func TestMemoAnswersUnlistedFilesFromTheListingOnDisk(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "main.tf"), []byte("x"), 0o600))
	base := &countingFS{FS: DiskFS{}, reads: map[string]int{}}
	m := NewMemo(base)
	_, err := m.ReadFile(filepath.Join(dir, ".terraform.lock.hcl"))
	assert.ErrorIs(t, err, fs.ErrNotExist)
	_, _ = m.ReadFile(filepath.Join(dir, "MAIN.TF"))
	data, err := m.ReadFile(filepath.Join(dir, "main.tf"))
	require.NoError(t, err)
	assert.Equal(t, "x", string(data))
	assert.Equal(t, map[string]int{
		"dir " + dir: 1, "file " + filepath.Join(dir, "MAIN.TF"): 1, "file " + filepath.Join(dir, "main.tf"): 1,
	}, base.reads)
}

// On disk, a Memo resolves a path whose directory lists it as no link from the
// resolved directory, without resolving the path's elements again: siblings
// cost one resolution of their directory. A link, a name the listing lacks and
// the root of the disk are resolved by evalSymlinks, and every answer is the
// one filepath.EvalSymlinks gives.
func TestMemoRealPathFromTheListingOnDisk(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	for i := range 20 {
		require.NoError(t, os.MkdirAll(filepath.Join(root, "repo", fmt.Sprintf("root-%d", i)), 0o755))
	}
	require.NoError(t, os.Symlink("root-0", filepath.Join(root, "repo", "link")))
	var resolved []string
	eval := func(p string) (string, error) {
		resolved = append(resolved, p)
		return filepath.EvalSymlinks(p)
	}
	m := NewMemo(DiskFS{})
	for _, p := range []string{"root-0", "root-7", "root-19", "link", "missing"} {
		full := filepath.Join(root, "repo", p)
		want, wantErr := filepath.EvalSymlinks(full)
		got, gotErr := RealPathWith(m, full, eval)
		assert.Equal(t, wantErr != nil, gotErr != nil, p)
		assert.Equal(t, want, got, p)
	}
	// The elements above the siblings are resolved once each, from their own
	// listings, so evalSymlinks sees only the root of the disk.
	assert.Equal(t, []string{
		string(filepath.Separator), filepath.Join(root, "repo", "link"), filepath.Join(root, "repo", "missing"),
	}, resolved)
}
