/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package vfs

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// hiddenFilter copies what has no hidden element, plus the explicit paths.
type hiddenFilter struct{ include []string }

func (f hiddenFilter) Copies(rel string) bool {
	for _, i := range f.include {
		if rel == i || strings.HasPrefix(rel, i+"/") {
			return true
		}
	}
	for _, part := range strings.Split(rel, "/") {
		if strings.HasPrefix(part, ".") {
			return false
		}
	}
	return true
}

func (f hiddenFilter) Traverses(rel string) bool {
	if f.Copies(rel) {
		return true
	}
	for _, i := range f.include {
		if strings.HasPrefix(i, rel+"/") {
			return true
		}
	}
	return false
}

var wcFiles = map[string]string{
	"mod/main.tf":        "base-main",
	"mod/shared.tf":      "base-shared",
	"mod/sub/s.tf":       "base-sub",
	"unit/main.tf":       "unit-main",
	"unit/extra.tf":      "unit-extra",
	"unit/.hidden.tf":    "unit-hidden",
	"unit/sub/s.tf":      "unit-sub",
	"unit/sub/n.tf":      "unit-n",
	"unit/newdir/x.tf":   "unit-x",
	"unit/.keep/inc.tf":  "unit-inc",
	"unit/.keep/skip.tf": "unit-skip",
	"unit/.other/z.tf":   "unit-z",
	"outside/secret.tf":  "secret",
	"elsewhere/a.tf":     "a",
}

type wcCase struct {
	name       string
	root       string
	base       FS
	symlinks   bool
	dir, extra string
}

func wcCases(t *testing.T) []wcCase {
	disk, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	for p, c := range wcFiles {
		full := filepath.Join(disk, p)
		require.NoError(t, os.MkdirAll(filepath.Dir(full), 0o755))
		require.NoError(t, os.WriteFile(full, []byte(c), 0o600))
	}
	require.NoError(t, os.Symlink(filepath.Join(disk, "outside/secret.tf"), filepath.Join(disk, "unit/escape.tf")))
	require.NoError(t, os.Symlink("../outside", filepath.Join(disk, "unit/escapedir")))
	require.NoError(t, os.Symlink("extra.tf", filepath.Join(disk, "unit/inlink.tf")))

	mem := map[string][]byte{}
	for p, c := range wcFiles {
		mem["/ws/"+p] = []byte(c)
	}
	return []wcCase{
		{name: "disk", root: disk, base: DiskFS{}, symlinks: true, dir: filepath.Join(disk, "mod"), extra: filepath.Join(disk, "unit")},
		{name: "memfs", root: "/ws", base: NewMemFS(mem), dir: "/ws/mod", extra: "/ws/unit"},
		{name: "overlay", root: "/ws", base: mustOverlay(t, NewMemFS(nil), asBytes(wcFiles, "/ws/")), dir: "/ws/mod", extra: "/ws/unit"},
	}
}

func asBytes(files map[string]string, prefix string) map[string][]byte {
	out := map[string][]byte{}
	for p, c := range files {
		out[prefix+p] = []byte(c)
	}
	return out
}

func (c wcCase) view() *WorkingCopy {
	return NewWorkingCopy(c.base, c.dir, c.extra, hiddenFilter{include: []string{".keep/inc.tf"}}, "wc")
}

func entryNames(t *testing.T, fsys FS, dir string) []string {
	entries, err := fsys.ReadDir(dir)
	require.NoError(t, err)
	return names(entries)
}

func TestWorkingCopy_Reads(t *testing.T) {
	for _, c := range wcCases(t) {
		t.Run(c.name, func(t *testing.T) {
			v := c.view()
			read := func(rel string) string {
				b, err := v.ReadFile(filepath.Join(c.dir, rel))
				require.NoError(t, err, rel)
				return string(b)
			}
			require.Equal(t, "unit-main", read("main.tf"), "an extra file wins")
			require.Equal(t, "base-shared", read("shared.tf"))
			require.Equal(t, "unit-extra", read("extra.tf"))
			require.Equal(t, "unit-sub", read("sub/s.tf"), "nested paths follow the same rule")
			require.Equal(t, "unit-n", read("sub/n.tf"))
			require.Equal(t, "unit-x", read("newdir/x.tf"))
			require.Equal(t, "unit-inc", read(".keep/inc.tf"), "a hidden path the filter includes")
			for _, rel := range []string{".hidden.tf", ".keep/skip.tf", "escape.tf"} {
				_, err := v.ReadFile(filepath.Join(c.dir, rel))
				require.ErrorIs(t, err, fs.ErrNotExist, rel)
			}
			// The base is untouched and outside dir nothing changes.
			b, err := c.base.ReadFile(filepath.Join(c.dir, "main.tf"))
			require.NoError(t, err)
			require.Equal(t, "base-main", string(b))
			b, err = v.ReadFile(filepath.Join(c.root, "elsewhere/a.tf"))
			require.NoError(t, err)
			require.Equal(t, "a", string(b))
			_, err = v.ReadFile(filepath.Join(c.root, "unit/extra.tf"))
			require.NoError(t, err, "extraDir stays readable at its own path")
			_, err = v.ReadFile(filepath.Join(c.root, "elsewhere/extra.tf"))
			require.ErrorIs(t, err, fs.ErrNotExist)
		})
	}
}

func TestWorkingCopy_StatAndListings(t *testing.T) {
	for _, c := range wcCases(t) {
		t.Run(c.name, func(t *testing.T) {
			v := c.view()
			info, err := v.Stat(filepath.Join(c.dir, "extra.tf"))
			require.NoError(t, err)
			require.Equal(t, int64(len("unit-extra")), info.Size())
			info, err = v.Stat(filepath.Join(c.dir, "newdir"))
			require.NoError(t, err)
			require.True(t, info.IsDir())
			_, err = v.Stat(filepath.Join(c.dir, ".hidden.tf"))
			require.ErrorIs(t, err, fs.ErrNotExist)
			dirInfo, ok := DirInfo(v, filepath.Join(c.dir, "newdir"))
			if c.name != "disk" {
				require.True(t, ok)
				require.True(t, dirInfo.IsDir())
				dirInfo, ok = DirInfo(v, filepath.Join(c.dir, "sub"))
				require.True(t, ok, "a directory only the base has")
				require.True(t, dirInfo.IsDir())
				_, ok = DirInfo(v, filepath.Join(c.dir, ".other"))
				require.False(t, ok)
			}
			_, err = v.Stat(filepath.Join(c.dir, ".other"))
			require.ErrorIs(t, err, fs.ErrNotExist, "a hidden directory nothing includes")

			want := []string{".keep", "extra.tf", "main.tf", "newdir", "shared.tf", "sub"}
			if c.symlinks {
				want = []string{".keep", "extra.tf", "inlink.tf", "main.tf", "newdir", "shared.tf", "sub"}
			}
			require.Equal(t, want, entryNames(t, v, c.dir))
			unrecorded, err := ReadDirUnrecorded(v, c.dir)
			require.NoError(t, err)
			require.Equal(t, want, names(unrecorded))
			require.Equal(t, []string{"n.tf", "s.tf"}, entryNames(t, v, filepath.Join(c.dir, "sub")))
			require.Equal(t, []string{"x.tf"}, entryNames(t, v, filepath.Join(c.dir, "newdir")))
			require.Equal(t, []string{"inc.tf"}, entryNames(t, v, filepath.Join(c.dir, ".keep")))
			require.Equal(t, []string{"main.tf", "shared.tf", "sub"}, entryNames(t, c.base, c.dir), "the base is not changed")
			// Outside dir, the base's listing.
			require.Equal(t, entryNames(t, c.base, filepath.Join(c.root, "elsewhere")), entryNames(t, v, filepath.Join(c.root, "elsewhere")))
			_, err = v.ReadDir(filepath.Join(c.root, "missing"))
			require.ErrorIs(t, err, fs.ErrNotExist)
		})
	}
}

func TestWorkingCopy_ListedEntriesAreTheirKindAfterSymlinks(t *testing.T) {
	c := wcCases(t)[0]
	entries, err := c.view().ReadDir(c.dir)
	require.NoError(t, err)
	for _, e := range entries {
		if e.Name() == "inlink.tf" {
			require.True(t, e.Type().IsRegular(), "a confined symlink reads as its target")
			info, err := e.Info()
			require.NoError(t, err)
			require.Equal(t, int64(len("unit-extra")), info.Size())
			return
		}
	}
	t.Fatal("inlink.tf is not listed")
}

func TestWorkingCopy_RefusesSymlinksLeavingExtraDir(t *testing.T) {
	c := wcCases(t)[0]
	v := c.view()
	for _, rel := range []string{"escape.tf", "escapedir/secret.tf", "escapedir"} {
		_, err := v.ReadFile(filepath.Join(c.dir, rel))
		require.Error(t, err, rel)
		_, err = v.Stat(filepath.Join(c.dir, rel))
		require.Error(t, err, rel)
		require.Equal(t, filepath.Join(c.dir, rel), v.Source(filepath.Join(c.dir, rel)), rel)
	}
	require.NotContains(t, entryNames(t, v, c.dir), "escape.tf")
	require.NotContains(t, entryNames(t, v, c.dir), "escapedir")
	got, err := v.Glob(filepath.Join(c.dir, "*"))
	require.NoError(t, err)
	require.NotContains(t, got, filepath.Join(c.dir, "escape.tf"))
	require.NotContains(t, got, filepath.Join(c.dir, "escapedir"))
}

func TestWorkingCopy_Capabilities(t *testing.T) {
	for _, c := range wcCases(t) {
		t.Run(c.name, func(t *testing.T) {
			v := c.view()
			at := func(root, rel string) string { return filepath.Join(root, rel) }
			require.Equal(t, at(c.extra, "main.tf"), Source(v, at(c.dir, "main.tf")))
			require.Equal(t, at(c.extra, "sub/n.tf"), Source(v, at(c.dir, "sub/n.tf")))
			require.Equal(t, at(c.extra, "newdir"), Source(v, at(c.dir, "newdir")))
			require.Equal(t, at(c.dir, "shared.tf"), Source(v, at(c.dir, "shared.tf")))
			require.Equal(t, at(c.dir, "sub"), Source(v, at(c.dir, "sub")), "a directory both have is the base's")
			require.Equal(t, at(c.root, "elsewhere/a.tf"), Source(v, at(c.root, "elsewhere/a.tf")))

			real, err := RealPath(v, at(c.dir, "main.tf"))
			require.NoError(t, err)
			require.Equal(t, at(c.extra, "main.tf"), real)
			real, err = RealPath(v, at(c.dir, "shared.tf"))
			require.NoError(t, err)
			require.Equal(t, at(c.dir, "shared.tf"), real)
			if c.symlinks {
				real, err = RealPath(v, at(c.dir, "inlink.tf"))
				require.NoError(t, err)
				require.Equal(t, at(c.extra, "extra.tf"), real, "the real path of the source")
			}
			require.Equal(t, IsInMemory(c.base), IsInMemory(v))
			require.Equal(t, "2:wc|", ViewID(v))
			require.Equal(t, "2:wc|"+ViewID(c.base), ViewID(v))
			require.Equal(t, c.root, mustAbs(t, v, c.root))
		})
	}
}

func mustAbs(t *testing.T, fsys FS, p string) string {
	abs, err := fsys.Abs(p)
	require.NoError(t, err)
	return abs
}

func TestWorkingCopy_ViewIDCombinesWithTheBase(t *testing.T) {
	inner := NewWorkingCopy(NewMemFS(nil), "/a", "/b", hiddenFilter{}, "in")
	outer := NewWorkingCopy(inner, "/a", "/c", hiddenFilter{}, "out")
	require.Equal(t, "2:in|", ViewID(inner))
	require.Equal(t, "3:out|2:in|", ViewID(outer))
	require.NotEqual(t, ViewID(outer), ViewID(NewWorkingCopy(NewWorkingCopy(NewMemFS(nil), "/a", "/b", hiddenFilter{}, "out"), "/a", "/c", hiddenFilter{}, "in")))
	require.Equal(t, "3:out|2:in|", ViewID(wrapped(mustOverlay(t, outer, nil))))
}

func TestWorkingCopy_RecordsNoMissForTheMergedDirectory(t *testing.T) {
	mem := NewMemFS(map[string][]byte{"/ws/unit/a.tf": []byte("a")})
	v := NewWorkingCopy(mem, "/ws/mod", "/ws/unit", hiddenFilter{}, "wc")
	entries, err := v.ReadDir("/ws/mod")
	require.NoError(t, err)
	require.Equal(t, []string{"a.tf"}, names(entries), "a module directory only the unit fills exists")
	_, err = v.ReadFile("/ws/mod/a.tf")
	require.NoError(t, err)
	require.Empty(t, mem.MissingFiles())
	_, err = v.ReadDir("/ws/nowhere")
	require.Error(t, err)
	require.Equal(t, []string{"/ws/nowhere"}, mem.MissingFiles(), "an unknown directory still escalates")
}

func TestWorkingCopy_Glob(t *testing.T) {
	for _, c := range wcCases(t) {
		t.Run(c.name, func(t *testing.T) {
			// MemFS answers with forward slashes, the disk with native separators.
			v := c.view()
			j := func(root string, rel ...string) []string {
				out := make([]string, len(rel))
				for i, r := range rel {
					out[i] = filepath.Join(root, r)
				}
				return out
			}
			got, err := v.Glob(filepath.Join(c.dir, "*.tf"))
			require.NoError(t, err)
			want := j(c.dir, "extra.tf", "main.tf", "shared.tf")
			if c.symlinks {
				want = j(c.dir, "extra.tf", "inlink.tf", "main.tf", "shared.tf")
			}
			require.Equal(t, slashed(want...), slashed(got...))
			got, err = v.Glob(filepath.Join(c.dir, "sub", "*.tf"))
			require.NoError(t, err)
			require.Equal(t, slashed(j(c.dir, "sub/n.tf", "sub/s.tf")...), slashed(got...))
			got, err = v.Glob(filepath.Join(c.dir, "newdir", "*"))
			require.NoError(t, err)
			require.Equal(t, slashed(j(c.dir, "newdir/x.tf")...), slashed(got...))
			if c.name != "memfs" { // MemFS globs files only
				got, err = v.Glob(filepath.Join(c.dir, ".*"))
				require.NoError(t, err)
				require.Equal(t, slashed(j(c.dir, ".keep")...), slashed(got...))
			}
			got, err = v.Glob(filepath.Join(c.root, "elsewhere", "*.tf"))
			require.NoError(t, err)
			require.Equal(t, slashed(j(c.root, "elsewhere/a.tf")...), slashed(got...), "outside dir is the base's")
			_, err = v.Glob(filepath.Join(c.dir, "[x"))
			require.Error(t, err)
		})
	}
}

func TestWorkingCopy_GlobKeepsRelativePatternForm(t *testing.T) {
	c := wcCases(t)[0]
	chdir(t, c.dir)
	got, err := c.view().Glob("*.tf")
	require.NoError(t, err)
	require.Equal(t, []string{"extra.tf", "inlink.tf", "main.tf", "shared.tf"}, got)
}

func TestWorkingCopy_NilBaseIsDisk(t *testing.T) {
	c := wcCases(t)[0]
	v := NewWorkingCopy(nil, c.dir, c.extra, hiddenFilter{}, "wc")
	b, err := v.ReadFile(filepath.Join(c.dir, "extra.tf"))
	require.NoError(t, err)
	require.Equal(t, "unit-extra", string(b))
	require.False(t, IsDisk(v))
}

func TestWorkingCopy_WrappingOrderGivesTheSameAnswers(t *testing.T) {
	c := wcCases(t)[1]
	v := c.view()
	for name, fsys := range map[string]FS{
		"bare":    v,
		"wrapper": wrapped(v),
		"overlay": mustOverlay(t, v, nil),
	} {
		require.Equal(t, filepath.Join(c.extra, "main.tf"), Source(fsys, filepath.Join(c.dir, "main.tf")), name)
		require.Equal(t, "2:wc|", ViewID(fsys), name)
		require.True(t, IsInMemory(fsys), name)
		require.True(t, RecordMissing(fsys, "/x"), name)
	}
	// A working copy over a wrapper and over an overlay sees the same files.
	for name, base := range map[string]FS{"wrapper": wrapped(c.base), "overlay": mustOverlay(t, c.base, map[string][]byte{"/ws/mod/gen.tf": []byte("g")})} {
		wc := NewWorkingCopy(base, c.dir, c.extra, hiddenFilter{}, "wc")
		require.Contains(t, entryNames(t, wc, c.dir), "extra.tf", name)
		b, err := wc.ReadFile(filepath.Join(c.dir, "main.tf"))
		require.NoError(t, err, name)
		require.Equal(t, "unit-main", string(b), name)
	}
}

func writeTree(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for p, c := range files {
		full := filepath.Join(root, p)
		require.NoError(t, os.MkdirAll(filepath.Dir(full), 0o755))
		require.NoError(t, os.WriteFile(full, []byte(c), 0o600))
	}
}

func shadowDisk(t *testing.T) (root string, v *WorkingCopy) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	writeTree(t, root, map[string]string{
		"outside/secret.txt": "secret", "outside/dir/secret.txt": "secret",
		"mod/main.tf": "m", "unit/x/y.txt": "y", "unit/d/y.txt": "y",
	})
	require.NoError(t, os.Symlink(filepath.Join(root, "outside/secret.txt"), filepath.Join(root, "mod/x")))
	require.NoError(t, os.Symlink(filepath.Join(root, "outside/dir"), filepath.Join(root, "mod/d")))
	return root, NewWorkingCopy(nil, filepath.Join(root, "mod"), filepath.Join(root, "unit"), hiddenFilter{}, "wc")
}

func TestWorkingCopy_CopiedDirectoryShadowsBaseSymlink(t *testing.T) {
	root, v := shadowDisk(t)
	x, d := filepath.Join(root, "mod/x"), filepath.Join(root, "mod/d")
	_, err := v.ReadFile(x)
	require.Error(t, err, "a served directory is not a file")
	require.NotErrorIs(t, err, fs.ErrNotExist)
	info, err := v.Stat(x)
	require.NoError(t, err)
	require.True(t, info.IsDir())
	require.Equal(t, []string{"y.txt"}, entryNames(t, v, x), "only the copied entries")
	require.Equal(t, filepath.Join(root, "unit/x"), v.Source(x))
	real, err := RealPath(v, x)
	require.NoError(t, err)
	require.Equal(t, filepath.Join(root, "unit/x"), real)
	b, err := v.ReadFile(filepath.Join(x, "y.txt"))
	require.NoError(t, err)
	require.Equal(t, "y", string(b))
	got, err := v.Glob(filepath.Join(d, "*"))
	require.NoError(t, err)
	require.Equal(t, []string{filepath.Join(d, "y.txt")}, got, "the base's symlink target is not listed")
	// Nothing below a served path comes from the base.
	for _, p := range []string{filepath.Join(d, "secret.txt"), filepath.Join(x, "more")} {
		_, err = v.ReadFile(p)
		require.ErrorIs(t, err, fs.ErrNotExist, p)
		_, err = v.Stat(p)
		require.ErrorIs(t, err, fs.ErrNotExist, p)
		_, err = v.RealPathWith(p, filepath.EvalSymlinks)
		require.Error(t, err, p)
	}
	require.Equal(t, []string{"d", "main.tf", "x"}, entryNames(t, v, filepath.Join(root, "mod")))
}

func TestWorkingCopy_CopiedDirectoryReplacesBaseFile(t *testing.T) {
	for _, name := range []string{"disk", "memfs"} {
		t.Run(name, func(t *testing.T) {
			var base FS = DiskFS{}
			root := "/ws"
			if name == "disk" {
				root, _ = filepath.EvalSymlinks(t.TempDir())
				writeTree(t, root, map[string]string{"mod/config": "file", "mod/a.tf": "a", "unit/config/settings.json": "{}"})
			} else {
				base = NewMemFS(asBytes(map[string]string{"mod/config": "file", "mod/a.tf": "a", "unit/config/settings.json": "{}"}, "/ws/"))
			}
			v := NewWorkingCopy(base, filepath.Join(root, "mod"), filepath.Join(root, "unit"), hiddenFilter{}, "wc")
			cfg := filepath.Join(root, "mod/config")
			info, err := v.Stat(cfg)
			require.NoError(t, err)
			require.True(t, info.IsDir())
			require.Equal(t, []string{"settings.json"}, entryNames(t, v, cfg))
			require.Equal(t, []string{"a.tf", "config"}, entryNames(t, v, filepath.Join(root, "mod")))
			_, err = v.ReadFile(cfg)
			require.Error(t, err)
			_, err = v.ReadDir(filepath.Join(root, "mod/a.tf"))
			if name == "disk" {
				require.Error(t, err, "a genuine error still propagates")
			}
		})
	}
}

func TestWorkingCopy_SynthesizesTheDestination(t *testing.T) {
	disk, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	writeTree(t, disk, map[string]string{"unit/a.tf": "a", "unit/.h.tf": "h", "keep/k.tf": "k"})
	files := map[string]string{"unit/a.tf": "a", "unit/.h.tf": "h", "keep/k.tf": "k"}
	for _, c := range []struct {
		name, root string
		base       FS
	}{{"disk", disk, DiskFS{}}, {"memfs", "/ws", NewMemFS(asBytes(files, "/ws/"))}} {
		t.Run(c.name, func(t *testing.T) {
			dir := filepath.Join(c.root, "deep/er/mod")
			v := NewWorkingCopy(c.base, dir, filepath.Join(c.root, "unit"), hiddenFilter{}, "wc")
			for _, p := range []string{dir, filepath.Dir(dir), filepath.Join(c.root, "deep")} {
				info, err := v.Stat(p)
				require.NoError(t, err, p)
				require.True(t, info.IsDir(), p)
				_, ok := DirInfo(v, p)
				require.True(t, ok, p)
				real, err := RealPath(v, p)
				require.NoError(t, err, p)
				require.Equal(t, p, real, p)
			}
			require.Equal(t, []string{"deep", "keep", "unit"}, entryNames(t, v, c.root))
			require.Equal(t, []string{"er"}, entryNames(t, v, filepath.Join(c.root, "deep")))
			require.Equal(t, []string{"a.tf"}, entryNames(t, v, dir))
			got, err := v.Glob(filepath.Join(c.root, "deep/*"))
			require.NoError(t, err)
			require.Equal(t, slashed(filepath.Join(c.root, "deep/er")), slashed(got...))
			// Nothing to copy: the destination stays absent.
			none := NewWorkingCopy(c.base, dir, filepath.Join(c.root, "nothing"), hiddenFilter{}, "wc")
			_, err = none.Stat(dir)
			require.ErrorIs(t, err, fs.ErrNotExist)
			_, ok := DirInfo(none, dir)
			require.False(t, ok)
		})
	}
}

// failingDirFS fails to list one directory.
type failingDirFS struct {
	Wrapper
	failing string
}

func (f failingDirFS) ReadDir(name string) ([]fs.DirEntry, error) {
	if normalize(name) == f.failing {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrPermission}
	}
	return f.Wrapper.ReadDir(name)
}

func (f failingDirFS) ReadDirUnrecorded(name string) ([]fs.DirEntry, error) {
	if normalize(name) == f.failing {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrPermission}
	}
	return f.Wrapper.ReadDirUnrecorded(name)
}

func TestWorkingCopy_PropagatesExtraListingErrors(t *testing.T) {
	mem := NewMemFS(map[string][]byte{"/ws/mod/a.tf": []byte("a"), "/ws/unit/sub/b.tf": []byte("b"), "/ws/unit/c.tf": []byte("c")})
	stub := failingDirFS{Wrapper: Wrapper{FS: mem}, failing: "/ws/unit/sub"}
	v := NewWorkingCopy(stub, "/ws/mod", "/ws/unit", hiddenFilter{}, "wc")
	_, err := v.ReadDir("/ws/mod/sub")
	require.ErrorIs(t, err, fs.ErrPermission)
	entries, err := v.ReadDir("/ws/mod")
	require.NoError(t, err)
	require.Equal(t, []string{"a.tf", "c.tf", "sub"}, names(entries))
	stub.failing = "/ws/unit"
	v = NewWorkingCopy(stub, "/ws/mod", "/ws/unit", hiddenFilter{}, "wc")
	_, err = v.ReadDir("/ws/mod")
	require.ErrorIs(t, err, fs.ErrPermission, "the root listing too")
}

func TestWorkingCopy_GlobMatchesAWildcardInTheDestinationPrefix(t *testing.T) {
	for _, c := range wcCases(t) {
		t.Run(c.name, func(t *testing.T) {
			v := c.view()
			plain, err := v.Glob(filepath.Join(c.dir, "*.tf"))
			require.NoError(t, err)
			require.Contains(t, slashed(plain...), slashed(filepath.Join(c.dir, "extra.tf"))[0])
			want := slashed(plain...)
			if c.name == "memfs" { // MemFS does not expand a wildcard directory, so only copied files show
				want = slashed(filepath.Join(c.dir, "extra.tf"), filepath.Join(c.dir, "main.tf"))
			}
			for _, pattern := range []string{
				filepath.Join(c.root, "m*", "*.tf"),
				filepath.Join(c.root, "mo?", "*.tf"),
				filepath.Join(c.root, "[m]od", "*.tf"),
			} {
				got, err := v.Glob(pattern)
				require.NoError(t, err)
				require.Equal(t, want, slashed(got...), pattern)
			}
			got, err := v.Glob(filepath.Join(c.root, "m*", "newdir", "*.tf"))
			require.NoError(t, err)
			require.Equal(t, slashed(filepath.Join(c.dir, "newdir", "x.tf")), slashed(got...))
		})
	}
}

func TestWorkingCopy_GlobIgnoresACopyWhenThePrefixDoesNotMatchTheDestination(t *testing.T) {
	for _, c := range wcCases(t) {
		t.Run(c.name, func(t *testing.T) {
			v := c.view()
			// "u*" matches the extra directory, "x*" nothing; neither matches dir.
			for _, pattern := range []string{
				filepath.Join(c.root, "u*", "*.tf"),
				filepath.Join(c.root, "x*", "*.tf"),
				filepath.Join(c.root, "mo?d", "*.tf"),
			} {
				want, err := c.base.Glob(pattern)
				require.NoError(t, err)
				got, err := v.Glob(pattern)
				require.NoError(t, err)
				require.ElementsMatch(t, slashed(want...), slashed(got...), pattern)
			}
		})
	}
}
