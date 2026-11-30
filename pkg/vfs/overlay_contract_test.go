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
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
)

func chdir(t *testing.T, dir string) {
	t.Helper()
	wd, err := os.Getwd()
	require.NoError(t, err)
	require.NoError(t, os.Chdir(dir))
	t.Cleanup(func() { require.NoError(t, os.Chdir(wd)) })
}

func TestOverlay_GlobKeepsPatternForm(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	for _, p := range []string{"a.tf", "sub/x.tf"} {
		require.NoError(t, os.MkdirAll(filepath.Dir(filepath.Join(dir, p)), 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(dir, p), []byte("disk"), 0o600))
	}
	chdir(t, dir)
	o := mustOverlay(t, DiskFS{}, map[string][]byte{
		"a.tf":                 []byte("overlay"),
		"b.tf":                 []byte("b"),
		"virtual/generated.tf": []byte("g"),
		"sub/y.tf":             []byte("y"),
	})
	for pattern, want := range map[string][]string{
		"*.tf":          {"a.tf", "b.tf"},
		"*":             {"a.tf", "b.tf", "sub", "virtual"},
		"virtual/*":     {"virtual/generated.tf"},
		"./sub/*":       {"sub/x.tf", "sub/y.tf"},
		"v*":            {"virtual"},
		"nothing/*":     nil,
		"../*/virtual":  {"../" + filepath.Base(dir) + "/virtual"},
		"../*/*.tf":     {"../" + filepath.Base(dir) + "/a.tf", "../" + filepath.Base(dir) + "/b.tf"},
		dir + "/*.tf":   {dir + "/a.tf", dir + "/b.tf"},
		dir + "/v*/*":   {dir + "/virtual/generated.tf"},
		dir + "/s*":     {dir + "/sub"},
		dir + "/*/y.tf": {dir + "/sub/y.tf"},
	} {
		got, err := o.Glob(pattern)
		require.NoError(t, err, pattern)
		// The disk answers with native separators; compare in slash form.
		require.Equal(t, slashed(want...), slashed(got...), pattern)
	}
}

func TestOverlay_GlobKeepsPatternFormInMemory(t *testing.T) {
	m := NewMemFS(map[string][]byte{"a.tf": []byte("a")})
	o := mustOverlay(t, m, map[string][]byte{"a.tf": []byte("x"), "b.tf": []byte("b"), "gen/x.tf": []byte("x")})
	for pattern, want := range map[string][]string{
		"*.tf":    {"a.tf", "b.tf"},
		"*":       {"a.tf", "b.tf", "gen"},
		"gen/*":   {"gen/x.tf"},
		"./gen/*": {"gen/x.tf"},
	} {
		got, err := o.Glob(pattern)
		require.NoError(t, err, pattern)
		require.Equal(t, want, got, pattern)
	}
}

// errBase fails reads of directories and paths with err.
type errBase struct {
	FS
	err error
}

func (b errBase) ReadDir(string) ([]fs.DirEntry, error) { return nil, b.err }
func (b errBase) Stat(string) (fs.FileInfo, error)      { return nil, b.err }

func TestOverlay_BaseErrorsOtherThanMissingPropagate(t *testing.T) {
	files := map[string][]byte{"/ws/gen.tf": []byte("g")}
	for name, err := range map[string]error{
		"permission": &fs.PathError{Op: "open", Path: "/ws", Err: syscall.EACCES},
		"io":         &fs.PathError{Op: "read", Path: "/ws", Err: syscall.EIO},
	} {
		o := mustOverlay(t, errBase{FS: NewMemFS(nil), err: err}, files)
		_, gotErr := o.ReadDir("/ws")
		require.ErrorIs(t, gotErr, err, name)
		_, gotErr = o.ReadDirUnrecorded("/ws")
		require.ErrorIs(t, gotErr, err, name)
		_, gotErr = o.Stat("/ws")
		require.ErrorIs(t, gotErr, err, name)
	}

	missing := &fs.PathError{Op: "open", Path: "/ws", Err: syscall.ENOENT}
	o := mustOverlay(t, errBase{FS: NewMemFS(nil), err: missing}, files)
	entries, err := o.ReadDir("/ws")
	require.NoError(t, err)
	require.Equal(t, []string{"gen.tf"}, names(entries))
	info, err := o.Stat("/ws")
	require.NoError(t, err)
	require.True(t, info.IsDir())
}

func TestOverlay_RejectsConflicts(t *testing.T) {
	for _, c := range overlayCases(t) {
		join := func(p string) string { return filepath.Join(c.root, p) }
		t.Run(c.name, func(t *testing.T) {
			for name, tc := range map[string]struct {
				files map[string][]byte
				drop  []string
			}{
				"file where the base has a directory": {
					files: map[string][]byte{join("a/sub"): nil, join("a/ok.tf"): nil},
					drop:  []string{join("a/sub")},
				},
				"file below a base file": {
					files: map[string][]byte{join("a/main.tf/gen.tf"): nil, join("a/ok.tf"): nil},
					drop:  []string{join("a/main.tf/gen.tf")},
				},
				"file deep below a base file": {
					files: map[string][]byte{join("a/main.tf/x/y/gen.tf"): nil},
					drop:  []string{join("a/main.tf/x/y/gen.tf")},
				},
				"file below another overlay file": {
					files: map[string][]byte{join("v/f"): nil, join("v/f/g.tf"): nil, join("v/f/h/i.tf"): nil, join("v/ok.tf"): nil},
					drop:  []string{join("v/f/g.tf"), join("v/f/h/i.tf")},
				},
				"all kinds, sorted": {
					files: map[string][]byte{join("v/f"): nil, join("v/f/g.tf"): nil, join("a/sub"): nil, join("a/main.tf/z"): nil},
					drop:  []string{join("a/main.tf/z"), join("a/sub"), join("v/f/g.tf")},
				},
			} {
				o, err := NewOverlay(c.base, tc.files)
				require.Nil(t, o, name)
				var ce *ConflictError
				require.ErrorAs(t, err, &ce, name)
				require.Equal(t, tc.drop, ce.Paths(), name)
				for _, p := range tc.drop {
					require.Contains(t, err.Error(), p, name)
				}

				rest := map[string][]byte{}
				for p, content := range tc.files {
					rest[p] = content
				}
				for _, p := range tc.drop {
					delete(rest, p)
				}
				_, err = NewOverlay(c.base, rest)
				require.NoError(t, err, name+": what remains builds")
			}

			// Replacing a base file and adding to a base directory are fine.
			_, err := NewOverlay(c.base, map[string][]byte{join("a/main.tf"): nil, join("a/sub/new.tf"): nil, join("b/c/d.tf"): nil})
			require.NoError(t, err)
		})
	}
}

func TestOverlay_RejectsConflictInNestedOverlay(t *testing.T) {
	inner := mustOverlay(t, NewMemFS(nil), map[string][]byte{"/ws/v/f.tf": []byte("f")})
	_, err := NewOverlay(inner, map[string][]byte{"/ws/v": []byte("x")})
	require.Error(t, err, "a directory of the base overlay")
	_, err = NewOverlay(inner, map[string][]byte{"/ws/v/f.tf/x.tf": []byte("x")})
	require.Error(t, err, "below a file of the base overlay")
}

func TestOverlay_ChildrenIndexCoversEveryAncestor(t *testing.T) {
	o := mustOverlay(t, NewMemFS(nil), map[string][]byte{"/a/b/c/d.tf": []byte("d"), "/a/e.tf": []byte("e")})
	for dir, want := range map[string][]string{
		"/":      {"a"},
		"/a":     {"b", "e.tf"},
		"/a/b":   {"c"},
		"/a/b/c": {"d.tf"},
	} {
		entries, err := o.ReadDir(dir)
		require.NoError(t, err, dir)
		require.Equal(t, want, names(entries), dir)
		info, err := o.Stat(dir)
		require.NoError(t, err, dir)
		require.True(t, info.IsDir(), dir)
	}
}

// stubFS implements only FS: it declares no capability.
type stubFS struct{ FS }

func TestCapabilitiesDoNotDependOnWrappingOrder(t *testing.T) {
	mem := NewMemFS(nil)
	disk := DiskFS{}
	gen := map[string][]byte{"/ws/gen/x.tf": []byte("x")}
	stacks := map[string]struct {
		fsys     FS
		inMemory bool
	}{
		"disk":                           {disk, false},
		"*disk":                          {&DiskFS{}, false},
		"mem":                            {mem, true},
		"stub":                           {stubFS{disk}, false},
		"overlay(disk)":                  {mustOverlay(t, disk, nil), false},
		"overlay(mem)":                   {mustOverlay(t, mem, gen), true},
		"wrapper(overlay(mem))":          {Wrapper{mustOverlay(t, mem, gen)}, true},
		"overlay(wrapper(mem))":          {mustOverlay(t, Wrapper{mem}, gen), true},
		"wrapper(wrapper(mem))":          {Wrapper{Wrapper{mem}}, true},
		"overlay(overlay(wrapper(mem)))": {mustOverlay(t, mustOverlay(t, Wrapper{mem}, gen), map[string][]byte{"/top/y.tf": nil}), true},
		"overlay(wrapper(overlay(disk)))": {
			mustOverlay(t, Wrapper{mustOverlay(t, disk, nil)}, nil), false,
		},
		"wrapper(stub(mem))": {Wrapper{stubFS{mem}}, false},
	}
	for name, tc := range stacks {
		require.Equal(t, tc.inMemory, IsInMemory(tc.fsys), name)
	}
}

func TestCapabilitiesReadDirUnrecordedThroughEveryWrapper(t *testing.T) {
	build := map[string]func(m *MemFS) FS{
		"mem":                   func(m *MemFS) FS { return m },
		"overlay(mem)":          func(m *MemFS) FS { return mustOverlay(t, m, map[string][]byte{"/gen/x.tf": nil}) },
		"wrapper(overlay(mem))": func(m *MemFS) FS { return Wrapper{mustOverlay(t, m, map[string][]byte{"/gen/x.tf": nil})} },
		"overlay(wrapper(mem))": func(m *MemFS) FS { return mustOverlay(t, Wrapper{m}, map[string][]byte{"/gen/x.tf": nil}) },
		"overlay(wrapper(wrapper(overlay(mem))))": func(m *MemFS) FS {
			return mustOverlay(t, Wrapper{Wrapper{mustOverlay(t, m, nil)}}, map[string][]byte{"/gen/x.tf": nil})
		},
	}
	for name, mk := range build {
		m := NewMemFS(map[string][]byte{"/ws/a.tf": []byte("a")})
		fsys := mk(m)
		_, err := ReadDirUnrecorded(fsys, "/unknown")
		require.ErrorIs(t, err, fs.ErrNotExist, name)
		require.Empty(t, m.MissingFiles(), name+": unrecorded")
		_, err = fsys.ReadDir("/unknown")
		require.ErrorIs(t, err, fs.ErrNotExist, name)
		require.Equal(t, []string{"/unknown"}, m.MissingFiles(), name+": ReadDir records")
	}
	d := stubFS{DiskFS{}}
	_, err := ReadDirUnrecorded(d, filepath.Join(t.TempDir(), "nope"))
	require.ErrorIs(t, err, fs.ErrNotExist, "an FS without the capability reads normally")
}

func TestRealPath(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	real := filepath.Join(root, "real")
	require.NoError(t, os.MkdirAll(real, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(real, "f.tf"), []byte("f"), 0o600))
	link := filepath.Join(root, "link")
	require.NoError(t, os.Symlink(real, link))

	virtual := map[string][]byte{
		filepath.Join(link, "gen.tf"):       []byte("g"),
		filepath.Join(link, "v/w/x.tf"):     []byte("x"),
		filepath.Join(root, "only/gen.tf"):  []byte("o"),
		filepath.Join(link, "f.tf"):         []byte("shadow"),
		filepath.Join(real, "../real/h.tf"): []byte("h"),
	}
	disk := DiskFS{}
	over := mustOverlay(t, disk, virtual)
	stacks := map[string]FS{
		"disk":                      disk,
		"overlay(disk)":             over,
		"wrapper(overlay(disk))":    Wrapper{over},
		"overlay(wrapper(disk))":    mustOverlay(t, Wrapper{disk}, virtual),
		"overlay(overlay(disk))":    mustOverlay(t, mustOverlay(t, disk, virtual), map[string][]byte{filepath.Join(link, "top.tf"): nil}),
		"wrapper(wrapper(overlay))": Wrapper{Wrapper{over}},
	}
	for name, fsys := range stacks {
		for in, want := range map[string]string{
			filepath.Join(link, "f.tf"):    filepath.Join(real, "f.tf"),
			link:                           real,
			filepath.Join(link, "../link"): real,
		} {
			got, err := RealPath(fsys, in)
			require.NoError(t, err, name+" "+in)
			require.Equal(t, want, got, name+" "+in)
		}
		_, err := RealPath(fsys, filepath.Join(root, "missing"))
		require.ErrorIs(t, err, fs.ErrNotExist, name+": the base answers for what the overlay does not hold")
	}
	for _, name := range []string{"overlay(disk)", "wrapper(overlay(disk))", "overlay(wrapper(disk))", "overlay(overlay(disk))", "wrapper(wrapper(overlay))"} {
		fsys := stacks[name]
		for in, want := range map[string]string{
			filepath.Join(link, "gen.tf"):      filepath.Join(real, "gen.tf"),
			filepath.Join(link, "f.tf"):        filepath.Join(real, "f.tf"),
			filepath.Join(link, "v"):           filepath.Join(real, "v"),
			filepath.Join(link, "v/w"):         filepath.Join(real, "v/w"),
			filepath.Join(link, "v/w/x.tf"):    filepath.Join(real, "v/w/x.tf"),
			filepath.Join(root, "only"):        filepath.Join(root, "only"),
			filepath.Join(root, "only/gen.tf"): filepath.Join(root, "only/gen.tf"),
			filepath.Join(real, "h.tf"):        filepath.Join(real, "h.tf"),
		} {
			got, err := RealPath(fsys, in)
			require.NoError(t, err, name+" "+in)
			require.Equal(t, want, got, name+" "+in)
		}
	}
}

func TestRealPathInMemoryIsTheCleanedPath(t *testing.T) {
	mem := NewMemFS(map[string][]byte{"/ws/a.tf": []byte("a")})
	gen := map[string][]byte{"/ws/gen/x.tf": []byte("x")}
	for name, fsys := range map[string]FS{
		"mem":                   mem,
		"overlay(mem)":          mustOverlay(t, mem, gen),
		"wrapper(overlay(mem))": Wrapper{mustOverlay(t, mem, gen)},
		"overlay(wrapper(mem))": mustOverlay(t, Wrapper{mem}, gen),
		"stub":                  stubFS{mem},
	} {
		for in, want := range map[string]string{
			"/ws/../ws/a.tf":     "/ws/a.tf",
			"/ws/gen/x.tf":       "/ws/gen/x.tf",
			"/ws/gen/../gen":     "/ws/gen",
			"/nowhere/../x/y.tf": "/x/y.tf",
		} {
			got, err := RealPath(fsys, in)
			require.NoError(t, err, name+" "+in)
			require.Equal(t, filepath.FromSlash(want), got, name+" "+in)
		}
	}
	require.Empty(t, mem.MissingFiles())
}

func TestOverlay_RealPathKeepsRelativeForm(t *testing.T) {
	dir := t.TempDir()
	chdir(t, dir)
	o := mustOverlay(t, DiskFS{}, map[string][]byte{"generated.txt": []byte("g"), "sub/n.txt": []byte("n")})
	root, err := RealPath(o, ".")
	require.NoError(t, err)
	for _, p := range []string{"generated.txt", "sub/n.txt"} {
		real, err := RealPath(o, p)
		require.NoError(t, err)
		rel, err := filepath.Rel(root, real)
		require.NoError(t, err, p)
		require.Equal(t, filepath.FromSlash(p), rel, "a relative root keeps relative real paths")
	}
}
