/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package vfs

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// wrapperOver is a wrapper that adds nothing: it embeds Wrapper.
type wrapperOver struct{ Wrapper }

func wrapped(fsys FS) FS { return wrapperOver{Wrapper{FS: fsys}} }

// nestings wraps base in every order of an overlay and a plain wrapper.
func nestings(t *testing.T, base FS) map[string]FS {
	return map[string]FS{
		"bare":              base,
		"wrapper":           wrapped(base),
		"overlay":           mustOverlay(t, base, nil),
		"wrapper+overlay":   wrapped(mustOverlay(t, base, nil)),
		"overlay+wrapper":   mustOverlay(t, wrapped(base), nil),
		"wrapper+wrapper":   wrapped(wrapped(base)),
		"overlay+overlay":   mustOverlay(t, mustOverlay(t, base, nil), nil),
		"w+o+w":             wrapped(mustOverlay(t, wrapped(base), nil)),
		"overlay+w+overlay": mustOverlay(t, wrapped(mustOverlay(t, base, nil)), nil),
		"memo+overlay":      NewMemo(mustOverlay(t, base, nil)),
	}
}

func TestIsDisk(t *testing.T) {
	require.True(t, IsDisk(DiskFS{}))
	require.True(t, IsDisk(&DiskFS{}))
	for name, fsys := range nestings(t, DiskFS{}) {
		require.Equal(t, name == "bare", IsDisk(fsys), name)
	}
	require.False(t, IsDisk(NewMemFS(nil)))
}

func TestRecordMissingThroughAnyWrapping(t *testing.T) {
	for name, fsys := range nestings(t, DiskFS{}) {
		require.False(t, RecordMissing(fsys, "/ws/chart"), name)
	}
	for name := range nestings(t, NewMemFS(nil)) {
		mem := NewMemFS(nil)
		fsys := nestings(t, mem)[name]
		require.True(t, RecordMissing(fsys, "/ws/chart"), name)
		require.Equal(t, []string{"/ws/chart"}, mem.MissingFiles(), name)
	}
}

func TestDirInfoThroughAnyWrapping(t *testing.T) {
	for name, fsys := range nestings(t, NewMemFS(map[string][]byte{"/ws/sub/a.yaml": []byte("a")})) {
		info, ok := DirInfo(fsys, "/ws/sub")
		require.True(t, ok, name)
		require.True(t, info.IsDir(), name)
		require.Equal(t, "sub", info.Name(), name)
		_, ok = DirInfo(fsys, "/ws/nope")
		require.False(t, ok, name)
	}
	for name, fsys := range nestings(t, DiskFS{}) {
		_, ok := DirInfo(fsys, t.TempDir())
		require.False(t, ok, name)
	}
}

func TestOverlayDirInfoCoversItsOwnDirectories(t *testing.T) {
	o := mustOverlay(t, NewMemFS(map[string][]byte{"/ws/a.yaml": []byte("a")}), map[string][]byte{"/gen/x/y.tf": []byte("y")})
	for _, dir := range []string{"/gen", "/gen/x", "/ws"} {
		info, ok := DirInfo(o, dir)
		require.True(t, ok, dir)
		require.True(t, info.IsDir(), dir)
	}
	_, ok := DirInfo(o, "/gen/x/y.tf")
	require.False(t, ok, "a file is no directory")
	_, ok = DirInfo(o, "/other")
	require.False(t, ok)
}

func TestSourceDefaultsToTheCleanedPath(t *testing.T) {
	for name, fsys := range nestings(t, DiskFS{}) {
		require.Equal(t, filepath.FromSlash("/ws/a/b.tf"), Source(fsys, "/ws/a/../a/./b.tf"), name)
	}
	for name, fsys := range nestings(t, NewMemFS(map[string][]byte{"/ws/a.tf": nil})) {
		require.Equal(t, filepath.FromSlash("/ws/a.tf"), Source(fsys, "/ws//a.tf"), name)
	}
}

func TestOverlaySourceIsItsOwnPathForOverlayFiles(t *testing.T) {
	base := NewMemFS(map[string][]byte{"/ws/a.tf": []byte("a")})
	o := mustOverlay(t, base, map[string][]byte{"/ws/a.tf": []byte("x"), "/ws/gen.tf": []byte("g")})
	for name, fsys := range map[string]FS{"bare": o, "wrapped": wrapped(o), "twice": mustOverlay(t, wrapped(o), nil)} {
		require.Equal(t, filepath.FromSlash("/ws/gen.tf"), Source(fsys, "/ws/gen.tf"), name)
		require.Equal(t, filepath.FromSlash("/ws/a.tf"), Source(fsys, "/ws/a.tf"), name)
		require.Equal(t, filepath.FromSlash("/ws/other.tf"), Source(fsys, "/ws/other.tf"), name)
	}
}

// viewOver is a minimal view with an id and a custom source.
type viewOver struct {
	Wrapper
	id  string
	src string
}

func (v viewOver) ViewID() string            { return combineViewID(v.id, ViewID(v.FS)) }
func (v viewOver) Source(name string) string { return v.src + name }

func TestSourceDelegatesThroughWrappers(t *testing.T) {
	v := viewOver{Wrapper: Wrapper{FS: DiskFS{}}, id: "a", src: "src:"}
	for name, fsys := range map[string]FS{
		"wrapper":         wrapped(v),
		"overlay":         mustOverlay(t, v, nil),
		"wrapper+overlay": wrapped(mustOverlay(t, v, nil)),
		"overlay+wrapper": mustOverlay(t, wrapped(v), nil),
	} {
		require.Equal(t, "src:/p", Source(fsys, "/p"), name)
	}
}

func TestViewID(t *testing.T) {
	for name, fsys := range nestings(t, DiskFS{}) {
		require.Empty(t, ViewID(fsys), name)
	}
	require.Empty(t, ViewID(NewMemFS(nil)))

	a := viewOver{Wrapper: Wrapper{FS: DiskFS{}}, id: "a"}
	require.Equal(t, "1:a|", ViewID(a))
	for name, fsys := range map[string]FS{
		"wrapper":         wrapped(a),
		"overlay":         mustOverlay(t, a, nil),
		"wrapper+overlay": wrapped(mustOverlay(t, a, nil)),
		"overlay+wrapper": mustOverlay(t, wrapped(a), nil),
	} {
		require.Equal(t, "1:a|", ViewID(fsys), name)
	}
}

func TestViewIDNestingsNeverCollide(t *testing.T) {
	mk := func(ids ...string) FS {
		var f FS = DiskFS{}
		for i := len(ids) - 1; i >= 0; i-- {
			f = viewOver{Wrapper: Wrapper{FS: f}, id: ids[i]}
		}
		return f
	}
	seen := map[string][]string{}
	for _, ids := range [][]string{
		{"a"}, {"b"}, {"a", "b"}, {"b", "a"}, {"a", "a"}, {"ab"}, {"1:a|"}, {"1:a|", "x"},
		{"a", "1:b|"}, {"", "a"}, {"a", ""}, {""}, {"a|b"}, {"a", "b", "c"}, {"a", "bc"},
	} {
		id := ViewID(mk(ids...))
		require.NotEmpty(t, id)
		prev, dup := seen[id]
		require.False(t, dup, "%q collides with %q", ids, prev)
		seen[id] = ids
	}
}

func TestOverlayFileHasNoSourceInTheBase(t *testing.T) {
	v := viewOver{Wrapper: Wrapper{FS: NewMemFS(nil)}, id: "a", src: "src:"}
	o := mustOverlay(t, v, map[string][]byte{"/ws/gen.tf": []byte("g")})
	require.Equal(t, filepath.FromSlash("/ws/gen.tf"), Source(o, "/ws/gen.tf"))
	require.Equal(t, "src:/ws/real.tf", Source(o, "/ws/real.tf"))
}
