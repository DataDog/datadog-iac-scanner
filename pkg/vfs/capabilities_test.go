/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package vfs

import (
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
