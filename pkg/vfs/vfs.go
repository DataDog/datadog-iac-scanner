/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

// Package vfs abstracts the file-reading operations the scanner performs during
// cross-file resolution (Terraform sibling/variable globs, module directory
// reads, $ref includes). The CLI uses DiskFS — a thin passthrough to the real
// filesystem, behaviorally identical to direct os.* calls. The HTTP server uses
// an in-memory implementation built from content pushed over the wire, so it can
// resolve unsaved editor buffers and browser web-shell files that never touch
// disk.
//
// The interface deliberately mirrors os/filepath (absolute OS paths, filepath
// glob semantics) rather than io/fs.FS, because the readers it serves operate on
// absolute paths and use filepath.Glob.
package vfs

import (
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
)

// FS is the set of read operations the cross-file resolution code performs.
type FS interface {
	// ReadFile reads the named file and returns its contents.
	ReadFile(name string) ([]byte, error)
	// Stat returns file info for the named file.
	Stat(name string) (fs.FileInfo, error)
	// ReadDir reads the named directory, returning its entries.
	ReadDir(name string) ([]fs.DirEntry, error)
	// Glob returns the names matching pattern (filepath.Glob semantics).
	Glob(pattern string) ([]string, error)
	// Abs resolves name against the filesystem's root.
	Abs(name string) (string, error)
}

// DiskFS is the real-filesystem implementation used by the CLI. Each method is a
// direct passthrough to os/filepath, so threading DiskFS through the resolution
// code is behavior-preserving.
type DiskFS struct{}

// ReadFile reads the named file from disk.
func (DiskFS) ReadFile(name string) ([]byte, error) { return os.ReadFile(name) } //nolint:gosec

// Stat stats the named file on disk.
func (DiskFS) Stat(name string) (fs.FileInfo, error) { return os.Stat(name) }

// ReadDir reads the named directory from disk.
func (DiskFS) ReadDir(name string) ([]fs.DirEntry, error) { return os.ReadDir(name) }

// Glob returns the files on disk matching pattern.
func (DiskFS) Glob(pattern string) ([]string, error) { return filepath.Glob(pattern) }

// Abs resolves name against the process working directory.
func (DiskFS) Abs(name string) (string, error) { return filepath.Abs(name) }

// ListsWhole reports whether fsys lists the whole of each directory, so a name
// a listing lacks is not a file: true for the disk, or for an FS that says so
// with a ListsWhole method; false for one that holds what a client pushed.
func ListsWhole(fsys FS) bool {
	if w, ok := fsys.(interface{ ListsWhole() bool }); ok {
		return w.ListsWhole()
	}
	return IsDisk(fsys)
}

// Default returns the filesystem used when none is injected (the real disk).
func Default() FS { return DiskFS{} }

// IsDisk reports whether fsys is itself the real filesystem, by value or
// pointer. A wrapper such as an Overlay is not: its files may not be on disk.
// Use it where code loads straight from disk, never to ask what a path means.
func IsDisk(fsys FS) bool {
	switch fsys.(type) {
	case DiskFS, *DiskFS:
		return true
	}
	return false
}

// Optional capabilities. A wrapper must implement each one (or embed Wrapper)
// so the answer does not depend on the order of wrapping; an FS that does not
// implement one gets the default of its helper.

// RealPather names a path as the filesystem itself does.
type RealPather interface {
	// RealPathWith returns the identity of name. evalSymlinks resolves paths
	// that live on the host disk.
	RealPathWith(name string, evalSymlinks func(string) (string, error)) (string, error)
}

// InMemoryFS reports whether every file lives in memory, so the host disk is
// never read.
type InMemoryFS interface {
	InMemory() bool
}

// UnrecordedReadDirer reads a directory without recording a miss.
type UnrecordedReadDirer interface {
	ReadDirUnrecorded(name string) ([]fs.DirEntry, error)
}

// MissingRecorder collects escalation requests for paths the scan needed but
// was not given. RecordMissing reports whether a filesystem recorded it: MemFS
// does, the real disk cannot.
type MissingRecorder interface {
	RecordMissing(name string) bool
}

// DirInfoer describes directories a filesystem that only knows files
// synthesizes (MemFS), where Stat fails for them.
type DirInfoer interface {
	DirInfo(name string) (fs.FileInfo, bool)
}

// Sourcer names the real file behind a path.
type Sourcer interface {
	Source(name string) string
}

// Viewer identifies a view whose contents differ from its base's.
type Viewer interface {
	// ViewID is "" for a plain filesystem. A view's id must identify its
	// contents: two views with the same id show the same files.
	ViewID() string
}

// Source returns the real file that serves name: the cleaned path itself unless
// fsys shows another file there (a working copy). Use it to name files in
// locations that people read. A view that serves a path from another file must
// itself confine that file, so callers may rely on it instead of re-checking
// the path's real location.
func Source(fsys FS, name string) string {
	if s, ok := fsys.(Sourcer); ok {
		return s.Source(name)
	}
	return filepath.Clean(name)
}

// ViewID identifies fsys as a view of its base, "" for plain filesystems and
// wrappers. Nested views combine their ids so that two different nestings
// never share one.
func ViewID(fsys FS) string {
	if v, ok := fsys.(Viewer); ok {
		return v.ViewID()
	}
	return ""
}

// combineViewID puts a view's id before its base's, each length-prefixed, so
// distinct sequences of ids give distinct strings.
func combineViewID(id, base string) string {
	return strconv.Itoa(len(id)) + ":" + id + "|" + base
}

// RealPath returns the identity of name: on the real disk the path with its
// symlinks resolved; for in-memory files, and paths that exist only in an
// overlay, the cleaned path.
func RealPath(fsys FS, name string) (string, error) {
	return RealPathWith(fsys, name, filepath.EvalSymlinks)
}

// RealPathWith is RealPath with the caller's resolver for host paths (cached).
func RealPathWith(fsys FS, name string, evalSymlinks func(string) (string, error)) (string, error) {
	if r, ok := fsys.(RealPather); ok {
		return r.RealPathWith(name, evalSymlinks)
	}
	return filepath.Clean(name), nil
}

// IsInMemory reports whether fsys serves only in-memory files.
func IsInMemory(fsys FS) bool {
	m, ok := fsys.(InMemoryFS)
	return ok && m.InMemory()
}

// ReadDirUnrecorded is fsys.ReadDir without recording a miss, when it can.
func ReadDirUnrecorded(fsys FS, name string) ([]fs.DirEntry, error) {
	if r, ok := fsys.(UnrecordedReadDirer); ok {
		return r.ReadDirUnrecorded(name)
	}
	return fsys.ReadDir(name)
}

// RecordMissing asks fsys to record name as missing, and reports whether
// it did.
func RecordMissing(fsys FS, name string) bool {
	if r, ok := fsys.(MissingRecorder); ok {
		return r.RecordMissing(name)
	}
	return false
}

// DirInfo returns the info of the directory fsys synthesizes at name, when its
// Stat does not know directories.
func DirInfo(fsys FS, name string) (fs.FileInfo, bool) {
	if d, ok := fsys.(DirInfoer); ok {
		return d.DirInfo(name)
	}
	return nil, false
}

// RealPathWith resolves symlinks of the real disk.
func (DiskFS) RealPathWith(name string, evalSymlinks func(string) (string, error)) (string, error) {
	return evalSymlinks(name)
}

// InMemory is false: DiskFS reads the host disk.
func (DiskFS) InMemory() bool { return false }

// Wrapper is the base of a wrapper that changes no capability: embed it to
// answer them as the wrapped FS does, and override only what differs.
type Wrapper struct{ FS }

// RealPathWith answers as the wrapped FS does.
func (w Wrapper) RealPathWith(name string, evalSymlinks func(string) (string, error)) (string, error) {
	return RealPathWith(w.FS, name, evalSymlinks)
}

// InMemory answers as the wrapped FS does.
func (w Wrapper) InMemory() bool { return IsInMemory(w.FS) }

// ReadDirUnrecorded answers as the wrapped FS does.
func (w Wrapper) ReadDirUnrecorded(name string) ([]fs.DirEntry, error) {
	return ReadDirUnrecorded(w.FS, name)
}

// Source answers as the wrapped FS does.
func (w Wrapper) Source(name string) string { return Source(w.FS, name) }

// ViewID answers as the wrapped FS does.
func (w Wrapper) ViewID() string { return ViewID(w.FS) }

// RecordMissing answers as the wrapped FS does.
func (w Wrapper) RecordMissing(name string) bool { return RecordMissing(w.FS, name) }

// DirInfo answers as the wrapped FS does.
func (w Wrapper) DirInfo(name string) (fs.FileInfo, bool) { return DirInfo(w.FS, name) }

var (
	_ FS                  = DiskFS{}
	_ RealPather          = DiskFS{}
	_ InMemoryFS          = DiskFS{}
	_ RealPather          = Wrapper{}
	_ InMemoryFS          = Wrapper{}
	_ UnrecordedReadDirer = Wrapper{}
	_ MissingRecorder     = Wrapper{}
	_ DirInfoer           = Wrapper{}
	_ Sourcer             = Wrapper{}
	_ Viewer              = Wrapper{}
)

// RepositoryRoot returns the nearest directory at or above dir holding a .git
// entry (a directory, or the file of a worktree or submodule).
func RepositoryRoot(fsys FS, dir string) (string, bool) {
	for dir = filepath.Clean(dir); ; {
		if _, err := fsys.Stat(filepath.Join(dir, ".git")); err == nil {
			return dir, true
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", false
		}
		dir = parent
	}
}
