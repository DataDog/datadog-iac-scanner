/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package vfs

import (
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
	"sync"
)

// Memo is a view of its FS that reads each file and lists each directory
// once: a later ReadFile or ReadDir of the same path gives what the first
// one gave, error included. Use it for a part of a scan whose readers go over
// the same files in turn, since the files do not change under a scan. Each
// call gets its own copy, which the caller may change. It is safe for
// concurrent use when its FS is.
type Memo struct {
	Wrapper
	files, dirs, stats sync.Map
}

// memoRead is the result of the first read of a path.
type memoRead[T any] struct {
	once sync.Once
	v    T
	err  error
}

// NewMemo returns a Memo of fsys.
func NewMemo(fsys FS) *Memo {
	return &Memo{Wrapper: Wrapper{FS: fsys}}
}

// ReadFile is the content the first ReadFile of name gave. On an FS whose
// listings are whole (ListsWhole), a name its directory does not list, in any
// case, is missing without a read: a scan looks for many files that are not
// there, such as the lock file of each root module, and a failed open costs
// far more than the listing the scan makes anyway.
func (m *Memo) ReadFile(name string) ([]byte, error) {
	data, err := remember(&m.files, name, func(name string) ([]byte, error) {
		if m.unlisted(name) {
			return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
		}
		return m.FS.ReadFile(name)
	})
	return slices.Clone(data), err
}

// unlisted reports whether the FS of m lists whole directories and the
// directory of name lists no entry of its name, in any case.
func (m *Memo) unlisted(name string) bool {
	if !ListsWhole(m.FS) {
		return false
	}
	entries, err := m.ReadDir(filepath.Dir(name))
	if err != nil {
		return false
	}
	base := filepath.Base(name)
	return !slices.ContainsFunc(entries, func(e fs.DirEntry) bool { return strings.EqualFold(e.Name(), base) })
}

// ReadDir is the entries the first ReadDir of name gave.
func (m *Memo) ReadDir(name string) ([]fs.DirEntry, error) {
	entries, err := remember(&m.dirs, name, m.FS.ReadDir)
	return slices.Clone(entries), err
}

// Stat is the FileInfo the first Stat of name gave.
func (m *Memo) Stat(name string) (fs.FileInfo, error) {
	return remember(&m.stats, name, m.FS.Stat)
}

func remember[T any](reads *sync.Map, name string, read func(string) (T, error)) (T, error) {
	r, _ := reads.LoadOrStore(filepath.Clean(name), &memoRead[T]{})
	first, _ := r.(*memoRead[T])
	first.once.Do(func() { first.v, first.err = read(name) })
	return first.v, first.err
}
