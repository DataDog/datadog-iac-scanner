/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package vfs

import (
	"context"
	"errors"
	"io/fs"
	"path/filepath"
	"strings"
)

// Confinement says which paths a Confined view serves and how it reads them.
type Confinement interface {
	// Resolve returns the path to read name through and its canonical,
	// symlink-free form. ok is false when name resolves outside the
	// confinement root.
	Resolve(name string) (lookup, canonical string, ok bool)
	// Stat is Resolve that also describes what name resolves to.
	Stat(name string) (lookup, canonical string, info fs.FileInfo, ok bool)
	// Read reads the file at lookup, canonically canonical.
	Read(lookup, canonical string) ([]byte, error)
	// Err is not nil once reads must stop, as when the scan is canceled.
	Err() error
}

// Confined is a read-only view of Base that serves only what Within lets
// through. A directory lists the entries that resolve inside the confinement,
// each described by what it resolves to: a link inside it is followed, one
// leading out of it is not served.
type Confined struct {
	Base   FS
	Within Confinement
	// Dir is the directory walked through the view (a chart): a directory
	// that is, through links, one of its own ancestors at or below Dir is a
	// loop, and listing it fails.
	Dir string
}

// errLinkLoop is returned for a directory that is, through links, one of its own
// ancestors: a walk of it would never end. Helm's own loader fails on it too.
var errLinkLoop = errors.New("link loop")

var _ FS = Confined{}

// ReadFile reads name when it resolves inside the confinement.
func (c Confined) ReadFile(name string) ([]byte, error) {
	if err := c.Within.Err(); err != nil {
		return nil, err
	}
	lookup, canonical, ok := c.Within.Resolve(name)
	if !ok {
		return nil, fs.ErrNotExist
	}
	return c.Within.Read(lookup, canonical)
}

// Stat describes what name resolves to when it lies inside the confinement.
func (c Confined) Stat(name string) (fs.FileInfo, error) {
	_, _, info, ok := c.Within.Stat(name)
	if !ok {
		return nil, fs.ErrNotExist
	}
	return info, nil
}

// ReadDir lists the entries of name that lie inside the confinement, each
// described by what it resolves to.
func (c Confined) ReadDir(name string) ([]fs.DirEntry, error) {
	if err := c.Within.Err(); err != nil {
		return nil, err
	}
	lookup, canonical, info, ok := c.Within.Stat(name)
	if !ok || !info.IsDir() {
		return nil, fs.ErrNotExist
	}
	if c.linksBack(name, canonical) {
		return nil, errLinkLoop
	}
	entries, err := c.Base.ReadDir(lookup)
	if err != nil {
		return nil, err
	}
	out := entries[:0:0]
	for _, e := range entries {
		if _, _, resolved, ok := c.Within.Stat(filepath.Join(lookup, e.Name())); ok {
			out = append(out, fs.FileInfoToDirEntry(namedInfo{FileInfo: resolved, name: e.Name()}))
		}
	}
	return out, nil
}

// Glob returns the matches of pattern that lie inside the confinement.
func (c Confined) Glob(pattern string) ([]string, error) {
	matches, err := c.Base.Glob(pattern)
	if err != nil {
		return nil, err
	}
	out := matches[:0:0]
	for _, m := range matches {
		if _, _, ok := c.Within.Resolve(m); ok {
			out = append(out, m)
		}
	}
	return out, nil
}

// Abs resolves name as Base does.
func (c Confined) Abs(name string) (string, error) { return c.Base.Abs(name) }

// namedInfo gives a resolved file the name of the entry that led to it, as a
// link is listed under its own name.
type namedInfo struct {
	fs.FileInfo
	name string
}

func (n namedInfo) Name() string { return n.name }

// linksBack reports whether the directory requested as name, canonically
// canonical, is also a directory above it in the path it was requested
// through, at or below Dir: the walk loops only within it.
func (c Confined) linksBack(name, canonical string) bool {
	for parent := filepath.Dir(name); isWithin(c.Dir, parent); parent = filepath.Dir(parent) {
		_, resolved, ok := c.Within.Resolve(parent)
		if !ok {
			return false
		}
		if resolved == canonical {
			return true
		}
	}
	return false
}

// isWithin reports whether p is root or lies below it. A root that ends in a
// separator (the filesystem root) is not given a second one.
func isWithin(root, p string) bool {
	sep := string(filepath.Separator)
	return p == root || strings.HasPrefix(p, strings.TrimSuffix(root, sep)+sep)
}

// CanonicalPath returns the symlink-free form of abs, an absolute clean path.
// A path that does not exist keeps its name under its resolved directory.
func CanonicalPath(fsys FS, abs string) string {
	if resolved, err := RealPath(fsys, abs); err == nil {
		return resolved
	}
	if resolved, err := RealPath(fsys, filepath.Dir(abs)); err == nil {
		return filepath.Join(resolved, filepath.Base(abs))
	}
	return abs
}

// ConfineTo confines reads of fsys to root once links are resolved, until ctx
// is done.
func ConfineTo(ctx context.Context, fsys FS, root string) Confinement {
	return rootConfinement{ctx: ctx, fsys: fsys, root: CanonicalPath(fsys, AbsOrClean(fsys, root))}
}

type rootConfinement struct {
	ctx  context.Context
	fsys FS
	root string
}

func (r rootConfinement) Resolve(name string) (lookup, canonical string, ok bool) {
	abs, err := r.fsys.Abs(name)
	if err != nil {
		return "", "", false
	}
	abs = filepath.Clean(abs)
	canonical = CanonicalPath(r.fsys, abs)
	if !isWithin(r.root, canonical) {
		return "", canonical, false
	}
	return abs, canonical, true
}

func (r rootConfinement) Stat(name string) (lookup, canonical string, info fs.FileInfo, ok bool) {
	lookup, canonical, ok = r.Resolve(name)
	if !ok {
		return "", "", nil, false
	}
	info, err := r.fsys.Stat(lookup)
	if err != nil {
		if info, ok := DirInfo(r.fsys, lookup); ok {
			return lookup, canonical, info, true
		}
		return "", "", nil, false
	}
	return lookup, canonical, info, true
}

func (r rootConfinement) Read(lookup, _ string) ([]byte, error) { return r.fsys.ReadFile(lookup) }

func (r rootConfinement) Err() error { return r.ctx.Err() }
