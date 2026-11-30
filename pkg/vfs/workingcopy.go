/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package vfs

import (
	"errors"
	"io/fs"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
)

// WorkingCopyFilter says which entries of the extra directory a WorkingCopy
// shows. Paths are slash separated and relative to the extra directory.
type WorkingCopyFilter interface {
	// Copies reports whether a file or directory at rel is copied.
	Copies(rel string) bool
	// Traverses reports whether the directory at rel must be listed because a
	// copied path may lie below it.
	Traverses(rel string) bool
}

// WorkingCopy shows a directory as if the filtered files of another directory
// were copied into it. Below dir, it lists dir's entries plus those of extraDir
// the filter copies. An extra entry shadows the base's at its path and below
// it, unless both are real directories, which merge. Outside dir everything is
// the base's, but for the ancestors dir needs. Reads that would leave extraDir through
// a symlink are refused. It is immutable, so it is safe for concurrent use when
// its base is.
type WorkingCopy struct {
	Wrapper
	dir, extra string
	filter     WorkingCopyFilter
	id         string

	contentOnce sync.Once
	content     bool
}

// NewWorkingCopy returns a WorkingCopy of dir over base (the real disk when
// nil). id names the view (see ViewID) and must identify dir, extraDir and the
// filter.
func NewWorkingCopy(base FS, dir, extraDir string, filter WorkingCopyFilter, id string) *WorkingCopy {
	if base == nil {
		base = Default()
	}
	return &WorkingCopy{
		Wrapper: Wrapper{FS: base}, dir: AbsOrClean(base, dir), extra: AbsOrClean(base, extraDir),
		filter: filter, id: id,
	}
}

// parentElem is the path element that leaves a directory.
const parentElem = ".."

// escapes reports whether a relative path leaves the directory it is relative to.
func escapes(rel string) bool {
	return rel == parentElem || strings.HasPrefix(rel, parentElem+string(filepath.Separator))
}

// rel returns name relative to dir, slash separated, and whether it is below
// dir (rel is "." for dir itself).
func (w *WorkingCopy) rel(name string) (string, bool) {
	r, err := filepath.Rel(w.dir, AbsOrClean(w.FS, name))
	if err != nil || escapes(r) {
		return "", false
	}
	return filepath.ToSlash(r), true
}

// confined returns the path of rel in extraDir when it exists and its real path
// stays inside extraDir's.
func (w *WorkingCopy) confined(rel string) (string, fs.FileInfo, bool) {
	src := filepath.Join(w.extra, filepath.FromSlash(rel))
	info, err := w.FS.Stat(src)
	if err != nil {
		var ok bool
		if info, ok = DirInfo(w.FS, src); !ok {
			return "", nil, false
		}
	}
	root, err := RealPath(w.FS, w.extra)
	if err != nil {
		return "", nil, false
	}
	resolved, err := RealPath(w.FS, src)
	if err != nil {
		return "", nil, false
	}
	if r, err := filepath.Rel(root, resolved); err != nil || escapes(r) {
		return "", nil, false
	}
	return src, info, true
}

// copied is confined plus the filter: a file must be copied, a directory
// traversed.
func (w *WorkingCopy) copied(rel string) (string, fs.FileInfo, bool) {
	if rel == "." {
		return "", nil, false
	}
	src, info, ok := w.confined(rel)
	if !ok || (info.IsDir() && !w.filter.Traverses(rel)) || (!info.IsDir() && !w.filter.Copies(rel)) {
		return "", nil, false
	}
	return src, info, true
}

// baseHasDir reports whether the base has a directory at name.
func (w *WorkingCopy) baseHasDir(name string) bool {
	if info, err := w.FS.Stat(name); err == nil {
		return info.IsDir()
	}
	_, ok := DirInfo(w.FS, name)
	return ok
}

// baseRealDir reports whether the base has a real directory at name, not a symlink.
func (w *WorkingCopy) baseRealDir(name string) bool {
	if !w.baseHasDir(name) {
		return false
	}
	resolved, err := RealPath(w.FS, name)
	if err != nil {
		return false
	}
	parent, err := RealPath(w.FS, filepath.Dir(name))
	return err == nil && resolved == filepath.Join(parent, filepath.Base(name))
}

// baseLacks reports whether the base has nothing at name.
func (w *WorkingCopy) baseLacks(name string) bool {
	if _, err := w.FS.Stat(name); err == nil || !isNotExist(err) {
		return false
	}
	_, ok := DirInfo(w.FS, name)
	return !ok
}

// hasContent reports whether the filter copies anything from extraDir.
func (w *WorkingCopy) hasContent() bool {
	w.contentOnce.Do(func() {
		root, ok := w.extraDir(".")
		if !ok {
			return
		}
		xs, err := ReadDirUnrecorded(w.FS, root)
		if err != nil {
			return
		}
		for _, x := range xs {
			if _, _, ok := w.copied(x.Name()); ok {
				w.content = true
				return
			}
		}
	})
	return w.content
}

// aboveDir reports whether name is dir or one of its ancestors.
func (w *WorkingCopy) aboveDir(name string) (string, bool) {
	r, err := filepath.Rel(AbsOrClean(w.FS, name), w.dir)
	if err != nil || escapes(r) {
		return "", false
	}
	return filepath.ToSlash(r), true
}

// synthDir reports whether name is dir or an ancestor the base lacks, which
// exists in the view once dir holds copied content.
func (w *WorkingCopy) synthDir(name string) bool {
	_, ok := w.aboveDir(name)
	return ok && w.hasContent() && w.baseLacks(name)
}

func synthInfo(name string) fs.FileInfo { return memFileInfo{name: filepath.Base(name), dir: true} }

type viewKind int

const (
	kindBase   viewKind = iota // the base answers
	kindMerged                 // both have a real directory: entries merge
	kindCopy                   // the copy serves the path alone
	kindBelow                  // below a path the copy serves: nothing
)

type resolution struct {
	kind viewKind
	src  string
	info fs.FileInfo
}

// resolve says who answers for name. Where the copy serves a path, the base
// contributes nothing at or below it unless both are real directories.
func (w *WorkingCopy) resolve(name string) resolution {
	rel, ok := w.rel(name)
	if !ok || rel == "." {
		return resolution{}
	}
	baseOut := false
	cur := ""
	parts := strings.Split(rel, "/")
	for i, part := range parts {
		if cur != "" {
			cur += "/"
		}
		cur += part
		last := i == len(parts)-1
		src, info, ok := w.copied(cur)
		if !ok {
			if last && baseOut {
				return resolution{kind: kindBelow}
			}
			continue
		}
		merged := info.IsDir() && !baseOut && w.baseRealDir(filepath.Join(w.dir, filepath.FromSlash(cur)))
		if last {
			if merged {
				return resolution{kind: kindMerged, src: src, info: info}
			}
			return resolution{kind: kindCopy, src: src, info: info}
		}
		if !merged {
			baseOut = true
		}
	}
	return resolution{}
}

// ReadFile reads the extra file when one serves name.
func (w *WorkingCopy) ReadFile(name string) ([]byte, error) {
	switch r := w.resolve(name); r.kind {
	case kindCopy:
		if r.info.IsDir() {
			return nil, &fs.PathError{Op: "read", Path: name, Err: syscall.EISDIR}
		}
		return w.FS.ReadFile(r.src)
	case kindBelow:
		return nil, notExist("open", name)
	}
	return w.FS.ReadFile(name)
}

// Stat stats the extra entry when one serves name.
func (w *WorkingCopy) Stat(name string) (fs.FileInfo, error) {
	switch r := w.resolve(name); r.kind {
	case kindCopy:
		return r.info, nil
	case kindBelow:
		return nil, notExist("stat", name)
	}
	info, err := w.FS.Stat(name)
	if err != nil && isNotExist(err) && w.synthDir(name) {
		return synthInfo(name), nil
	}
	return info, err
}

// DirInfo describes a directory only the view has, else answers as the base does.
func (w *WorkingCopy) DirInfo(name string) (fs.FileInfo, bool) {
	switch r := w.resolve(name); r.kind {
	case kindCopy:
		return r.info, r.info.IsDir()
	case kindBelow:
		return nil, false
	}
	if info, ok := DirInfo(w.FS, name); ok {
		return info, true
	}
	if w.synthDir(name) {
		return synthInfo(name), true
	}
	return nil, false
}

// Source is the extra entry that serves name, else the base's answer. Served
// entries are confined to extraDir, so callers need not re-check them.
func (w *WorkingCopy) Source(name string) string {
	switch r := w.resolve(name); r.kind {
	case kindCopy:
		return r.src
	case kindBelow:
		return filepath.Clean(name)
	}
	return Source(w.FS, name)
}

// RealPathWith is the real path of the extra entry that serves name, else the base's.
func (w *WorkingCopy) RealPathWith(name string, evalSymlinks func(string) (string, error)) (string, error) {
	switch r := w.resolve(name); r.kind {
	case kindCopy:
		return RealPathWith(w.FS, r.src, evalSymlinks)
	case kindBelow:
		return "", notExist("lstat", name)
	}
	parent := filepath.Dir(name)
	if parent == name || !w.synthDir(name) {
		return RealPathWith(w.FS, name, evalSymlinks)
	}
	dir, err := w.RealPathWith(parent, evalSymlinks)
	if err != nil {
		return filepath.Clean(name), nil
	}
	return filepath.Join(dir, filepath.Base(name)), nil
}

// ViewID is the working copy's id combined with the base's.
func (w *WorkingCopy) ViewID() string { return combineViewID(w.id, ViewID(w.FS)) }

// ReadDir merges the base entries with the copied entries of extraDir.
func (w *WorkingCopy) ReadDir(name string) ([]fs.DirEntry, error) { return w.readDir(name, true) }

// ReadDirUnrecorded is ReadDir without recording a base miss.
func (w *WorkingCopy) ReadDirUnrecorded(name string) ([]fs.DirEntry, error) {
	return w.readDir(name, false)
}

func (w *WorkingCopy) baseReadDir(name string, record bool) ([]fs.DirEntry, error) {
	if record {
		return w.FS.ReadDir(name)
	}
	return ReadDirUnrecorded(w.FS, name)
}

func (w *WorkingCopy) readDir(name string, record bool) ([]fs.DirEntry, error) {
	rel, inside := w.rel(name)
	if !inside {
		return w.readAbove(name, record)
	}
	if rel == "." {
		src, ok := w.extraDir(".")
		if !ok {
			return w.baseReadDir(name, record)
		}
		return w.merge(name, src, rel, true)
	}
	switch r := w.resolve(name); r.kind {
	case kindBelow:
		return nil, notExist("open", name)
	case kindCopy:
		if !r.info.IsDir() {
			return nil, &fs.PathError{Op: "readdirent", Path: name, Err: syscall.ENOTDIR}
		}
		return w.merge(name, r.src, rel, false)
	case kindMerged:
		return w.merge(name, r.src, rel, true)
	}
	return w.baseReadDir(name, record)
}

// readAbove lists a directory outside dir, adding the ancestor of dir the
// base lacks.
func (w *WorkingCopy) readAbove(name string, record bool) ([]fs.DirEntry, error) {
	rel, ok := w.aboveDir(name)
	if !ok || rel == "." || !w.hasContent() {
		return w.baseReadDir(name, record)
	}
	first, _, _ := strings.Cut(rel, "/")
	child := filepath.Join(AbsOrClean(w.FS, name), first)
	entries, err := ReadDirUnrecorded(w.FS, name)
	if err != nil && (!isNotExist(err) || !w.synthDir(name)) {
		return nil, err
	}
	if !w.synthDir(child) {
		return entries, err
	}
	out := make([]fs.DirEntry, 0, len(entries)+1)
	out = append(out, entries...)
	out = append(out, memDirEntry{name: first, dir: true})
	sort.Slice(out, func(i, j int) bool { return out[i].Name() < out[j].Name() })
	return out, nil
}

// merge lists the copied entries of srcDir, with the base entries of name
// when useBase. Only a missing dir itself is tolerated; other errors are real.
func (w *WorkingCopy) merge(name, srcDir, rel string, useBase bool) ([]fs.DirEntry, error) {
	var entries []fs.DirEntry
	var err error
	if useBase {
		entries, err = ReadDirUnrecorded(w.FS, name)
		if err != nil && (rel != "." || !isNotExist(err)) {
			return nil, err
		}
	}
	xs, xerr := ReadDirUnrecorded(w.FS, srcDir)
	if xerr != nil {
		if isNotExist(xerr) {
			return entries, err
		}
		return nil, xerr
	}
	byName := make(map[string]fs.DirEntry, len(entries)+len(xs))
	for _, e := range entries {
		byName[e.Name()] = e
	}
	for _, x := range xs {
		entryRel := rel + "/" + x.Name()
		if rel == "." {
			entryRel = x.Name()
		}
		_, info, ok := w.copied(entryRel)
		if !ok {
			continue
		}
		byName[x.Name()] = resolvedEntry{name: x.Name(), info: info}
	}
	out := make([]fs.DirEntry, 0, len(byName))
	for _, e := range byName {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name() < out[j].Name() })
	return out, nil
}

// extraDir returns the extra directory merged into the directory at rel.
func (w *WorkingCopy) extraDir(rel string) (string, bool) {
	if rel == "." {
		src, info, ok := w.confined(".")
		return src, ok && info.IsDir()
	}
	src, info, ok := w.copied(rel)
	return src, ok && info.IsDir()
}

// globSynthesized returns dir and its ancestors the base lacks that match.
func (w *WorkingCopy) globSynthesized(pattern, absPattern string, seen map[string]struct{}) []string {
	var out []string
	absPattern = filepath.Clean(absPattern) // host separators, as c has
	for c := filepath.Clean(w.dir); ; c = filepath.Dir(c) {
		if ok, _ := filepath.Match(absPattern, c); ok && w.synthDir(c) {
			if _, dup := seen[normalize(c)]; !dup {
				seen[normalize(c)] = struct{}{}
				out = append(out, displayForm(w.FS, patternForm(pattern, c)))
			}
		}
		if filepath.Dir(c) == c {
			return out
		}
	}
}

// patternBelow returns what a slash-separated pattern matches below dir: its
// leading elements must match dir's element by element.
func patternBelow(pattern, dir string) (string, bool) {
	pat, dirElems := strings.Split(pattern, "/"), strings.Split(dir, "/")
	if len(pat) <= len(dirElems) {
		return "", false
	}
	for i, elem := range dirElems {
		if ok, err := path.Match(pat[i], elem); err != nil || !ok {
			return "", false
		}
	}
	return strings.Join(pat[len(dirElems):], "/"), true
}

// Glob returns the base matches plus the copied entries of extraDir matching a
// pattern below dir, in the pattern's form. Entries below a served path and
// absent base directories follow the view.
func (w *WorkingCopy) Glob(pattern string) ([]string, error) {
	all, err := w.FS.Glob(pattern)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(all))
	for _, p := range all {
		if w.resolve(p).kind != kindBelow {
			out = append(out, p)
		}
	}
	seen := make(map[string]struct{}, len(out))
	for _, p := range out {
		seen[normalize(AbsOrClean(w.FS, p))] = struct{}{}
	}
	absPattern := AbsOrClean(w.FS, pattern)
	out = append(out, w.globSynthesized(pattern, absPattern, seen)...)
	relPattern, ok := patternBelow(normalize(absPattern), normalize(w.dir))
	if !ok {
		sort.Strings(out)
		return out, nil
	}
	matches, err := w.FS.Glob(filepath.Join(w.extra, relPattern))
	if err != nil {
		return nil, err
	}
	for _, m := range matches {
		r, err := filepath.Rel(w.extra, AbsOrClean(w.FS, m))
		if err != nil {
			continue
		}
		if _, _, ok := w.copied(filepath.ToSlash(r)); !ok {
			continue
		}
		display := filepath.Join(w.dir, r)
		if _, dup := seen[normalize(display)]; dup {
			continue
		}
		seen[normalize(display)] = struct{}{}
		out = append(out, displayForm(w.FS, patternForm(pattern, display)))
	}
	sort.Strings(out)
	return out, nil
}

// resolvedEntry is a copied entry shown as what it resolves to, so a symlink
// inside extraDir reads as its confined target.
type resolvedEntry struct {
	name string
	info fs.FileInfo
}

func (e resolvedEntry) Name() string               { return e.name }
func (e resolvedEntry) IsDir() bool                { return e.info.IsDir() }
func (e resolvedEntry) Type() fs.FileMode          { return e.info.Mode().Type() }
func (e resolvedEntry) Info() (fs.FileInfo, error) { return e.info, nil }

var (
	_ FS                  = (*WorkingCopy)(nil)
	_ RealPather          = (*WorkingCopy)(nil)
	_ UnrecordedReadDirer = (*WorkingCopy)(nil)
	_ Sourcer             = (*WorkingCopy)(nil)
	_ Viewer              = (*WorkingCopy)(nil)
	_ DirInfoer           = (*WorkingCopy)(nil)
)

func isNotExist(err error) bool { return errors.Is(err, fs.ErrNotExist) }
