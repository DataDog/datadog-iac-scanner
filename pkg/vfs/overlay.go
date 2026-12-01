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
)

// Overlay serves in-memory files on top of a base FS. Overlay files are regular
// and read-only, and replace a base file of the same path. Directories that
// hold only overlay files exist in the overlay.
//
// An Overlay is immutable after construction, so it is safe for concurrent use
// when its base is.
type Overlay struct {
	base FS
	// files is keyed by the slash form of each path, so lookups do not depend
	// on separators; display is the path in the base's own form.
	files map[string]overlayFile
	// kids maps the key of each directory holding overlay files, at any depth,
	// to its overlay entries by name; dirs holds the display form of those keys.
	kids map[string]map[string]fs.DirEntry
	dirs map[string]string
}

type overlayFile struct {
	display string
	orig    string
	content []byte
}

// Conflict is an overlay file that cannot coexist with another entry.
type Conflict struct {
	// Path is the file as the caller passed it to NewOverlay.
	Path   string
	Reason string
}

// ConflictError reports the overlay files NewOverlay refused. Dropping every
// Path of Conflicts leaves a set that builds.
type ConflictError struct {
	Conflicts []Conflict
}

func (e *ConflictError) Error() string {
	parts := make([]string, len(e.Conflicts))
	for i, c := range e.Conflicts {
		parts[i] = c.Path + ": " + c.Reason
	}
	return "vfs: conflicting overlay entries: " + strings.Join(parts, "; ")
}

// Paths returns the conflicting files, as passed to NewOverlay.
func (e *ConflictError) Paths() []string {
	out := make([]string, len(e.Conflicts))
	for i, c := range e.Conflicts {
		out[i] = c.Path
	}
	return out
}

// NewOverlay returns an Overlay of files over base (the real disk when nil).
// Keys are resolved with base.Abs; contents are copied. It fails with a
// *ConflictError when a file is below another overlay file or a base file, or
// stands where the base has a directory.
func NewOverlay(base FS, files map[string][]byte) (*Overlay, error) {
	if base == nil {
		base = Default()
	}
	o := &Overlay{
		base:  base,
		files: make(map[string]overlayFile, len(files)),
		kids:  make(map[string]map[string]fs.DirEntry),
		dirs:  make(map[string]string),
	}
	origs := make([]string, 0, len(files))
	for p := range files {
		origs = append(origs, p)
	}
	sort.Strings(origs)
	for _, p := range origs {
		display := o.abs(p)
		o.files[normalize(display)] = overlayFile{display: display, orig: p, content: append([]byte(nil), files[p]...)}
	}
	for key, f := range o.files {
		o.index(key, f)
	}
	if conflicts := o.conflicts(); len(conflicts) > 0 {
		return nil, &ConflictError{Conflicts: conflicts}
	}
	return o, nil
}

// parent returns the key and display form of the directory holding the entry.
func parent(key, display string) (parentKey, parentDisplay string, ok bool) {
	parentDisplay = filepath.Dir(display)
	parentKey = normalize(parentDisplay)
	return parentKey, parentDisplay, parentKey != key
}

// index records the file and all its ancestors in the parent -> children index.
func (o *Overlay) index(key string, f overlayFile) {
	entry := fs.DirEntry(memDirEntry{name: path.Base(key), size: int64(len(f.content))})
	for display := f.display; ; {
		pKey, pDisplay, ok := parent(key, display)
		if !ok {
			return
		}
		if o.kids[pKey] == nil {
			o.kids[pKey] = make(map[string]fs.DirEntry)
			o.dirs[pKey] = pDisplay
		}
		if _, seen := o.kids[pKey][path.Base(key)]; !seen {
			o.kids[pKey][path.Base(key)] = entry
		}
		key, display = pKey, pDisplay
		entry = memDirEntry{name: path.Base(key), dir: true}
	}
}

// conflicts lists the files to drop, sorted by key.
func (o *Overlay) conflicts() []Conflict {
	keys := make([]string, 0, len(o.files))
	for k := range o.files {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []Conflict
	baseFile := make(map[string]bool)
	for _, key := range keys {
		f := o.files[key]
		if reason := o.conflict(key, f, baseFile); reason != "" {
			out = append(out, Conflict{Path: f.orig, Reason: reason})
		}
	}
	return out
}

// conflict says why f cannot stand, or returns "". baseFile memoizes, by key,
// whether an ancestor is a regular file of the base.
func (o *Overlay) conflict(key string, f overlayFile, baseFile map[string]bool) string {
	var ancestors []string
	for k, d := key, f.display; ; {
		pKey, pDisplay, ok := parent(k, d)
		if !ok {
			break
		}
		if _, isFile := o.files[pKey]; isFile {
			return "below the overlay file " + pDisplay
		}
		ancestors = append(ancestors, pDisplay)
		k, d = pKey, pDisplay
	}
	// The nearest ancestor the base knows decides: a file is in the way, a
	// directory means every higher one is a directory too.
	for _, display := range ancestors {
		pKey := normalize(display)
		isFile, ok := baseFile[pKey]
		if !ok {
			info, err := o.base.Stat(display)
			if err != nil {
				continue
			}
			isFile = !info.IsDir()
			baseFile[pKey] = isFile
		}
		if isFile {
			return "below the base file " + display
		}
		break
	}
	if o.baseDir(f.display) {
		return "the base has a directory at this path"
	}
	return ""
}

// baseDir reports whether the base has a directory at p (a MemFS only knows
// directories through their files).
func (o *Overlay) baseDir(p string) bool {
	if info, err := o.base.Stat(p); err == nil {
		return info.IsDir()
	}
	_, err := ReadDirUnrecorded(o.base, p)
	return err == nil
}

// InMemory answers as the base does: overlay files are in memory anyway.
func (o *Overlay) InMemory() bool { return IsInMemory(o.base) }

// RealPathWith returns the path the base gives it. A file or directory that
// only the overlay holds has no real path: its parent's real path is used.
func (o *Overlay) RealPathWith(name string, evalSymlinks func(string) (string, error)) (string, error) {
	display := o.abs(name)
	if !o.synthesized(display) {
		return RealPathWith(o.base, name, evalSymlinks)
	}
	_, pDisplay, ok := parent(normalize(name), name)
	if !ok {
		return filepath.Clean(name), nil
	}
	dir, err := o.RealPathWith(pDisplay, evalSymlinks)
	if err != nil {
		return filepath.Clean(name), nil
	}
	return filepath.Join(dir, filepath.Base(display)), nil
}

// Source is the overlay file's own path, which no other file backs; any other
// path answers as the base does.
func (o *Overlay) Source(name string) string {
	if _, ok := o.files[o.key(name)]; ok {
		return filepath.Clean(name)
	}
	return Source(o.base, name)
}

// ViewID answers as the base does: the overlay adds files, not another view.
func (o *Overlay) ViewID() string { return ViewID(o.base) }

// RecordMissing answers as the base does.
func (o *Overlay) RecordMissing(name string) bool { return RecordMissing(o.base, name) }

// DirInfo describes a directory only the overlay holds, else answers as the base does.
func (o *Overlay) DirInfo(name string) (fs.FileInfo, bool) {
	key := o.key(name)
	if len(o.kids[key]) > 0 {
		return memFileInfo{name: path.Base(key), dir: true}, true
	}
	return DirInfo(o.base, name)
}

// synthesized reports whether only the overlay serves the path.
func (o *Overlay) synthesized(display string) bool {
	key := normalize(display)
	if _, ok := o.files[key]; ok {
		return true
	}
	if len(o.kids[key]) == 0 {
		return false
	}
	_, err := o.base.Stat(display)
	return errors.Is(err, fs.ErrNotExist)
}

// abs returns name as the base resolves it (MemFS keeps forward slashes).
func (o *Overlay) abs(name string) string { return AbsOrClean(o.base, name) }

func (o *Overlay) key(name string) string { return normalize(o.abs(name)) }

// ReadFile reads an overlay file, else the base file.
func (o *Overlay) ReadFile(name string) ([]byte, error) {
	if f, ok := o.files[o.key(name)]; ok {
		return append([]byte(nil), f.content...), nil
	}
	return o.base.ReadFile(name)
}

// Stat stats an overlay file, else the base path, else an overlay-only directory.
func (o *Overlay) Stat(name string) (fs.FileInfo, error) {
	key := o.key(name)
	if f, ok := o.files[key]; ok {
		return memFileInfo{name: path.Base(key), size: int64(len(f.content))}, nil
	}
	info, err := o.base.Stat(name)
	if errors.Is(err, fs.ErrNotExist) && len(o.kids[key]) > 0 {
		return memFileInfo{name: path.Base(key), dir: true}, nil
	}
	return info, err
}

// ReadDir merges the base entries with the overlay entries of the directory.
func (o *Overlay) ReadDir(name string) ([]fs.DirEntry, error) {
	return o.readDir(name, true)
}

// ReadDirUnrecorded is ReadDir without recording a base miss.
func (o *Overlay) ReadDirUnrecorded(name string) ([]fs.DirEntry, error) {
	return o.readDir(name, false)
}

// readDir reads the base without recording a miss when the overlay holds
// entries under name (the directory exists) or record is false.
func (o *Overlay) readDir(name string, record bool) ([]fs.DirEntry, error) {
	extra := o.kids[o.key(name)]
	var entries []fs.DirEntry
	var err error
	if !record || len(extra) > 0 {
		entries, err = ReadDirUnrecorded(o.base, name)
	} else {
		entries, err = o.base.ReadDir(name)
	}
	// Only a missing base directory is made up for; other errors are real.
	if err != nil && (len(extra) == 0 || !errors.Is(err, fs.ErrNotExist)) {
		return nil, err
	}
	byName := make(map[string]fs.DirEntry, len(entries)+len(extra))
	for _, e := range entries {
		byName[e.Name()] = e
	}
	for n, e := range extra {
		if _, ok := byName[n]; ok && e.IsDir() {
			continue
		}
		byName[n] = e
	}
	out := make([]fs.DirEntry, 0, len(byName))
	for _, e := range byName {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name() < out[j].Name() })
	return out, nil
}

// Glob returns the sorted, deduplicated union of the base matches and the
// overlay files and directories matching pattern, all in the pattern's form.
func (o *Overlay) Glob(pattern string) ([]string, error) {
	out, err := o.base.Glob(pattern)
	if err != nil {
		return nil, err
	}
	pat := o.key(pattern)
	seen := make(map[string]struct{}, len(out))
	for _, p := range out {
		seen[o.key(p)] = struct{}{}
	}
	add := func(key, display string) error {
		ok, err := path.Match(pat, key)
		if err != nil {
			return err
		}
		if _, dup := seen[key]; ok && !dup {
			out = append(out, displayForm(o.base, patternForm(pattern, display)))
			seen[key] = struct{}{}
		}
		return nil
	}
	for key, f := range o.files {
		if err := add(key, f.display); err != nil {
			return nil, err
		}
	}
	for key, display := range o.dirs {
		if _, _, ok := parent(key, display); !ok {
			continue // a root is no entry of any directory
		}
		if err := add(key, display); err != nil {
			return nil, err
		}
	}
	sort.Strings(out)
	return out, nil
}

// isRooted reports whether p starts at a root. A path without a drive letter is
// rooted on Windows although filepath.IsAbs says otherwise; MemFS keeps such paths.
func isRooted(p string) bool {
	return filepath.IsAbs(p) || strings.HasPrefix(filepath.ToSlash(p), "/")
}

// displayForm writes p in the separator fsys uses: slashes in memory, the host's on disk.
func displayForm(fsys FS, p string) string {
	if IsInMemory(fsys) {
		return filepath.ToSlash(p)
	}
	return p
}

// patternForm writes display as a glob of pattern would: for a relative
// pattern, its leading ".." elements then as many trailing elements as follow them.
func patternForm(pattern, display string) string {
	if isRooted(pattern) {
		return display
	}
	cleaned := filepath.Clean(pattern)
	if cleaned == "." {
		return "."
	}
	sep := string(filepath.Separator)
	elems := strings.Split(cleaned, sep)
	up := 0
	for up < len(elems) && elems[up] == parentElem {
		up++
	}
	shown := strings.Split(filepath.Clean(display), sep)
	rest := len(elems) - up
	if rest > len(shown) {
		return display
	}
	return filepath.Join(append(elems[:up:up], shown[len(shown)-rest:]...)...)
}

// Abs resolves name against the base.
func (o *Overlay) Abs(name string) (string, error) { return o.base.Abs(name) }

var (
	_ FS                  = (*Overlay)(nil)
	_ RealPather          = (*Overlay)(nil)
	_ InMemoryFS          = (*Overlay)(nil)
	_ UnrecordedReadDirer = (*Overlay)(nil)
	_ MissingRecorder     = (*Overlay)(nil)
	_ DirInfoer           = (*Overlay)(nil)
	_ Sourcer             = (*Overlay)(nil)
	_ Viewer              = (*Overlay)(nil)
)
