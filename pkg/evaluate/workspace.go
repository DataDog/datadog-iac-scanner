/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2026 Datadog, Inc.
 */

package evaluate

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
)

// ErrRepositoryModified reports a repository that changed while its programs
// ran: what the scan would read is no longer what was committed.
var ErrRepositoryModified = errors.New("the repository changed while its programs ran")

const workspaceDirPerm = 0o700

// Workspace is a copy of a repository for its programs to install into and
// run in, so the repository the scan reads is never written. The programs run
// as the same user and can still find the repository, so Verify checks that
// it is byte for byte what it was when the copy was made.
type Workspace struct {
	// Root is the copy.
	Root   string
	source string
	skip   map[string]bool
	files  map[string]entry
}

// entry is what Verify compares of one file: its type and permissions, and
// the digest of its content or a link's target.
type entry struct {
	mode   fs.FileMode
	digest [sha256.Size]byte
}

// NewWorkspace copies source into a new directory under parent, leaving out
// the slash paths in skip, which belong to the caller. Links are copied as
// links; files other than regular files, directories and links are left out.
func NewWorkspace(source, parent string, skip ...string) (*Workspace, error) {
	root, err := os.MkdirTemp(parent, "workspace-")
	if err != nil {
		return nil, err
	}
	w := &Workspace{Root: root, source: source, skip: map[string]bool{}, files: map[string]entry{}}
	for _, p := range skip {
		w.skip[filepath.FromSlash(p)] = true
	}
	err = w.walk(func(rel string, info fs.FileInfo) error {
		target := filepath.Join(root, rel)
		switch {
		case info.IsDir():
			return os.Mkdir(target, workspaceDirPerm)
		case info.Mode()&fs.ModeSymlink != 0:
			link, err := os.Readlink(filepath.Join(source, rel))
			if err != nil {
				return err
			}
			w.files[rel] = entry{mode: info.Mode().Type(), digest: sha256.Sum256([]byte(link))}
			return os.Symlink(w.copiedLink(rel, link), target)
		default:
			digest, err := CopyFile(filepath.Join(source, rel), target, info.Mode().Perm())
			w.files[rel] = entry{mode: info.Mode(), digest: digest}
			return err
		}
	})
	if err != nil {
		_ = w.Remove()
		return nil, fmt.Errorf("copying the repository: %w", err)
	}
	return w, nil
}

// copiedLink is the target of the copy of the link rel to link: it points
// where the link does, the repository's files being those of the copy. A
// relative link that stays in the repository is kept as it is.
func (w *Workspace) copiedLink(rel, link string) string {
	target := link
	if !filepath.IsAbs(link) {
		target = filepath.Join(w.source, filepath.Dir(rel), link)
	}
	inside, err := filepath.Rel(w.source, filepath.Clean(target))
	switch {
	case err != nil || !filepath.IsLocal(inside):
		return filepath.Clean(target) // outside, as the original resolves it
	case filepath.IsAbs(link):
		return filepath.Join(w.Root, inside)
	default:
		return link
	}
}

// Verify returns ErrRepositoryModified if a file of the repository was added,
// removed or changed since the copy was made.
func (w *Workspace) Verify() error {
	seen := 0
	err := w.walk(func(rel string, info fs.FileInfo) error {
		if info.IsDir() {
			return nil
		}
		want, ok := w.files[rel]
		if !ok {
			return fmt.Errorf("%w: %s was added", ErrRepositoryModified, filepath.ToSlash(rel))
		}
		seen++
		got := entry{mode: info.Mode()}
		if info.Mode()&fs.ModeSymlink != 0 {
			got.mode = info.Mode().Type()
			link, err := os.Readlink(filepath.Join(w.source, rel))
			if err != nil {
				return err
			}
			got.digest = sha256.Sum256([]byte(link))
		} else {
			digest, err := hashFile(filepath.Join(w.source, rel))
			if err != nil {
				return err
			}
			got.digest = digest
		}
		if got != want {
			return fmt.Errorf("%w: %s was changed", ErrRepositoryModified, filepath.ToSlash(rel))
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, ErrRepositoryModified) {
			return err
		}
		return fmt.Errorf("%w: %w", ErrRepositoryModified, err)
	}
	if seen != len(w.files) {
		return fmt.Errorf("%w: files were removed", ErrRepositoryModified)
	}
	return nil
}

// Remove deletes the copy.
func (w *Workspace) Remove() error {
	_ = filepath.WalkDir(w.Root, func(p string, d fs.DirEntry, err error) error {
		// The programs may have left directories they cannot be removed from.
		if err == nil && d.IsDir() {
			_ = os.Chmod(p, workspaceDirPerm) //nolint:gosec // the programs are dead: nothing swaps a path anymore
		}
		return nil
	})
	return os.RemoveAll(w.Root)
}

// walk calls fn for each file and directory under the source, root excluded,
// with its path relative to it, in lexical order, skipping w.skip.
func (w *Workspace) walk(fn func(rel string, info fs.FileInfo) error) error {
	return filepath.WalkDir(w.source, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(w.source, p)
		if err != nil || rel == "." {
			return err
		}
		if w.skip[rel] {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		info, err := os.Lstat(p)
		if err != nil {
			return err
		}
		if !info.IsDir() && !info.Mode().IsRegular() && info.Mode()&fs.ModeSymlink == 0 {
			return nil
		}
		return fn(rel, info)
	})
}

// CopyFile copies the regular file source to target, which must not exist,
// and returns the digest of what it copied.
func CopyFile(source, target string, perm fs.FileMode) ([sha256.Size]byte, error) {
	var digest [sha256.Size]byte
	in, err := os.Open(source) //nolint:gosec // a regular file the caller chose
	if err != nil {
		return digest, err
	}
	defer func() { _ = in.Close() }()
	out, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm) //nolint:gosec // a new file the caller chose
	if err != nil {
		return digest, err
	}
	h := sha256.New()
	_, err = io.Copy(io.MultiWriter(out, h), in)
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	copy(digest[:], h.Sum(nil))
	return digest, err
}

func hashFile(name string) ([sha256.Size]byte, error) {
	var digest [sha256.Size]byte
	f, err := os.Open(name) //nolint:gosec // a file of the repository being verified
	if err != nil {
		return digest, err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return digest, err
	}
	copy(digest[:], h.Sum(nil))
	return digest, nil
}
