package kustomize

import (
	"io/fs"
	"path/filepath"

	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
)

// confinedFS is what the Helm renderer reads a chart through: the adapter's
// view of the repository, which serves only what lies inside the confinement
// root once links are resolved, and only regular files within the size budgets.
// A chart cannot read outside the repository, nor around the budgets, through
// a link.
type confinedFS struct{ a *adapter }

var _ vfs.FS = confinedFS{}

func (c confinedFS) ReadFile(name string) ([]byte, error) {
	lookup, abs, ok := c.a.resolveBoth(name)
	if !ok {
		return nil, fs.ErrNotExist
	}
	return c.a.loadForPlan(abs, lookup)
}

func (c confinedFS) Stat(name string) (fs.FileInfo, error) {
	_, _, info, ok := c.a.statAt(name)
	if !ok {
		return nil, fs.ErrNotExist
	}
	return info, nil
}

// ReadDir lists the entries of name that lie inside the root, each described
// by what it resolves to.
func (c confinedFS) ReadDir(name string) ([]fs.DirEntry, error) {
	lookup, _, info, ok := c.a.statAt(name)
	if !ok || !info.IsDir() {
		return nil, fs.ErrNotExist
	}
	entries, err := c.a.fsys.ReadDir(lookup)
	if err != nil {
		return nil, err
	}
	out := entries[:0:0]
	for _, e := range entries {
		if _, _, resolved, ok := c.a.statAt(filepath.Join(lookup, e.Name())); ok {
			out = append(out, fs.FileInfoToDirEntry(namedInfo{FileInfo: resolved, name: e.Name()}))
		}
	}
	return out, nil
}

func (c confinedFS) Glob(pattern string) ([]string, error) {
	matches, err := c.a.fsys.Glob(pattern)
	if err != nil {
		return nil, err
	}
	out := matches[:0:0]
	for _, m := range matches {
		if _, ok := c.a.resolve(m); ok {
			out = append(out, m)
		}
	}
	return out, nil
}

func (c confinedFS) Abs(name string) (string, error) { return c.a.fsys.Abs(name) }

// namedInfo gives a resolved file the name of the entry that led to it, as a
// link is listed under its own name.
type namedInfo struct {
	fs.FileInfo
	name string
}

func (n namedInfo) Name() string { return n.name }
