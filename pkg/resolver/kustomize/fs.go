package kustomize

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
	"gopkg.in/yaml.v3"
	"sigs.k8s.io/kustomize/api/types"
	"sigs.k8s.io/kustomize/kyaml/filesys"
)

// maxServedBytes caps the bytes all renders of one scan may read from the
// repository.
const maxServedBytes = 256 << 20

var errReadOnly = errors.New("read-only filesystem")

type planReadError struct{ err error }

func (e *planReadError) Error() string { return "read planner input: " + e.err.Error() }
func (e *planReadError) Unwrap() error { return e.err }

// failure categories reported for a root that did not render. They come from
// adapter and plan state, never from Kustomize error text.
const (
	ReasonValidation  = "validation"
	ReasonMissingFile = "missing_file"
	ReasonSizeLimit   = "size_limit"
	ReasonBudget      = "budget"
	ReasonTimeout     = "timeout"
	ReasonPlanSkip    = "plan_skip"
	ReasonRenderError = "render_error"
)

// sourceCache keeps the original bytes of every file served, shared by all the
// renders of a scan.
type sourceCache struct {
	mu      sync.Mutex
	files   map[string][]byte
	kusts   map[string]*types.Kustomization
	served  int64
	maxFile int64
	// resolved caches symlink evaluation: paths do not grow symlinks during
	// a read-only scan, and EvalSymlinks' syscalls dominate small renders.
	resolved map[string]string
	// spelled maps a canonical path first reached through a symlinked
	// spelling to that spelling, so reads keep seeing what the view serves there.
	spelled map[string]string
	// transient makes resolveBoth resolve every path afresh, and loadForPlan
	// count the bytes it serves without keeping them in files. seen holds
	// the files another cache already served, as it served them: serving one
	// again charges nothing, and fails unless the file is still what that
	// cache served.
	transient bool
	seen      map[string]servedFile
	// read holds the files planRead served: the kustomizations the planner
	// read, which the renders read in turn. A transient cache records in it
	// those it reads, and in want those another cache read: the pass must
	// read each again, unchanged, since what they listed decided what the
	// renders did not replace.
	read, want map[string]struct{}
}

// servedFile identifies the bytes a cache served for a file.
type servedFile struct {
	size int64
	sum  [sha256.Size]byte
}

// errChanged is a file that is no longer what another cache served.
var errChanged = errors.New("file changed during the scan")

// adapter exposes a vfs.FS to Kustomize as a read-only filesystem confined to
// root. One adapter serves one render; reads are recorded in its read set.
type adapter struct {
	fsys     vfs.FS
	root     string
	cache    *sourceCache
	rootKust string
	rootCopy []byte
	reads    map[string]struct{}
	// loaded maps a kustomization to the directories Kustomize loaded it from:
	// the entries it lists are relative to those, whatever its real location.
	loaded map[string][]string
	reason string
}

func (a *adapter) refuse(reason string) {
	if a.reason == "" {
		a.reason = reason
	}
}

// resolve returns the absolute, symlink-free form of p when it lies inside the
// confinement root. Results are cached on the scan's shared cache.
func (a *adapter) resolve(p string) (string, bool) {
	_, abs, ok := a.resolveBoth(p)
	return abs, ok
}

// resolveBoth returns, with resolve's answer, the path to read p through: the
// view may serve entries under a spelling that crosses a symlink, so reads
// keep it and only confinement uses the canonical form.
func (a *adapter) resolveBoth(p string) (lookup, abs string, ok bool) {
	abs, err := a.fsys.Abs(p)
	if err != nil {
		return "", "", false
	}
	abs = filepath.Clean(abs)
	orig := abs
	a.cache.mu.Lock()
	resolved, cached := a.cache.resolved[orig]
	a.cache.mu.Unlock()
	// The fragment pass resolves few paths, after the renders: each is
	// resolved as it is used, not as it was first.
	cached = cached && !a.cache.transient
	if !cached {
		abs = a.realPath(orig)
		a.cache.mu.Lock()
		a.cache.resolved[orig] = abs
		a.cache.mu.Unlock()
	} else {
		abs = resolved
	}
	if !a.inside(abs) {
		return "", abs, false
	}
	lookup = a.spell(orig, abs)
	// A spelling saved or cached earlier may have been relinked since:
	// confinement holds for the path read, so it must still lead to abs.
	if lookup != abs && (cached || lookup != orig) && a.realPath(lookup) != abs {
		return "", abs, false
	}
	return lookup, abs, true
}

// realPath returns the symlink-free form of p, or of its directory joined to
// its name when p names no file.
func (a *adapter) realPath(p string) string {
	if resolved, err := vfs.RealPath(a.fsys, p); err == nil {
		return resolved
	}
	if resolved, err := vfs.RealPath(a.fsys, filepath.Dir(p)); err == nil {
		return filepath.Join(resolved, filepath.Base(p))
	}
	return p
}

// inside reports whether the canonical path abs lies inside the confinement root.
func (a *adapter) inside(abs string) bool {
	return abs == a.root || strings.HasPrefix(abs, a.root+string(filepath.Separator))
}

// spell returns the spelling to read orig through, given its canonical form.
func (a *adapter) spell(orig, canon string) string {
	c := a.cache
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.spelled == nil {
		c.spelled = map[string]string{}
	}
	if orig != canon {
		if _, seen := c.spelled[canon]; !seen {
			c.spelled[canon] = orig
		}
		return orig
	}
	for p := orig; ; {
		if s, ok := c.spelled[p]; ok {
			rel, err := filepath.Rel(p, orig)
			if err != nil {
				return orig
			}
			return filepath.Join(s, rel)
		}
		parent := filepath.Dir(p)
		if parent == p {
			return orig
		}
		p = parent
	}
}

func (a *adapter) stat(p string) (string, fs.FileInfo, bool) {
	_, abs, info, ok := a.statAt(p)
	return abs, info, ok
}

// statAt is stat that also returns the path to read p through.
func (a *adapter) statAt(p string) (lookup, abs string, info fs.FileInfo, ok bool) {
	lookup, abs, ok = a.resolveBoth(p)
	if !ok {
		return "", "", nil, false
	}
	info, err := a.fsys.Stat(lookup)
	if err != nil {
		// MemFS knows only files; its directories are synthesized from them.
		if info, ok := vfs.DirInfo(a.fsys, lookup); ok {
			return lookup, abs, info, true
		}
		return "", "", nil, false
	}
	return lookup, abs, info, true
}

func (a *adapter) ReadFile(p string) ([]byte, error) {
	lookup, abs, ok := a.resolveBoth(p)
	if !ok {
		a.refuse(ReasonValidation)
		return nil, fs.ErrNotExist
	}
	// The role follows the requested name, not the symlink target: a
	// kustomization.yaml symlink to an ordinary file is still validated as a
	// kustomization, so a remote resource cannot reach Kustomize's loaders.
	kust := IsKustomizationFile(filepath.Base(p))
	if kust {
		a.recordLoadedDir(abs, filepath.Dir(p))
	}
	if abs == a.rootKust && a.rootCopy != nil {
		a.reads[abs] = struct{}{}
		return a.rootCopy, nil
	}
	content, err := a.load(abs, lookup, kust)
	if err != nil {
		return nil, err
	}
	a.reads[abs] = struct{}{}
	return content, nil
}

func (a *adapter) recordLoadedDir(kustomization, dir string) {
	if a.loaded == nil {
		a.loaded = map[string][]string{}
	}
	if !slices.Contains(a.loaded[kustomization], dir) {
		a.loaded[kustomization] = append(a.loaded[kustomization], dir)
	}
}

// load returns the original bytes of abs, read through lookup, validated as a
// kustomization when the requested role is one, from the cache or the filesystem.
func (a *adapter) load(abs, lookup string, kustomization bool) ([]byte, error) {
	c := a.cache
	c.mu.Lock()
	defer c.mu.Unlock()
	if content, ok := c.files[abs]; ok {
		if kustomization && c.kusts[abs] == nil {
			// First requested under another name, or invalid: decode now.
			k, err := decodeKustomization(content)
			if err != nil {
				a.refuse(ReasonValidation)
				return nil, err
			}
			c.kusts[abs] = k
		}
		return content, nil
	}
	info, err := a.fsys.Stat(lookup)
	if err != nil || !info.Mode().IsRegular() {
		// A miss is never recorded: Kustomize probes names that do not exist.
		// Only regular files are served: a device or FIFO could block forever.
		return nil, fs.ErrNotExist
	}
	if info.Size() > c.maxFile {
		a.refuse(ReasonSizeLimit)
		return nil, errRefused
	}
	if c.served+info.Size() > maxServedBytes {
		a.refuse(ReasonBudget)
		return nil, errRefused
	}
	content, err := a.fsys.ReadFile(lookup)
	if err != nil {
		return nil, fs.ErrNotExist
	}
	c.served += int64(len(content))
	c.files[abs] = content
	if kustomization {
		k, err := decodeKustomization(content)
		if err != nil {
			a.refuse(ReasonValidation)
			return nil, err
		}
		c.kusts[abs] = k
	}
	return content, nil
}

// planRead reads p for the planner: see Renderer.BoundedRead.
func (a *adapter) planRead(p string) ([]byte, error) {
	lookup, abs, ok := a.resolveBoth(p)
	switch {
	case ok:
		content, err := a.loadForPlan(abs, lookup)
		if err == nil {
			a.cache.mu.Lock()
			if a.cache.read == nil {
				a.cache.read = map[string]struct{}{}
			}
			a.cache.read[abs] = struct{}{}
			a.cache.mu.Unlock()
		}
		return content, err
	case a.inside(abs):
		// Its spelling was relinked: the file may exist, elsewhere.
		return nil, &planReadError{err: errChanged}
	}
	return nil, fs.ErrNotExist
}

// loadForPlan serves bounded raw bytes so planning can inspect local children
// of a readable kustomization that the renderer will refuse to execute.
func (a *adapter) loadForPlan(abs, lookup string) ([]byte, error) {
	c := a.cache
	c.mu.Lock()
	defer c.mu.Unlock()
	if content, ok := c.files[abs]; ok {
		return content, nil
	}
	if want, seen := c.seen[abs]; seen {
		return a.reread(lookup, want)
	}
	info, err := a.fsys.Stat(lookup)
	switch {
	case err != nil && isAbsent(err):
		return nil, fs.ErrNotExist
	case err != nil:
		return nil, err
	case !info.Mode().IsRegular(), info.Size() > c.maxFile:
		return nil, errRefused
	case c.served+info.Size() > maxServedBytes:
		return nil, errRefused
	}
	content, err := a.fsys.ReadFile(lookup)
	if err != nil {
		return nil, &planReadError{err: err}
	}
	c.served += int64(len(content))
	if !c.transient {
		c.files[abs] = content
	}
	return content, nil
}

// reread serves again a file another cache served, charging nothing, and
// fails unless it is still the file that cache served. a.cache.mu is held.
func (a *adapter) reread(lookup string, want servedFile) ([]byte, error) {
	info, err := a.fsys.Stat(lookup)
	if err != nil || !info.Mode().IsRegular() || info.Size() != want.size {
		return nil, &planReadError{err: errChanged}
	}
	content, err := a.fsys.ReadFile(lookup)
	if err != nil {
		return nil, &planReadError{err: err}
	}
	if sha256.Sum256(content) != want.sum {
		return nil, &planReadError{err: errChanged}
	}
	return content, nil
}

func (a *adapter) Open(p string) (filesys.File, error) {
	content, err := a.ReadFile(p)
	if err != nil {
		return nil, err
	}
	lookup, _, _ := a.resolveBoth(p)
	info, err := a.fsys.Stat(lookup)
	if err != nil {
		return nil, err
	}
	return &file{Reader: bytes.NewReader(content), info: info}, nil
}

func (a *adapter) IsDir(p string) bool {
	_, info, ok := a.stat(p)
	return ok && info.IsDir()
}

func (a *adapter) Exists(p string) bool {
	_, _, ok := a.stat(p)
	return ok
}

func (a *adapter) ReadDir(p string) ([]string, error) {
	lookup, _, info, ok := a.statAt(p)
	if !ok || !info.IsDir() {
		return nil, fs.ErrNotExist
	}
	entries, err := a.fsys.ReadDir(lookup)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names, nil
}

func (a *adapter) CleanedAbs(p string) (filesys.ConfirmedDir, string, error) {
	abs, info, ok := a.stat(p)
	if !ok {
		return "", "", fs.ErrNotExist
	}
	if info.IsDir() {
		return filesys.ConfirmedDir(abs), "", nil
	}
	return filesys.ConfirmedDir(filepath.Dir(abs)), filepath.Base(abs), nil
}

func (a *adapter) Glob(pattern string) ([]string, error) {
	lookup, abs, ok := a.resolveBoth(filepath.Dir(pattern))
	if !ok {
		return nil, nil
	}
	matches, err := a.fsys.Glob(filepath.Join(lookup, filepath.Base(pattern)))
	if err != nil {
		return nil, err
	}
	out := matches[:0]
	for _, m := range matches {
		if _, ok := a.resolve(m); ok {
			out = append(out, filepath.Join(abs, filepath.Base(m)))
		}
	}
	sort.Strings(out)
	return out, nil
}

func (a *adapter) Walk(p string, walkFn filepath.WalkFunc) error {
	abs, info, ok := a.stat(p)
	if !ok {
		return walkFn(p, nil, fs.ErrNotExist)
	}
	if err := walkFn(abs, info, nil); err != nil || !info.IsDir() {
		if errors.Is(err, filepath.SkipDir) {
			return nil
		}
		return err
	}
	names, err := a.ReadDir(abs)
	if err != nil {
		return err
	}
	for _, n := range names {
		if err := a.Walk(filepath.Join(abs, n), walkFn); err != nil && !errors.Is(err, filepath.SkipDir) {
			return err
		}
	}
	return nil
}

func (a *adapter) Create(string) (filesys.File, error) { return nil, errReadOnly }
func (a *adapter) Mkdir(string) error                  { return errReadOnly }
func (a *adapter) MkdirAll(string) error               { return errReadOnly }
func (a *adapter) RemoveAll(string) error              { return errReadOnly }
func (a *adapter) WriteFile(string, []byte) error      { return errReadOnly }

var _ filesys.FileSystem = (*adapter)(nil)

type file struct {
	*bytes.Reader
	info fs.FileInfo
}

func (f *file) Write([]byte) (int, error)  { return 0, errReadOnly }
func (f *file) Close() error               { return nil }
func (f *file) Stat() (os.FileInfo, error) { return f.info, nil }

// withOriginAnnotations returns content with originAnnotations added to
// buildMetadata, or nil when content is not a mapping.
func withOriginAnnotations(content []byte) []byte {
	var doc yaml.Node
	if err := yaml.Unmarshal(content, &doc); err != nil || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return nil
	}
	m := doc.Content[0]
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value != "buildMetadata" {
			continue
		}
		seq := m.Content[i+1]
		if seq.Kind != yaml.SequenceNode {
			return nil
		}
		for _, v := range seq.Content {
			if v.Value == types.OriginAnnotations {
				return content
			}
		}
		seq.Content = append(seq.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: types.OriginAnnotations})
		out, err := yaml.Marshal(&doc)
		if err != nil {
			return nil
		}
		return out
	}
	m.Content = append(m.Content,
		&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "buildMetadata"},
		&yaml.Node{Kind: yaml.SequenceNode, Content: []*yaml.Node{
			{Kind: yaml.ScalarNode, Tag: "!!str", Value: types.OriginAnnotations},
		}})
	out, err := yaml.Marshal(&doc)
	if err != nil {
		return nil
	}
	return out
}
