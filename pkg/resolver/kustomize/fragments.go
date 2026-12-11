package kustomize

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
)

// Fragments returns the files the kustomizations of the repository load only
// as patches, replacements or transformer configurations, and never as a
// resource, base, component or generator input: Kustomize reads such a file
// into a transformer, never into its output. dirs are the kustomization
// directories the scan found; every other kustomization of the repository
// counts too, scanned or not, since any of them might list a file as a
// resource. It walks the whole repository, so it has its own time budget
// rather than the renders' phase budget, and never trips the safety net. It
// returns, for each fragment file, the canonical directories of the
// kustomizations that name it as one. It returns no fragments, and an error
// saying why, when it cannot tell: when the budget or ctx ends first, even
// inside a filesystem call that never returns, and see findFragments. The
// caller then drops nothing.
func (r *Renderer) Fragments(ctx context.Context, dirs []string) (map[string][]string, error) {
	ctx, cancel := context.WithTimeout(ctx, fragmentsTimeout)
	defer cancel()
	p := r.newFragmentPass(dirs)
	done := make(chan fragmentsOutcome, 1)
	go func() {
		fragments, err := p.run(ctx)
		done <- fragmentsOutcome{fragments: fragments, err: err}
	}()
	select {
	case outcome := <-done:
		return outcome.fragments, outcome.err
	case <-ctx.Done():
		// A stalled call holds the pass, not the scan: see fragmentPass.
		return nil, fmt.Errorf("stopped before it finished: %w", ctx.Err())
	}
}

// fragmentsOutcome is what the pass returns, once it finishes.
type fragmentsOutcome struct {
	fragments map[string][]string
	err       error
}

// fragmentPass is the work of Fragments, which a filesystem call that never
// returns can hold forever. So it holds nothing of the renderer: the renders
// hand it the digests of the files they served, the kustomizations the planner
// read and the budget they left, and it keeps no bytes of its own. It reads
// through its own spellings and budget, and checks the digests of what the
// renders served before it serves it again.
type fragmentPass struct {
	fsys    vfs.FS
	root    string
	dirs    []string
	maxFile int64
	// budget is the bytes served so far: the renders' and then the pass's.
	budget int64
	// seen holds the digests of the files the renders served, as they served
	// them: a file in it is served again only unchanged, and charges nothing.
	seen map[string]servedFile
	// planned holds the kustomizations the planner read, which the pass must
	// read again: what they list decided what the renders did not replace.
	planned map[string]struct{}
	// read holds the files the pass read, and spelled the spellings it met.
	read    map[string]struct{}
	spelled map[string]string
}

// newFragmentPass hands the renders' state over to a new pass. It copies what
// it takes, digests and names only, and the renderer's lock is held just for
// the copy.
func (r *Renderer) newFragmentPass(dirs []string) *fragmentPass {
	c := r.cache
	c.mu.Lock()
	defer c.mu.Unlock()
	p := &fragmentPass{
		fsys: r.fsys, root: r.confine, dirs: dirs, maxFile: c.maxFile, budget: c.served,
		seen: make(map[string]servedFile, len(c.files)), planned: map[string]struct{}{},
		read: map[string]struct{}{}, spelled: map[string]string{},
	}
	for f, content := range c.files {
		p.seen[f] = servedFile{size: int64(len(content)), sum: sha256.Sum256(content)}
	}
	for f := range c.read {
		if _, ok := p.seen[f]; ok {
			p.planned[f] = struct{}{}
		}
	}
	maps.Copy(p.spelled, c.spelled)
	return p
}

func (p *fragmentPass) run(ctx context.Context) (map[string][]string, error) {
	others, err := repositoryKustomizationDirs(ctx, p.fsys, p.root)
	if err != nil {
		return nil, fmt.Errorf("listing the repository: %w", err)
	}
	read, canonical := stoppable(ctx, p.planRead, p.canonical)
	stat, same := stoppableFiles(ctx, p.fsys.Stat, os.SameFile)
	fragments, err := findFragments(append(append([]string(nil), p.dirs...), others...), read, canonical, stat, same)
	if ctx.Err() != nil {
		// A path skipped after the end could have kept a file.
		return nil, fmt.Errorf("stopped before it finished: %w", ctx.Err())
	}
	if err != nil {
		return nil, err
	}
	for f := range p.planned {
		if _, ok := p.read[f]; !ok {
			return nil, fmt.Errorf("%s moved or changed since the plan read it", f)
		}
	}
	return fragments, nil
}

// canonical returns the absolute, symlink-free form of path when it lies inside
// the repository, as the planner's canonical function does.
func (p *fragmentPass) canonical(path string) (string, bool) {
	_, abs, ok := p.resolve(path)
	return abs, ok
}

// resolve returns the spelling to read path through, with its absolute,
// symlink-free form, and whether path lies inside the repository and the
// spelling still leads there. Nothing is cached: a link may have changed since
// a render resolved the path.
func (p *fragmentPass) resolve(path string) (lookup, abs string, ok bool) {
	orig, err := p.fsys.Abs(path)
	if err != nil {
		return "", "", false
	}
	orig = filepath.Clean(orig)
	abs = realPath(p.fsys, orig)
	if !inside(p.root, abs) {
		return "", abs, false
	}
	lookup = spellThrough(p.spelled, orig, abs)
	// A spelling saved earlier may have been relinked since: confinement holds
	// for the path read, so it must still lead to abs.
	if lookup != abs && lookup != orig && realPath(p.fsys, lookup) != abs {
		return "", abs, false
	}
	return lookup, abs, true
}

// planRead reads path for the planner, as the renders' BoundedRead does.
func (p *fragmentPass) planRead(path string) ([]byte, error) {
	lookup, abs, ok := p.resolve(path)
	switch {
	case ok:
		content, err := p.load(abs, lookup)
		if err == nil {
			p.read[abs] = struct{}{}
		}
		return content, err
	case inside(p.root, abs):
		// Its spelling was relinked: the file may exist, elsewhere.
		return nil, &planReadError{err: errChanged}
	}
	return nil, fs.ErrNotExist
}

// load returns the bytes of abs, read through lookup. A file the renders served
// is served again only when it is still what they served, and charges nothing;
// any other is charged to the budget, under the same limits as a render.
func (p *fragmentPass) load(abs, lookup string) ([]byte, error) {
	if want, seen := p.seen[abs]; seen {
		return p.reread(lookup, want)
	}
	info, err := p.fsys.Stat(lookup)
	switch {
	case err != nil && isAbsent(err):
		return nil, fs.ErrNotExist
	case err != nil:
		return nil, err
	case !info.Mode().IsRegular(), info.Size() > p.maxFile:
		return nil, errRefused
	case p.budget+info.Size() > maxServedBytes:
		return nil, errRefused
	}
	content, err := p.fsys.ReadFile(lookup)
	if err != nil {
		return nil, &planReadError{err: err}
	}
	p.budget += int64(len(content))
	return content, nil
}

// reread serves again a file the renders served, and fails unless it is still
// the file they served.
func (p *fragmentPass) reread(lookup string, want servedFile) ([]byte, error) {
	info, err := p.fsys.Stat(lookup)
	if err != nil || !info.Mode().IsRegular() || info.Size() != want.size {
		return nil, &planReadError{err: errChanged}
	}
	content, err := p.fsys.ReadFile(lookup)
	if err != nil {
		return nil, &planReadError{err: err}
	}
	if sha256.Sum256(content) != want.sum {
		return nil, &planReadError{err: errChanged}
	}
	return content, nil
}

// repositoryKustomizationDirs lists every directory under root holding a file named
// like a kustomization, without regard to case: a case-insensitive
// filesystem loads any spelling, and elsewhere a directory listed for nothing
// only costs a probe. It skips .git and follows no symlinked directory: the
// kustomizations under one are found by their real path, or lie outside the
// repository. It fails when ctx ends or a directory cannot be listed.
func repositoryKustomizationDirs(ctx context.Context, fsys vfs.FS, root string) ([]string, error) {
	var out []string
	stack := []string{root}
	for len(stack) > 0 {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		dir := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		entries, err := fsys.ReadDir(dir)
		if err != nil {
			return nil, err
		}
		holds := false
		for _, e := range entries {
			switch {
			case e.IsDir():
				if e.Name() != ".git" {
					stack = append(stack, filepath.Join(dir, e.Name()))
				}
			case isKustomizationName(e.Name()):
				holds = true
			}
		}
		if holds {
			out = append(out, dir)
		}
	}
	return out, nil
}

func isKustomizationName(name string) bool {
	for _, n := range KustomizationFileNames {
		if strings.EqualFold(name, n) {
			return true
		}
	}
	return false
}

// findFragments resolves, for every kustomization reachable from dirs, what
// Kustomize can load from each of its entries, and returns the patch,
// replacement and configuration files that none of them keeps.
//
// Kustomize v0.21.1 tries a resources or bases entry as a file first
// (FileLoader.Load: an HTTP(S) URL is fetched, an absolute path read as is,
// anything else joined to the kustomization's directory), then as a directory
// or a repository (FileLoader.New), which a components entry always is. A
// fetch that fails short of an HTTP status falls back to a directory as well.
// So every entry that is not absolute is joined to its directory: the file it
// names is kept, and a kustomization there is visited in turn, wherever it
// would be cloned from instead. That keeps more than Kustomize loads, never
// less. A generator file input is kept the same way.
//
// It returns an error naming the cause when it cannot tell: an absolute
// resource or generator entry, which the planner never probes; a repository
// cloned from a file:// URL; an entry that leaves the repository; a
// kustomization that cannot be read, whose generator inputs cannot be read or
// that runs plugins; a kustomization file name that resolves outside the
// repository, as a link out of it does; or a kept file it cannot stat or
// compare. A file is kept when the path of an entry names it, by whatever
// spelling, link or case: stat and same tell. Once the caller's context ends,
// read, canonical, stat and same stop doing I/O (see stoppable and
// stoppableFiles), and the caller discards the result.
func findFragments(dirs []string, read func(string) ([]byte, error),
	canonical func(string) (string, bool), stat func(string) (fs.FileInfo, error),
	same func(a, b fs.FileInfo) bool) (map[string][]string, error) {
	f := &fragmentFinder{
		read: read, canonical: canonical, nodes: map[string]plannedKustomization{},
		kept: map[string]struct{}{}, candidates: map[string][]string{},
	}
	for _, d := range dirs {
		dir, ok := canonical(d)
		if !ok {
			return nil, fmt.Errorf("scanned directory %s is outside the repository", d)
		}
		if err := f.probe(dir); err != nil {
			return nil, err
		}
	}
	for i := 0; i < len(f.queue); i++ {
		if err := f.visit(f.queue[i]); err != nil {
			return nil, err
		}
	}
	return f.fragments(stat, same)
}

type fragmentFinder struct {
	read      func(string) ([]byte, error)
	canonical func(string) (string, bool)
	// nodes holds every directory probed, by canonical path; queue the ones
	// holding a kustomization, in the order found.
	nodes map[string]plannedKustomization
	queue []string
	// kept holds the canonical paths entries load as resources or generator
	// inputs, and candidates maps those they load only into transformers to the
	// directories of the kustomizations that load them.
	kept       map[string]struct{}
	candidates map[string][]string
}

// probe loads the kustomization of the canonical directory dir once and
// queues it when there is one. It returns an error when it cannot tell: a
// kustomization file name there resolves outside the repository, which the
// planner's reader reports as absent.
func (f *fragmentFinder) probe(dir string) error {
	if _, seen := f.nodes[dir]; seen {
		return nil
	}
	for _, n := range KustomizationFileNames {
		if _, inside := f.canonical(filepath.Join(dir, n)); !inside {
			return fmt.Errorf("kustomization file %s resolves outside the repository", filepath.Join(dir, n))
		}
	}
	node := loadKustomization(dir, f.read)
	node.k = nil // only its entries count here
	f.nodes[dir] = node
	if node.found {
		f.queue = append(f.queue, dir)
	}
	return nil
}

func (f *fragmentFinder) visit(dir string) error {
	node := f.nodes[dir]
	if !node.inputsKnown {
		// Never set when the edges are unknown either.
		return fmt.Errorf("kustomization %s runs plugins or its files cannot be read", dir)
	}
	for _, n := range KustomizationFileNames {
		f.keep(filepath.Join(dir, n))
	}
	for _, entry := range node.refs.dependencies {
		if err := f.resource(dir, entry); err != nil {
			return err
		}
	}
	for _, entry := range node.refs.generated {
		if isAbsoluteEntry(entry) {
			return fmt.Errorf("generator file %q of %s is absolute", entry, dir)
		}
		f.keep(filepath.Join(dir, filepath.FromSlash(entry)))
	}
	for _, entry := range node.refs.fragments {
		if isRemoteFile(entry) || isAbsoluteEntry(entry) {
			// Never probed: a fragment is only ever a file below the tree.
			continue
		}
		// A kustomization file is kept by the visit of its directory.
		if p, ok := f.canonical(filepath.Join(dir, filepath.FromSlash(entry))); ok {
			f.candidates[p] = append(f.candidates[p], dir)
		}
	}
	return nil
}

// resource keeps what a resources, bases or components entry of the
// kustomization in dir can load, and returns an error when it cannot tell.
func (f *fragmentFinder) resource(dir, entry string) error {
	if isAbsoluteEntry(entry) || isFileRepoSpec(entry) {
		return fmt.Errorf("resource %q of %s is absolute or cloned from a file URL", entry, dir)
	}
	p, ok := f.canonical(filepath.Join(dir, filepath.FromSlash(entry)))
	if !ok {
		return fmt.Errorf("resource %q of %s leaves the repository", entry, dir)
	}
	f.kept[p] = struct{}{}
	return f.probe(p)
}

// keep records path when it lies inside the repository: a file outside is
// never one the scan lists.
func (f *fragmentFinder) keep(path string) {
	if p, ok := f.canonical(path); ok {
		f.kept[p] = struct{}{}
	}
}

// fragments returns the candidates that are not a kept file. Two paths name
// one file when they are equal or stat as the same file, as a hard link, a
// case-insensitive or a normalization-insensitive filesystem allows. It returns
// an error when a kept file cannot be compared: a filesystem that does not serve
// the operating system's file information cannot tell a hard link.
func (f *fragmentFinder) fragments(stat func(string) (fs.FileInfo, error),
	same func(a, b fs.FileInfo) bool) (map[string][]string, error) {
	bySize := map[int64][]fs.FileInfo{}
	for p := range f.kept {
		info, err := stat(p)
		if err != nil {
			if isAbsent(err) {
				continue
			}
			return nil, fmt.Errorf("kept file %s cannot be stat: %w", p, err)
		}
		if !selfComparable(info, same) {
			return nil, fmt.Errorf("kept file %s cannot be compared", p)
		}
		bySize[info.Size()] = append(bySize[info.Size()], info)
	}
	out := map[string][]string{}
	for p, owners := range f.candidates {
		if _, kept := f.kept[p]; kept {
			continue
		}
		info, err := stat(p)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		kept := false
		for _, o := range bySize[info.Size()] {
			if same(info, o) {
				kept = true
				break
			}
		}
		if !kept {
			out[p] = owners
		}
	}
	return out, nil
}

// selfComparable reports whether same can compare info with itself, which
// tells a FileInfo that os.SameFile does not serve.
func selfComparable(info fs.FileInfo, same func(a, b fs.FileInfo) bool) bool {
	return same(info, info)
}

// stoppableFiles makes stat and same do no work once ctx has ended, as stoppable
// does for read and canonical: stat then returns ctx.Err(), and same answers
// that the files are the same, so the caller keeps the file it compares. The
// caller discards its result once ctx has ended.
func stoppableFiles(ctx context.Context, stat func(string) (fs.FileInfo, error),
	same func(a, b fs.FileInfo) bool) (stopStat func(string) (fs.FileInfo, error), stopSame func(a, b fs.FileInfo) bool) {
	stopStat = func(p string) (fs.FileInfo, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return stat(p)
	}
	stopSame = func(a, b fs.FileInfo) bool {
		if ctx.Err() != nil {
			return true
		}
		return same(a, b)
	}
	return stopStat, stopSame
}

// isAbsoluteEntry reports whether Kustomize does not join entry to its
// directory: an absolute path, or on Windows one with a volume. The planner
// never probes one: on Windows a UNC path reaches the network.
func isAbsoluteEntry(entry string) bool {
	p := filepath.FromSlash(entry)
	return filepath.IsAbs(p) || filepath.VolumeName(p) != ""
}

// isFileRepoSpec reports whether Kustomize clones entry from a local
// repository: a file:// URL after at most one git:: prefix, both without
// regard to case, as its repository spec parser reads them.
func isFileRepoSpec(entry string) bool {
	return strings.HasPrefix(strings.TrimPrefix(strings.ToLower(entry), "git::"), "file://")
}

// isRemoteFile reports whether Kustomize's file loader fetches entry over
// HTTP instead of reading a local file (IsRemoteFile in its loader).
func isRemoteFile(entry string) bool {
	u, err := url.Parse(entry)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https")
}

// isAbsent reports whether err says a path names no file: it does not exist,
// crosses a file, or holds a character the filesystem does not allow in a
// name, which no file can have.
func isAbsent(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) || isInvalidName(err)
}
