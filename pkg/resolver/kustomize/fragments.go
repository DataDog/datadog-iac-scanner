package kustomize

import (
	"context"
	"crypto/sha256"
	"errors"
	"io/fs"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
	"sigs.k8s.io/kustomize/api/types"
)

// Fragments returns the files the kustomizations of the repository load only
// as patches, replacements or transformer configurations, and never as a
// resource, base, component or generator input: Kustomize reads such a file
// into a transformer, never into its output. dirs are the kustomization
// directories the scan found; every other kustomization of the repository
// counts too, scanned or not, since any of them might list a file as a
// resource. It walks the whole repository, so it has its own time budget
// rather than the renders' phase budget, and never trips the safety net. It
// returns nil, dropping nothing, when it cannot tell: when the budget or ctx
// ends first, even inside a filesystem call that never returns, and see
// findFragments.
func (r *Renderer) Fragments(ctx context.Context, dirs []string) map[string]struct{} {
	ctx, cancel := context.WithTimeout(ctx, fragmentsTimeout)
	defer cancel()
	p := &fragmentPass{fsys: r.fsys, root: r.confine, cache: r.cache, dirs: dirs}
	done := make(chan map[string]struct{}, 1)
	go func() { done <- p.run(ctx) }()
	select {
	case fragments := <-done:
		return fragments
	case <-ctx.Done():
		// A stalled call holds the pass, not the scan: see fragmentPass.
		return nil
	}
}

// fragmentPass is the work of Fragments, which a filesystem call that never
// returns can hold forever. So it holds nothing of the renderer once it has
// started: it reads through its own adapter, which keeps none of the bytes it
// reads, and holds only the paths it found and the entries of the
// kustomizations it read, not their decoding.
type fragmentPass struct {
	fsys  vfs.FS
	root  string
	cache *sourceCache // the renderer's, until the pass has started
	dirs  []string
}

func (p *fragmentPass) run(ctx context.Context) map[string]struct{} {
	a := p.adapter()
	others, err := kustomizationDirs(ctx, p.fsys, p.root)
	if err != nil {
		return nil
	}
	read, canonical := stoppable(ctx, a.planRead, a.resolve)
	fragments := findFragments(ctx, append(append([]string(nil), p.dirs...), others...), read, canonical, p.fsys.Stat)
	if ctx.Err() != nil {
		// A path skipped after the end could have kept a file.
		return nil
	}
	a.cache.mu.Lock()
	defer a.cache.mu.Unlock()
	for f := range a.cache.want {
		if _, ok := a.cache.read[f]; !ok {
			// Moved or relinked since: what it listed is unread.
			return nil
		}
	}
	return fragments
}

// adapter returns the pass's adapter and lets go of the renderer's cache. The
// adapter keeps no bytes, so a kustomization the planner or the renders read
// is read again, though charged once against the budget they left, and
// through the symlinked spellings they met: a view may serve it only there.
// It keeps their digests instead: a file they read that changed since, or is
// gone, is unreadable to the pass, and a kustomization the planner read that
// the pass does not read again, as a relink leaves, makes it drop nothing:
// what such a file listed decided what stays in the raw scan. Its lock is its
// own, held while it reads, so a read of the pass that never returns leaves
// Source and Release free; a render's own stalled read does not.
func (p *fragmentPass) adapter() *adapter {
	c := p.cache
	p.cache = nil
	c.mu.Lock()
	defer c.mu.Unlock()
	seen := make(map[string]servedFile, len(c.files))
	for f, content := range c.files {
		seen[f] = servedFile{size: int64(len(content)), sum: sha256.Sum256(content)}
	}
	want := map[string]struct{}{}
	for f := range c.read {
		if _, ok := seen[f]; ok {
			want[f] = struct{}{}
		}
	}
	return &adapter{fsys: p.fsys, root: p.root, reads: map[string]struct{}{}, cache: &sourceCache{
		files: map[string][]byte{}, kusts: map[string]*types.Kustomization{}, served: c.served,
		maxFile: c.maxFile, resolved: map[string]string{}, spelled: maps.Clone(c.spelled),
		transient: true, seen: seen, want: want,
	}}
}

// kustomizationDirs lists every directory under root holding a file named
// like a kustomization, without regard to case: a case-insensitive
// filesystem loads any spelling, and elsewhere a directory listed for nothing
// only costs a probe. It skips .git and follows no symlinked directory: the
// kustomizations under one are found by their real path, or lie outside the
// repository. It fails when ctx ends or a directory cannot be listed.
func kustomizationDirs(ctx context.Context, fsys vfs.FS, root string) ([]string, error) {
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
// It returns nil when it cannot tell: an absolute resource or generator entry,
// which the planner never probes; a repository cloned from a file:// URL; an
// entry that leaves the repository; a kustomization that cannot be read, whose
// generator inputs cannot be read or that runs plugins; a kustomization file
// name that resolves outside the repository, as a link out of it does; a
// kept file it cannot stat or compare; or ctx ending first. A file is kept when the path of an
// entry names it, by whatever spelling, link or case: stat tells.
func findFragments(ctx context.Context, dirs []string, read func(string) ([]byte, error),
	canonical func(string) (string, bool), stat func(string) (fs.FileInfo, error)) map[string]struct{} {
	f := &fragmentFinder{
		read: read, canonical: canonical, nodes: map[string]plannedKustomization{},
		kept: map[string]struct{}{}, candidates: map[string]struct{}{},
	}
	for _, d := range dirs {
		dir, ok := canonical(d)
		if !ok {
			return nil
		}
		if !f.probe(dir) {
			return nil
		}
	}
	for i := 0; i < len(f.queue); i++ {
		if !f.visit(f.queue[i]) {
			return nil
		}
	}
	return f.fragments(ctx, stat)
}

type fragmentFinder struct {
	read      func(string) ([]byte, error)
	canonical func(string) (string, bool)
	// nodes holds every directory probed, by canonical path; queue the ones
	// holding a kustomization, in the order found.
	nodes map[string]plannedKustomization
	queue []string
	// kept holds the canonical paths entries load as resources or generator
	// inputs, and candidates those they load only into transformers.
	kept, candidates map[string]struct{}
}

// probe loads the kustomization of the canonical directory dir once and
// queues it when there is one. It reports false when it cannot tell: a
// kustomization file name there resolves outside the repository, which the
// planner's reader reports as absent.
func (f *fragmentFinder) probe(dir string) bool {
	if _, seen := f.nodes[dir]; seen {
		return true
	}
	for _, n := range KustomizationFileNames {
		if _, inside := f.canonical(filepath.Join(dir, n)); !inside {
			return false
		}
	}
	node := loadKustomization(dir, f.read)
	node.k = nil // only its entries count here
	f.nodes[dir] = node
	if node.found {
		f.queue = append(f.queue, dir)
	}
	return true
}

func (f *fragmentFinder) visit(dir string) bool {
	node := f.nodes[dir]
	if !node.inputsKnown {
		// Never set when the edges are unknown either.
		return false
	}
	for _, n := range KustomizationFileNames {
		f.keep(filepath.Join(dir, n))
	}
	for _, entry := range node.dependencies {
		if !f.resource(dir, entry) {
			return false
		}
	}
	for _, input := range node.inputs {
		switch {
		case input.generated && isAbsoluteEntry(input.entry):
			return false
		case input.generated:
			f.keep(filepath.Join(dir, filepath.FromSlash(input.entry)))
		case isRemoteFile(input.entry) || isAbsoluteEntry(input.entry):
			// Never probed: a fragment is only ever a file below the tree.
		default:
			// A kustomization file is kept by the visit of its directory.
			if p, ok := f.canonical(filepath.Join(dir, filepath.FromSlash(input.entry))); ok {
				f.candidates[p] = struct{}{}
			}
		}
	}
	return true
}

// resource keeps what a resources, bases or components entry of the
// kustomization in dir can load, and reports false when it cannot tell.
func (f *fragmentFinder) resource(dir, entry string) bool {
	if isAbsoluteEntry(entry) || isFileRepoSpec(entry) {
		return false
	}
	p, ok := f.canonical(filepath.Join(dir, filepath.FromSlash(entry)))
	if !ok {
		return false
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
// case-insensitive or a normalization-insensitive filesystem allows. It
// returns nil when a kept file cannot be compared: a filesystem that does not
// serve the operating system's file information cannot tell a hard link. It
// also returns nil once ctx ends, checked before every stat and comparison:
// either can take long on a slow filesystem, and on Windows a comparison
// opens the files.
func (f *fragmentFinder) fragments(ctx context.Context, stat func(string) (fs.FileInfo, error)) map[string]struct{} {
	bySize := map[int64][]fs.FileInfo{}
	for p := range f.kept {
		if ctx.Err() != nil {
			return nil
		}
		info, err := stat(p)
		if err != nil {
			if isAbsent(err) {
				continue
			}
			return nil
		}
		if ctx.Err() != nil || !sameFile(info, info) {
			return nil
		}
		bySize[info.Size()] = append(bySize[info.Size()], info)
	}
	out := map[string]struct{}{}
	for p := range f.candidates {
		if ctx.Err() != nil {
			return nil
		}
		if _, kept := f.kept[p]; kept {
			continue
		}
		info, err := stat(p)
		if err != nil || !info.Mode().IsRegular() || sameAsAny(ctx, info, bySize[info.Size()]) {
			continue
		}
		out[p] = struct{}{}
	}
	if ctx.Err() != nil {
		return nil
	}
	return out
}

// sameAsAny reports whether info is the same file as one of others. It
// compares nothing once ctx ends and reports true, so the caller keeps the
// file; the caller then returns nil.
func sameAsAny(ctx context.Context, info fs.FileInfo, others []fs.FileInfo) bool {
	for _, o := range others {
		if ctx.Err() != nil || sameFile(info, o) {
			return true
		}
	}
	return false
}

// sameFile is os.SameFile; tests count the comparisons through it.
var sameFile = os.SameFile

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
