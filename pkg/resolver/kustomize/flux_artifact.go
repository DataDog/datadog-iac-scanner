package kustomize

import (
	"bytes"
	"context"
	"io/fs"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/fluxcd/pkg/sourceignore"
	"github.com/fluxcd/pkg/sourceignore/gitignore"
)

// FluxArtifact tells which files of the repository the artifact Flux's
// source-controller makes of a GitRepository leaves out, so a Flux deployment
// is built from what the artifact holds. It follows the controller: the
// .sourceignore files of the whole tree and the source's spec.ignore form one
// pattern list (sourceignore.LoadIgnorePatterns), matched with Flux's own
// matcher, which adds its default exclusions only when there is no pattern at
// all (storage.SourceIgnoreFilter). The archive holds regular files alone, so
// nothing reached through a symlink is in it, and it is walked to the end, so a
// file an excluded directory holds is archived when a later pattern includes it
// again, and extraction recreates the directory.
type FluxArtifact struct {
	// ctx bounds the walks this view starts; to a view whose walk for ignore
	// files is cut, the artifact is unknown, and lacks everything.
	ctx context.Context
	*artifactState
}

// artifactState is what the views of one artifact share.
type artifactState struct {
	repo      string
	canonical func(string) (string, bool)
	read      func(string) ([]byte, error)
	list      func(string) ([]fs.DirEntry, error)

	// load guards patterns, which are kept once a walk finishes: a walk a
	// view's context cuts is not kept, and a view with time left walks again.
	load     sync.Mutex
	loaded   bool
	patterns []gitignore.Pattern
	mu       sync.Mutex
	matchers map[string]gitignore.Matcher
	// dirs caches, per spec.ignore and directory, whether the archive holds a
	// file below an excluded directory.
	dirs map[string]bool
}

// NewFluxArtifact returns the artifact test for the repository at repo,
// reading the ignore files through read and listing directories with list,
// within ctx.
func NewFluxArtifact(ctx context.Context, repo string, canonical func(string) (string, bool),
	read func(string) ([]byte, error), list func(string) ([]fs.DirEntry, error)) *FluxArtifact {
	return &FluxArtifact{ctx: ctx, artifactState: &artifactState{
		repo: repo, canonical: canonical, read: read, list: list,
		matchers: map[string]gitignore.Matcher{}, dirs: map[string]bool{},
	}}
}

// Within returns a view of the artifact whose walks end with ctx too, as those
// discovery starts must end with discovery.
func (a *FluxArtifact) Within(ctx context.Context) *FluxArtifact {
	if a == nil {
		return nil
	}
	return &FluxArtifact{ctx: ctx, artifactState: a.artifactState}
}

// Lacks reports whether the artifact of a GitRepository with spec.ignore
// ignore leaves out any of the files paths, absolute paths as a build asked
// for them.
func (a *FluxArtifact) Lacks(paths []string, ignore string) bool {
	for _, p := range paths {
		if a.lacks(p, ignore, false) {
			return true
		}
	}
	return false
}

// LacksDir reports whether the artifact leaves out the directory path: it is
// reached through a symlink, or it is excluded and holds no file the artifact
// keeps.
func (a *FluxArtifact) LacksDir(path, ignore string) bool {
	return a.lacks(path, ignore, true)
}

// Hidden returns the test for the paths the artifact of a GitRepository with
// spec.ignore ignore lacks, for a build that reads through it.
func (a *FluxArtifact) Hidden(ignore string) func(path string, isDir bool) bool {
	return func(path string, isDir bool) bool { return a.lacks(path, ignore, isDir) }
}

func (a *FluxArtifact) lacks(p, ignore string, isDir bool) bool {
	matcher := a.matcher(ignore)
	if matcher == nil {
		return true
	}
	rel, ok := a.archivedRel(p)
	if !ok {
		return true
	}
	if rel == "." || !matcher.Match(strings.Split(p, string(filepath.Separator)), isDir) {
		return false
	}
	return !isDir || !a.holdsKeptFile(p, ignore, matcher)
}

// archivedRel returns p relative to the repository when the archive can hold
// it: inside the repository, and reached through no symlink.
func (a *FluxArtifact) archivedRel(p string) (string, bool) {
	repoCanonical, ok := a.canonical(a.repo)
	if !ok {
		return "", false
	}
	rel, err := filepath.Rel(a.repo, p)
	if err != nil || (rel != "." && !filepath.IsLocal(rel)) {
		return "", false
	}
	canonical, ok := a.canonical(p)
	if !ok {
		return "", false
	}
	relCanonical, err := filepath.Rel(repoCanonical, canonical)
	return rel, err == nil && relCanonical == rel
}

// holdsKeptFile reports whether the archive holds a regular file below dir,
// which a later pattern includes again. A walk ctx cuts holds nothing.
func (a *FluxArtifact) holdsKeptFile(dir, ignore string, matcher gitignore.Matcher) bool {
	key := ignore + "\x00" + dir
	a.mu.Lock()
	held, cached := a.dirs[key]
	a.mu.Unlock()
	if cached {
		return held
	}
	var walk func(string) bool
	walk = func(d string) bool {
		if a.ctx.Err() != nil {
			return false
		}
		entries, err := a.list(d)
		if err != nil {
			return false
		}
		for _, e := range entries {
			p := filepath.Join(d, e.Name())
			switch {
			case e.IsDir():
				if walk(p) {
					return true
				}
			case e.Type().IsRegular():
				if !matcher.Match(strings.Split(p, string(filepath.Separator)), false) {
					return true
				}
			}
		}
		return false
	}
	held = walk(dir)
	if a.ctx.Err() == nil {
		a.mu.Lock()
		a.dirs[key] = held
		a.mu.Unlock()
	}
	return held
}

// matcher is nil when the walk for ignore files did not finish.
func (a *FluxArtifact) matcher(ignore string) gitignore.Matcher {
	if !a.loadPatterns() {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if m, ok := a.matchers[ignore]; ok {
		return m
	}
	domain := strings.Split(a.repo, string(filepath.Separator))
	ps := append([]gitignore.Pattern(nil), a.patterns...)
	if ignore != "" {
		ps = append(ps, sourceignore.ReadPatterns(strings.NewReader(ignore), domain)...)
	}
	m := sourceignore.NewDefaultMatcher(ps, domain)
	if len(ps) > 0 {
		m = sourceignore.NewMatcher(append(sourceignore.VCSPatterns(domain), ps...))
	}
	a.matchers[ignore] = m
	return m
}

// loadPatterns reads, within the view's context, the .sourceignore files of
// the tree, unless a walk already finished. It reports whether the patterns
// are known.
func (a *FluxArtifact) loadPatterns() bool {
	a.load.Lock()
	defer a.load.Unlock()
	if a.loaded {
		return true
	}
	patterns, complete := a.walkIgnoreFiles()
	if !complete {
		return false
	}
	a.patterns, a.loaded = patterns, true
	return true
}

// walkIgnoreFiles reads the .sourceignore files of the tree in the order
// sourceignore.LoadIgnorePatterns does: a directory's own file, then its
// subdirectories by name, skipping .git and what is not a directory. It
// reports false when the view's context ends first.
func (a *FluxArtifact) walkIgnoreFiles() (patterns []gitignore.Pattern, complete bool) {
	complete = true
	var walk func(dir string, domain []string)
	walk = func(dir string, domain []string) {
		if !complete || a.ctx.Err() != nil {
			complete = false
			return
		}
		if content, err := a.read(filepath.Join(dir, sourceignore.IgnoreFile)); err == nil {
			patterns = append(patterns, sourceignore.ReadPatterns(bytes.NewReader(content), domain)...)
		}
		entries, err := a.list(dir)
		if err != nil {
			return
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
		for _, e := range entries {
			if e.IsDir() && e.Name() != ".git" {
				walk(filepath.Join(dir, e.Name()), append(append([]string(nil), domain...), e.Name()))
			}
		}
	}
	walk(a.repo, strings.Split(a.repo, string(filepath.Separator)))
	return patterns, complete
}
