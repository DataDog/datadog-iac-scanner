package analyzer

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"

	gitignore "github.com/go-git/go-git/v5/plumbing/format/gitignore"
)

// gitIgnoreMatcher matches repo-relative paths against the patterns of a single
// .gitignore file, with git's last-match-wins precedence.
type gitIgnoreMatcher struct {
	patterns []gitIgnorePattern
}

const parentPath = ".."

type gitIgnorePattern struct {
	pattern       gitignore.Pattern
	exactPath     bool
	directoryOnly bool
}

// compileGitIgnoreFile parses the .gitignore at path. It returns nil when the
// file holds no usable pattern, so callers can skip matching entirely.
func compileGitIgnoreFile(path string) (*gitIgnoreMatcher, error) {
	content, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, err
	}
	return compileGitIgnore(content), nil
}

// compileGitIgnore parses the content of an ignore file.
func compileGitIgnore(content []byte) *gitIgnoreMatcher {
	var patterns []gitIgnorePattern
	for _, line := range strings.Split(string(content), "\n") {
		line = strings.TrimSuffix(line, "\r")
		if strings.HasPrefix(line, "#") || strings.TrimSpace(line) == "" {
			continue
		}
		patterns = append(patterns, compileGitIgnorePattern(line))
	}
	if len(patterns) == 0 {
		return nil
	}
	return &gitIgnoreMatcher{patterns: patterns}
}

func compileGitIgnorePattern(pattern string) gitIgnorePattern {
	if !strings.HasSuffix(pattern, `\ `) {
		pattern = strings.TrimRight(pattern, " ")
	}

	inclusion := ""
	body := pattern
	if strings.HasPrefix(body, "!") {
		inclusion = "!"
		body = body[1:]
	}
	directoryOnly := strings.HasSuffix(body, "/")
	body = strings.TrimSuffix(body, "/")
	exactPath := strings.Contains(body, "/")
	if !exactPath {
		return gitIgnorePattern{
			pattern:       gitignore.ParsePattern(pattern, nil),
			directoryOnly: directoryOnly,
		}
	}

	// These recursive suffixes require at least one component below the parent.
	if strings.HasSuffix(body, "/**/*") {
		body = strings.TrimSuffix(body, "/**/*") + "/*/**"
	} else if strings.HasSuffix(body, "/**") {
		body = strings.TrimSuffix(body, "/**") + "/*/**"
	}
	const pathEnd = "\x00"
	return gitIgnorePattern{
		pattern:       gitignore.ParsePattern(inclusion+body+"/"+pathEnd, nil),
		exactPath:     true,
		directoryOnly: directoryOnly,
	}
}

// MatchesPath reports whether the given repo-relative file path is ignored by a
// pattern naming the file itself.
//
// Exclusions inherited from a parent directory are not reported here. Callers
// walk directories through MatchesDir and stop descending when it matches,
// which mirrors git never entering an ignored directory and keeps matching at
// one pass over the patterns per path instead of one per path component.
func (m *gitIgnoreMatcher) MatchesPath(relPath string) bool {
	return m.matches(relPath, false)
}

// MatchesDir reports whether the given repo-relative directory is ignored.
//
// Callers must stop descending when this returns true. Pruning is what enforces
// git's rule that a file cannot be re-included once one of its parent
// directories is excluded: a negated pattern deeper in the tree would otherwise
// win the last-match-wins precedence and resurrect the file.
func (m *gitIgnoreMatcher) MatchesDir(relPath string) bool {
	return m.matches(relPath, true)
}

func (m *gitIgnoreMatcher) MatchesParentDir(relPath string) bool {
	if m == nil {
		return false
	}
	normalized := strings.Trim(filepath.ToSlash(relPath), "/")
	parts := strings.Split(normalized, "/")
	for i := 1; i < len(parts); i++ {
		if m.matchParts(parts[:i], true) {
			return true
		}
	}
	return false
}

func (m *gitIgnoreMatcher) matches(relPath string, isDir bool) bool {
	if m == nil {
		return false
	}
	normalized := strings.Trim(filepath.ToSlash(relPath), "/")
	if normalized == "" || normalized == "." {
		return false
	}
	return m.matchParts(strings.Split(normalized, "/"), isDir)
}

func (m *gitIgnoreMatcher) matchParts(parts []string, isDir bool) bool {
	return m.verdict(parts, isDir) == gitignore.Exclude
}

// verdict is the result of the last pattern that matches, NoMatch when none does.
func (m *gitIgnoreMatcher) verdict(parts []string, isDir bool) gitignore.MatchResult {
	const pathEnd = "\x00"
	exactParts := make([]string, len(parts)+1)
	copy(exactParts, parts)
	exactParts[len(parts)] = pathEnd
	basename := parts[len(parts)-1:]

	for i := len(m.patterns) - 1; i >= 0; i-- {
		pattern := m.patterns[i]
		if pattern.directoryOnly && !isDir {
			continue
		}
		matchPath := basename
		if pattern.exactPath {
			matchPath = exactParts
		}
		if result := pattern.pattern.Match(matchPath, isDir); result > gitignore.NoMatch {
			return result
		}
	}
	return gitignore.NoMatch
}

// NewGitIgnoreSourceFilter returns a predicate for the absolute paths the
// repository's .gitignore excludes, for sources a resolver reads outside the
// analyzer's walk, such as a sibling of the scanned directory. It uses the
// walk's matcher. A path outside the repository is never ignored by it, and
// neither is any when the gitignore is disabled or absent.
func NewGitIgnoreSourceFilter(repoRoot, gitIgnoreFileName string, disabled bool) func(string) bool {
	found, matcher := shouldConsiderGitIgnoreFile(context.Background(), repoRoot, gitIgnoreFileName, disabled)
	if !found {
		return nil
	}
	roots := []string{}
	if abs, err := filepath.Abs(repoRoot); err == nil {
		roots = append(roots, abs)
		if resolved, err := filepath.EvalSymlinks(abs); err == nil && resolved != abs {
			roots = append(roots, resolved)
		}
	}
	return func(path string) bool {
		for _, root := range roots {
			rel, err := filepath.Rel(root, path)
			if err != nil || rel == parentPath || strings.HasPrefix(rel, parentPath+string(os.PathSeparator)) {
				continue
			}
			rel = filepath.ToSlash(rel)
			return matcher.MatchesPath(rel) || matcher.MatchesParentDir(rel)
		}
		return false
	}
}

// NewNestedIgnoreFilter returns a test for the files excluded by the ignore
// files named name (gitignore syntax) in the repository root and in the
// directories below it, as Flux reads .sourceignore: the patterns of every
// file apply to what is below its own directory, in one list ordered from the
// root down, where the last pattern that matches decides, so a deeper file can
// include again what a shallower one excludes. Flux skips an excluded
// directory, so a file below one is excluded whatever else says. The files are
// read through read, which holds the repository boundary and its limits; a
// file it cannot read excludes nothing.
func NewNestedIgnoreFilter(repoRoot, name string, read func(string) ([]byte, error)) func(string) bool {
	var compiled sync.Map
	matcher := func(dir string) *gitIgnoreMatcher {
		if v, ok := compiled.Load(dir); ok {
			m, _ := v.(*gitIgnoreMatcher)
			return m
		}
		var m *gitIgnoreMatcher
		if content, err := read(filepath.Join(dir, name)); err == nil {
			m = compileGitIgnore(content)
		}
		compiled.Store(dir, m)
		return m
	}
	return func(path string) bool {
		rel, err := filepath.Rel(repoRoot, path)
		if err != nil || rel == parentPath || strings.HasPrefix(rel, parentPath+string(filepath.Separator)) {
			return false
		}
		parts := strings.Split(filepath.ToSlash(rel), "/")
		excludes := func(n int, isDir bool) bool {
			excluded := false
			dir := repoRoot
			for i := 0; i < n; i++ {
				if m := matcher(dir); m != nil {
					if v := m.verdict(parts[i:n], isDir); v > gitignore.NoMatch {
						excluded = v == gitignore.Exclude
					}
				}
				dir = filepath.Join(dir, parts[i])
			}
			return excluded
		}
		for n := 1; n < len(parts); n++ {
			if excludes(n, true) {
				return true
			}
		}
		return excludes(len(parts), false)
	}
}
