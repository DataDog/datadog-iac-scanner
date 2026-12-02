package analyzer

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// ignoredDuringWalk reproduces how file discovery applies the matcher: each
// directory is tested on the way down and its subtree is pruned when ignored,
// then the file itself is tested. Exclusion inherited from a parent comes from
// the pruning, so it can only be observed through the walk.
func ignoredDuringWalk(m *gitIgnoreMatcher, relPath string) bool {
	relPath = filepath.ToSlash(relPath)
	parts := strings.Split(relPath, "/")
	for i := 1; i < len(parts); i++ {
		if m.MatchesDir(strings.Join(parts[:i], "/")) {
			return true
		}
	}
	return m.MatchesPath(relPath)
}

// The expectations below mirror `git check-ignore` for the same patterns.
func TestGitIgnoreMatcher_MatchesPath(t *testing.T) {
	gitIgnore := []byte(`# comment

.vscode/*
!.vscode/extensions.json
build/
*.log
!important.log
/root-only.txt
docs/**/tmp/
node_modules
a/b*.txt
ignored/
!ignored/reincluded.tf
reopened/
!reopened/
!reopened/reincluded.tf
abc/**
!abc/def/
!abc/def/keep.tf
`)

	dir := t.TempDir()
	path := filepath.Join(dir, ".gitignore")
	require.NoError(t, os.WriteFile(path, gitIgnore, 0o600))

	matcher, err := compileGitIgnoreFile(path)
	require.NoError(t, err)
	require.NotNil(t, matcher)

	tests := []struct {
		path string
		want bool
	}{
		// A pattern containing a slash is anchored to the repository root.
		{path: ".vscode/settings.json", want: true},
		{path: "sub/.vscode/settings.json", want: false},
		{path: ".vscode/extensions.json", want: false},
		{path: "root-only.txt", want: true},
		{path: "sub/root-only.txt", want: false},
		// A pattern without a slash matches at any depth.
		{path: "app.log", want: true},
		{path: "sub/app.log", want: true},
		{path: "important.log", want: false},
		{path: "sub/important.log", want: false},
		// Files are ignored through an ignored parent directory.
		{path: "build/out.txt", want: true},
		{path: "sub/build/out.txt", want: true},
		{path: "node_modules/pkg/index.js", want: true},
		{path: "docs/a/tmp/x.txt", want: true},
		{path: "docs/tmp/x.txt", want: true},
		{path: "a/b1.txt", want: true},
		{path: "a/c/b1.txt", want: false},
		// A file cannot be re-included while its parent remains ignored.
		{path: "ignored/reincluded.tf", want: true},
		{path: "reopened/reincluded.tf", want: false},
		// A trailing /** ignores contents, not the parent directory.
		{path: "abc/other.tf", want: true},
		{path: "abc/def/drop.tf", want: true},
		{path: "abc/def/keep.tf", want: false},
		{path: "keep/me.txt", want: false},
	}
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			require.Equal(t, tt.want, ignoredDuringWalk(matcher, tt.path))
			require.Equal(t, tt.want, ignoredDuringWalk(matcher, filepath.FromSlash(tt.path)))
		})
	}
}

// A negated pattern deeper in the tree wins last-match-wins precedence when the
// file is tested on its own, so honoring git requires pruning the directory
// rather than asking MatchesPath about inherited exclusions.
func TestGitIgnoreMatcher_ReincludeUnderIgnoredParentNeedsPruning(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".gitignore")
	require.NoError(t, os.WriteFile(path, []byte("ignored/\n!ignored/keep.tf\n"), 0o600))

	matcher, err := compileGitIgnoreFile(path)
	require.NoError(t, err)
	require.NotNil(t, matcher)

	require.False(t, matcher.MatchesPath("ignored/keep.tf"))
	require.True(t, matcher.MatchesDir("ignored"))
	require.True(t, ignoredDuringWalk(matcher, "ignored/keep.tf"))

	// The walk root resolves to an empty or dot-relative path and is never ignored.
	require.False(t, matcher.MatchesDir(""))
	require.False(t, matcher.MatchesDir("."))
}

func TestGitIgnoreMatcher_TrailingGlobstarDoesNotIgnoreParent(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".gitignore")
	require.NoError(t, os.WriteFile(path, []byte("abc/**\n!abc/def/\n!abc/def/keep.tf\n"), 0o600))

	matcher, err := compileGitIgnoreFile(path)
	require.NoError(t, err)
	require.NotNil(t, matcher)

	require.False(t, matcher.MatchesDir("abc"))
	require.False(t, matcher.MatchesDir("abc/def"))
	require.True(t, ignoredDuringWalk(matcher, "abc/other.tf"))
	require.True(t, ignoredDuringWalk(matcher, "abc/def/drop.tf"))
	require.False(t, ignoredDuringWalk(matcher, "abc/def/keep.tf"))
}

func TestGitIgnoreMatcher_RecursiveWildcardAfterReincludedDirectory(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".gitignore")
	require.NoError(t, os.WriteFile(path, []byte("foo/**/*\n!foo/bar/\n!foo/bar/keep.tf\n"), 0o600))

	matcher, err := compileGitIgnoreFile(path)
	require.NoError(t, err)
	require.NotNil(t, matcher)

	require.False(t, matcher.MatchesDir("foo"))
	require.False(t, matcher.MatchesDir("foo/bar"))
	require.True(t, ignoredDuringWalk(matcher, "foo/bar/a.tf"))
	require.True(t, ignoredDuringWalk(matcher, "foo/bar/nested/a.tf"))
	require.False(t, ignoredDuringWalk(matcher, "foo/bar/keep.tf"))
}

func TestGitIgnoreMatcher_ExplicitFileChecksIgnoredParents(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".gitignore")
	require.NoError(t, os.WriteFile(path, []byte("build/\n"), 0o600))

	matcher, err := compileGitIgnoreFile(path)
	require.NoError(t, err)
	require.NotNil(t, matcher)

	require.False(t, matcher.MatchesPath("build/main.tf"))
	require.True(t, matcher.MatchesParentDir("build/main.tf"))
}

func TestGitIgnoreMatcher_ReincludedWildcardDirectoryKeepsDescendants(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".gitignore")
	require.NoError(t, os.WriteFile(path, []byte("foo/*\n!foo/bar/\n"), 0o600))

	matcher, err := compileGitIgnoreFile(path)
	require.NoError(t, err)
	require.NotNil(t, matcher)

	require.True(t, ignoredDuringWalk(matcher, "foo/other.tf"))
	require.False(t, matcher.MatchesDir("foo/bar"))
	require.False(t, ignoredDuringWalk(matcher, "foo/bar/main.tf"))
}

func TestGitIgnoreMatcher_NoUsablePattern(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".gitignore")
	require.NoError(t, os.WriteFile(path, []byte("# only a comment\n\n"), 0o600))

	matcher, err := compileGitIgnoreFile(path)
	require.NoError(t, err)
	require.Nil(t, matcher)
	require.False(t, matcher.MatchesPath("anything.tf"))
}

func TestGitIgnoreMatcher_MissingFile(t *testing.T) {
	matcher, err := compileGitIgnoreFile(filepath.Join(t.TempDir(), ".gitignore"))
	require.Error(t, err)
	require.Nil(t, matcher)
}

func TestNewGitIgnoreSourceFilter(t *testing.T) {
	repo := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(repo, ".gitignore"), []byte("ignored/\n*.secret\n"), 0o600))

	filter := NewGitIgnoreSourceFilter(repo, ".gitignore", false)
	require.NotNil(t, filter)
	require.True(t, filter(filepath.Join(repo, "ignored", "deployment.yaml")), "below an ignored directory")
	require.True(t, filter(filepath.Join(repo, "app", "values.secret")), "ignored by a file pattern")
	require.False(t, filter(filepath.Join(repo, "app", "deployment.yaml")))
	require.False(t, filter(filepath.Join(t.TempDir(), "ignored", "deployment.yaml")), "outside the repository")

	require.Nil(t, NewGitIgnoreSourceFilter(repo, ".gitignore", true), "gitignore disabled")
	require.Nil(t, NewGitIgnoreSourceFilter(t.TempDir(), ".gitignore", false), "no gitignore file")
	require.Nil(t, NewGitIgnoreSourceFilter(repo, "", false), "no gitignore name")
}

// TestNestedIgnoreFilter: an ignore file applies to what is below its own
// directory, and a file is excluded when any applicable ignore file says so.
func TestNestedIgnoreFilter(t *testing.T) {
	dir := t.TempDir()
	for name, content := range map[string]string{
		".sourceignore":             "*.secret\n/root-only.yaml\n",
		"app/.sourceignore":         "private/\nlocal.yaml\n",
		"app/private/x.yaml":        "x\n",
		"app/sub/.sourceignore":     "# nothing\n",
		"other/local.yaml":          "x\n",
		"app/local.yaml":            "x\n",
		"app/sub/deeper/local.yaml": "x\n",
	} {
		full := filepath.Join(dir, filepath.FromSlash(name))
		require.NoError(t, os.MkdirAll(filepath.Dir(full), 0o755))
		require.NoError(t, os.WriteFile(full, []byte(content), 0o600))
	}
	excluded := NewNestedIgnoreFilter(dir, ".sourceignore", os.ReadFile)
	for name, want := range map[string]bool{
		"a.secret":                  true,
		"app/b.secret":              true,
		"root-only.yaml":            true,
		"app/root-only.yaml":        false,
		"app/private/x.yaml":        true,
		"app/local.yaml":            true,
		"app/sub/deeper/local.yaml": true,
		"other/local.yaml":          false,
		"app/kustomization.yaml":    false,
	} {
		require.Equal(t, want, excluded(filepath.Join(dir, filepath.FromSlash(name))), name)
	}
	require.False(t, excluded(filepath.Join(dir, "..", "outside.secret")), "nothing outside the repository")
	require.False(t, NewNestedIgnoreFilter(t.TempDir(), ".sourceignore", os.ReadFile)(filepath.Join(dir, "a.secret")))
}

// TestNestedIgnoreFilterIsOneOrderedList: the patterns of every ignore file
// form one list from the root down where the last match decides, so a deeper
// file includes again what a shallower one excludes, and a directory that is
// excluded keeps everything below it out.
func TestNestedIgnoreFilterIsOneOrderedList(t *testing.T) {
	dir := t.TempDir()
	for name, content := range map[string]string{
		".sourceignore":       "*.yaml\nout/\n",
		"base/.sourceignore":  "!*.yaml\n",
		"base/a.yaml":         "x\n",
		"top.yaml":            "x\n",
		"out/.sourceignore":   "!*.yaml\n",
		"out/b.yaml":          "x\n",
		"mixed/.sourceignore": "!keep.yaml\ndrop.yaml\n",
		"mixed/keep.yaml":     "x\n",
		"mixed/drop.yaml":     "x\n",
		"mixed/other.yaml":    "x\n",
	} {
		full := filepath.Join(dir, filepath.FromSlash(name))
		require.NoError(t, os.MkdirAll(filepath.Dir(full), 0o755))
		require.NoError(t, os.WriteFile(full, []byte(content), 0o600))
	}
	excluded := NewNestedIgnoreFilter(dir, ".sourceignore", os.ReadFile)
	for name, want := range map[string]bool{
		"top.yaml":         true,
		"base/a.yaml":      false,
		"out/b.yaml":       true,
		"mixed/keep.yaml":  false,
		"mixed/drop.yaml":  true,
		"mixed/other.yaml": true,
	} {
		require.Equal(t, want, excluded(filepath.Join(dir, filepath.FromSlash(name))), name)
	}
}

// TestNestedIgnoreFilterReadsThroughTheGivenReader: the ignore files come from
// the reader, so the repository boundary and limits it holds apply to them.
func TestNestedIgnoreFilterReadsThroughTheGivenReader(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, ".sourceignore"), []byte("*.secret\n"), 0o600))
	var asked []string
	read := func(p string) ([]byte, error) {
		asked = append(asked, p)
		return nil, os.ErrPermission
	}
	excluded := NewNestedIgnoreFilter(dir, ".sourceignore", read)
	require.False(t, excluded(filepath.Join(dir, "a.secret")), "a file the reader refuses excludes nothing")
	require.Equal(t, []string{filepath.Join(dir, ".sourceignore")}, asked)
}
