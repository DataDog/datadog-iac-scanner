package kustomize

import (
	"context"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"weak"

	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
	"github.com/stretchr/testify/require"
)

// fragmentsOf returns the fragments of the repository dir/repo holding files,
// with every kustomization of it scanned but those listed in unscanned, as
// slash paths relative to the repository; nil when nothing may be dropped.
// result returns the fragment files of a pass, and nil for a pass that gives
// none.
func result(fragments map[string][]string, _ error) map[string]struct{} {
	if fragments == nil {
		return nil
	}
	out := make(map[string]struct{}, len(fragments))
	for p := range fragments {
		out[p] = struct{}{}
	}
	return out
}

func fragmentsOf(t *testing.T, files map[string]string, unscanned ...string) []string {
	t.Helper()
	dir := newTree(t)
	repo := filepath.Join(dir, "repo")
	tree := map[string]string{"outside.yaml": deployment}
	var dirs []string
	for p, c := range files {
		tree["repo/"+p] = strings.ReplaceAll(c, "{repo}", filepath.ToSlash(repo))
		if IsKustomizationFile(filepath.Base(p)) && !slices.Contains(unscanned, p) {
			dirs = append(dirs, filepath.Join(repo, filepath.Dir(filepath.FromSlash(p))))
		}
	}
	writeFiles(t, dir, tree)
	return relFragments(t, repo, result(NewRenderer(nil, repo, 5<<20).Fragments(context.Background(), dirs)))
}

func relFragments(t *testing.T, repo string, fragments map[string]struct{}) []string {
	t.Helper()
	if fragments == nil {
		return nil
	}
	got := []string{}
	for p := range fragments {
		rel, err := filepath.Rel(repo, p)
		require.NoError(t, err)
		got = append(got, filepath.ToSlash(rel))
	}
	sort.Strings(got)
	return got
}

func TestFragments(t *testing.T) {
	const remote = "  - https://example.invalid/extra.yaml\n"
	replicas := []string{"app/replicas.yaml"}
	tests := []struct {
		name      string
		files     map[string]string
		unscanned []string
		// want is nil when nothing may be dropped.
		want []string
	}{
		{name: "patches of a refused root", files: map[string]string{
			"app/replicas.yaml": deployment,
			"app/kustomization.yaml": "resources:\n  - deploy.yaml\n" + remote +
				"patches:\n  - path: replicas.yaml\n  - patch: '{}'\n    target: {kind: Deployment}\n",
		}, want: replicas},
		{name: "legacy patch files but not inline patches", files: map[string]string{
			"app/ops.yaml": deployment,
			"app/smp.yaml": deployment,
			"app/kustomization.yaml": "resources:\n  - deploy.yaml\npatchesStrategicMerge:\n  - smp.yaml\n  - '{}'\n" +
				"  - |-\n    apiVersion: apps/v1\n    kind: Deployment\n    metadata:\n      name: web\n" +
				"patchesJson6902:\n  - path: ops.yaml\n    target: {kind: Deployment, name: web}\n",
		}, want: []string{"app/ops.yaml", "app/smp.yaml"}},
		{name: "replacement and configuration files", files: map[string]string{
			"app/config.yaml":        deployment,
			"app/repl.yaml":          deployment,
			"app/kustomization.yaml": "resources:\n  - deploy.yaml\nreplacements:\n  - path: repl.yaml\nconfigurations:\n  - config.yaml\n",
		}, want: []string{"app/config.yaml", "app/repl.yaml"}},
		{name: "capitalised and duplicate keys of an undecodable kustomization", files: map[string]string{
			"app/first.yaml":  deployment,
			"app/second.yaml": deployment,
			"app/smp.yaml":    deployment,
			"app/kustomization.yaml": "unknownField: x\nPatches:\n  - path: first.yaml\npatches:\n  - Path: second.yaml\n" +
				"PATCHESSTRATEGICMERGE:\n  - smp.yaml\n",
		}, want: []string{"app/second.yaml", "app/smp.yaml"}},
		{name: "a file another kustomization lists as a resource is not a fragment", files: map[string]string{
			"app/kustomization.yaml":   "resources:\n  - ../other\n" + remote + "patches:\n  - path: ../shared/deploy.yaml\n",
			"other/kustomization.yaml": "resources:\n  - ../shared/deploy.yaml\n",
			"shared/deploy.yaml":       deployment,
		}, want: []string{}},
		{name: "a kustomization file is never a fragment", files: map[string]string{
			"app/kustomization.yaml":   "resources:\n  - deploy.yaml\npatches:\n  - path: ../other/kustomization.yaml\n",
			"other/kustomization.yaml": "resources: []\n",
		}, want: []string{}},
		{name: "every kustomization file of a directory", files: map[string]string{
			"app/a.yaml":             deployment,
			"app/b.yaml":             deployment,
			"app/kustomization.yaml": "patches:\n  - path: a.yaml\n",
			"app/kustomization.yml":  "patches:\n  - path: b.yaml\n",
		}, want: []string{"app/a.yaml", "app/b.yaml"}},
		{name: "a patch outside the repository is ignored", files: map[string]string{
			"app/kustomization.yaml": "resources:\n  - deploy.yaml\npatches:\n  - path: ../../outside.yaml\n",
		}, want: []string{}},
		{name: "unreadable entries anywhere drop no fragment", files: map[string]string{
			"app/replicas.yaml":        deployment,
			"app/kustomization.yaml":   "resources:\n  - deploy.yaml\npatches:\n  - path: replicas.yaml\n",
			"other/kustomization.yaml": "resources: {not: a list}\n",
		}},
		{name: "a resource listed by an absolute path drops no fragment", files: map[string]string{
			"app/replicas.yaml":      deployment,
			"app/kustomization.yaml": "resources:\n  - {repo}/app/link.yaml\npatches:\n  - path: replicas.yaml\n",
		}},
		{name: "a remote-looking resource Kustomize loads as a local file is not a fragment", files: map[string]string{
			"app/~deploy.yaml":  deployment,
			"x/deploy.yaml":     deployment,
			"app/replicas.yaml": deployment,
			"app/kustomization.yaml": "resources:\n  - github.com/org/repo/deploy.yaml\n  - ~deploy.yaml\n  - x/deploy@v1:a.yaml\n" +
				"  - ../x@v1/deploy.yaml\npatches:\n  - path: ./github.com/org/repo/deploy.yaml\n  - path: ./~deploy.yaml\n" +
				"  - path: ../x/deploy.yaml\n  - path: replicas.yaml\n",
			"app/github.com/org/repo/deploy.yaml": deployment,
		}, want: []string{"app/replicas.yaml", "x/deploy.yaml"}},
		{name: "a resource directory spelled as a non-plain entry keeps what its kustomization lists", files: map[string]string{
			"app/~base/deploy.yaml":        deployment,
			"app/replicas.yaml":            deployment,
			"app/kustomization.yaml":       "resources:\n  - ~base\npatches:\n  - path: ./~base/deploy.yaml\n  - path: replicas.yaml\n",
			"app/~base/kustomization.yaml": "resources:\n  - deploy.yaml\n",
		}, unscanned: []string{"app/~base/kustomization.yaml"}, want: replicas},
		{name: "a kustomization no scanned one reaches keeps its resources", files: map[string]string{
			"manifests/app.yaml":         deployment,
			"app/replicas.yaml":          deployment,
			"overlay/own.yaml":           deployment,
			"app/kustomization.yaml":     "patches:\n  - path: ../manifests/app.yaml\n  - path: replicas.yaml\n",
			"overlay/kustomization.yaml": "resources:\n  - ../manifests/app.yaml\npatches:\n  - path: own.yaml\n",
		}, unscanned: []string{"overlay/kustomization.yaml"}, want: []string{"app/replicas.yaml", "overlay/own.yaml"}},
		{name: "a kustomization no scanned one reaches that cannot be read drops no fragment", files: map[string]string{
			"app/replicas.yaml":        deployment,
			"app/kustomization.yaml":   "patches:\n  - path: replicas.yaml\n",
			"other/kustomization.yaml": "resources: {not: a list}\n",
		}, unscanned: []string{"other/kustomization.yaml"}},
		{name: "kustomizations under .git are not read", files: map[string]string{
			"app/replicas.yaml":             deployment,
			"app/kustomization.yaml":        "patches:\n  - path: replicas.yaml\n",
			".git/x/kustomization.yaml":     "resources: {not: a list}\n",
			"sub/.git/x/kustomization.yaml": "resources: {not: a list}\n",
		}, unscanned: []string{".git/x/kustomization.yaml", "sub/.git/x/kustomization.yaml"}, want: replicas},
		{name: "a patch that names no file is not a fragment", files: map[string]string{
			"app/replicas.yaml":      deployment,
			"app/sub/notes.txt":      "x\n",
			"app/kustomization.yaml": "patches:\n  - path: missing.yaml\n  - path: sub\n  - path: replicas.yaml\n",
		}, want: replicas},
		{name: "a resource cloned from a file URL drops no fragment", files: map[string]string{
			"app/replicas.yaml":      deployment,
			"app/kustomization.yaml": "resources:\n  - deploy.yaml\n  - GIT::FILE:///srv/repo//app?ref=main\npatches:\n  - path: replicas.yaml\n",
		}},
		{name: "a resource that leaves the repository drops no fragment", files: map[string]string{
			"app/replicas.yaml":      deployment,
			"app/kustomization.yaml": "resources:\n  - ../../outside\npatches:\n  - path: replicas.yaml\n",
		}},
		{name: "a generator input listed by an absolute path drops no fragment", files: map[string]string{
			"app/replicas.yaml":      deployment,
			"app/kustomization.yaml": "configMapGenerator:\n  - name: c\n    files: [{repo}/app/cm.yaml]\npatches:\n  - path: replicas.yaml\n",
		}},
		{name: "remote resources keep the fragments", files: map[string]string{
			"app/replicas.yaml": deployment,
			"app/abs.yaml":      deployment,
			"app/kustomization.yaml": "resources:\n  - deploy.yaml\n  - HTTPS://example.invalid/replicas.yaml\n  - https:replicas.yaml\n  - profile:/x.yaml\n" +
				"  - github.com/example/repo//replicas.yaml?ref=v1\n  - github.com:example/repo//replicas.yaml?ref=v1\n" +
				"  - git@github.com:example/repo.git//replicas.yaml\n  - ssh://git@example.invalid/repo.git//replicas.yaml\n" +
				"  - git::example.invalid/repo.git//replicas.yaml\n  - file:/x\n  - ''\npatches:\n  - path: replicas.yaml\n" +
				"  - path: https://example.invalid/p.yaml\n  - path: {repo}/app/abs.yaml\n",
		}, want: replicas},
		{name: "an env file of a generator is not a fragment", files: map[string]string{
			"app/a.env":         deployment,
			"app/b.env":         deployment,
			"app/c.env":         deployment,
			"app/replicas.yaml": deployment,
			"app/kustomization.yaml": "configMapGenerator:\n  - name: c\n    envs: [a.env]\nsecretGenerator:\n  - name: s\n    env: b.env\n" +
				"patches:\n  - path: a.env\n  - path: b.env\n  - path: replicas.yaml\n",
			"app/d.env": deployment,
			"other/kustomization.yaml": "unknownField: x\nconfigMapGenerator:\n  - name: c\n    envs: [../app/c.env]\n" +
				"secretGenerator:\n  - name: s\n    env: ../app/d.env\npatches:\n  - path: ../app/c.env\n  - path: ../app/d.env\n",
		}, want: replicas},
		{name: "a generator input is not a fragment", files: map[string]string{
			"app/a.yaml":        deployment,
			"app/b.yaml":        deployment,
			"app/c.yaml":        deployment,
			"app/~d.yaml":       deployment,
			"app/replicas.yaml": deployment,
			"app/kustomization.yaml": "configMapGenerator:\n  - name: c\n    files: [a.yaml, key=b.yaml, ~d.yaml, https://example.invalid/e.yaml]\n" +
				"secretGenerator:\n  - name: s\n    files: [c.yaml]\n" +
				"patches:\n  - path: a.yaml\n  - path: b.yaml\n  - path: c.yaml\n  - path: ./~d.yaml\n  - path: replicas.yaml\n",
		}, want: replicas},
		{name: "a generator input of an undecodable kustomization is not a fragment", files: map[string]string{
			"app/a.yaml":        deployment,
			"app/b.yaml":        deployment,
			"app/replicas.yaml": deployment,
			"app/kustomization.yaml": "unknownField: x\nConfigMapGenerator:\n  - name: c\n    Files: [a.yaml]\n" +
				"SECRETGENERATOR:\n  - name: s\n    files: [b.yaml]\n" +
				"patches:\n  - path: a.yaml\n  - path: b.yaml\n  - path: replicas.yaml\n",
		}, want: replicas},
		{name: "a generator input of another kustomization file of the directory is not a fragment", files: map[string]string{
			"app/a.yaml":             deployment,
			"app/replicas.yaml":      deployment,
			"app/kustomization.yaml": "patches:\n  - path: a.yaml\n  - path: replicas.yaml\n",
			"app/kustomization.yml":  "configMapGenerator:\n  - name: c\n    files: [a.yaml]\n",
		}, want: replicas},
		{name: "unreadable generator inputs of another kustomization file of the directory drop no fragment", files: map[string]string{
			"app/replicas.yaml":      deployment,
			"app/kustomization.yaml": "patches:\n  - path: replicas.yaml\n",
			"app/kustomization.yml":  "unknownField: x\nconfigMapGenerator: {not: a list}\n",
		}},
		{name: "unreadable generator inputs anywhere drop no fragment", files: map[string]string{
			"app/replicas.yaml":        deployment,
			"app/kustomization.yaml":   "resources:\n  - deploy.yaml\npatches:\n  - path: replicas.yaml\n",
			"other/kustomization.yaml": "unknownField: x\nconfigMapGenerator: {not: a list}\n",
		}},
	}
	for _, plugins := range []string{"generators: [gen.yaml]", "transformers: [t.yaml]", "validators: [v.yaml]",
		"helmCharts: [{name: c}]", "helmChartInflationGenerator: [{chartName: c}]"} {
		for _, extra := range []string{"", "unknownField: x\n"} {
			tests = append(tests, struct {
				name      string
				files     map[string]string
				unscanned []string
				want      []string
			}{name: "a kustomization running plugins drops no fragment: " + extra + plugins, files: map[string]string{
				"app/kustomization.yaml":   "patches:\n  - path: replicas.yaml\n",
				"app/replicas.yaml":        deployment,
				"other/kustomization.yaml": extra + plugins + "\n",
			}, unscanned: []string{"other/kustomization.yaml"}})
		}
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, fragmentsOf(t, tt.files, tt.unscanned...))
		})
	}
}

func TestFragmentsCompareFilesNotSpellings(t *testing.T) {
	t.Run("a resource spelled in another case", func(t *testing.T) {
		got := fragmentsOf(t, map[string]string{
			"app/kustomization.yaml":   "resources:\n  - ../other\n  - deploy.yaml\npatches:\n  - path: ../shared/deploy.yaml\n",
			"other/kustomization.yaml": "resources:\n  - ../shared/Deploy.yaml\n",
			"shared/deploy.yaml":       deployment,
		})
		dir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(dir, "a"), nil, 0o600))
		if _, err := os.Stat(filepath.Join(dir, "A")); err == nil {
			require.Equal(t, []string{}, got, "Kustomize loads the file through either case")
		} else {
			require.Equal(t, []string{"shared/deploy.yaml"}, got, "no file has the other spelling")
		}
	})
	t.Run("a hard link", func(t *testing.T) {
		dir := writeTree(t, map[string]string{
			"app/kustomization.yaml": "resources:\n  - deploy.yaml\npatches:\n  - path: alias.yaml\n  - path: kust.yaml\n" +
				"  - path: replicas.yaml\n",
			"app/deploy.yaml":   deployment,
			"app/replicas.yaml": deployment,
		})
		for alias, target := range map[string]string{"alias.yaml": "deploy.yaml", "kust.yaml": "kustomization.yaml"} {
			if err := os.Link(filepath.Join(dir, "app", target), filepath.Join(dir, "app", alias)); err != nil {
				t.Skipf("hard links unsupported: %v", err)
			}
		}
		got := relFragments(t, dir, result(NewRenderer(nil, dir, 5<<20).Fragments(context.Background(), []string{filepath.Join(dir, "app")})))
		require.Equal(t, []string{"app/replicas.yaml"}, got)
	})
	t.Run("a kustomization named in another case", func(t *testing.T) {
		got := fragmentsOf(t, map[string]string{
			"app/kustomization.yaml":     "patches:\n  - path: ../manifests/app.yaml\n",
			"manifests/app.yaml":         deployment,
			"overlay/KUSTOMIZATION.YAML": "resources:\n  - ../manifests/app.yaml\n",
		})
		dir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(dir, "a"), nil, 0o600))
		if _, err := os.Stat(filepath.Join(dir, "A")); err == nil {
			require.Equal(t, []string{}, got, "Kustomize loads the kustomization through either case")
		} else {
			require.Equal(t, []string{"manifests/app.yaml"}, got, "Kustomize loads no kustomization of that name")
		}
	})
	t.Run("another Unicode normalization", func(t *testing.T) {
		const nfc, nfd = "café.yaml", "café.yaml"
		dir := writeTree(t, map[string]string{
			"app/kustomization.yaml": "resources:\n  - " + nfc + "\npatches:\n  - path: " + nfd + "\n  - path: replicas.yaml\n",
			"app/" + nfd:             deployment,
			"app/replicas.yaml":      deployment,
		})
		if _, err := os.Stat(filepath.Join(dir, "app", nfc)); err != nil {
			t.Skip("the filesystem tells the normalizations apart")
		}
		got := relFragments(t, dir, result(NewRenderer(nil, dir, 5<<20).Fragments(context.Background(), []string{filepath.Join(dir, "app")})))
		require.Equal(t, []string{"app/replicas.yaml"}, got)
	})
}

func TestFragmentsThroughSymlink(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"app/kustomization.yaml": "resources:\n  - deploy.yaml\npatches:\n  - path: link.yaml\n",
		"patches/replicas.yaml":  "kind: Deployment\n",
	})
	if err := os.Symlink(filepath.Join("..", "patches", "replicas.yaml"), filepath.Join(dir, "app", "link.yaml")); err != nil {
		t.Skipf("symlinks unsupported: %v", err)
	}
	fragments := result(NewRenderer(nil, dir, 5<<20).Fragments(context.Background(), []string{filepath.Join(dir, "app")}))
	require.Equal(t, map[string]struct{}{filepath.Join(dir, "patches", "replicas.yaml"): {}}, fragments,
		"a patch reached through a symlink is its target")
}

func TestFragmentsKeepAResourceThroughASymlink(t *testing.T) {
	const remote = "  - https://example.invalid/extra.yaml\n"
	for name, tt := range map[string]struct {
		kustomization string
		files         map[string]string
		link, target  string
		// colon is set when a name holds a ':', which Windows refuses.
		colon bool
	}{
		"a link spelled as a non-plain entry": {
			kustomization: "resources:\n  - ~link.yaml\n" + remote + "patches:\n  - path: deploy.yaml\n  - path: replicas.yaml\n",
			files:         map[string]string{"deploy.yaml": deployment}, link: "~link.yaml", target: "deploy.yaml",
		},
		// Kustomize joins any scheme but HTTP to the root; a plain patch
		// cannot spell the ':' of that directory, so it goes through a link.
		"an entry with a scheme other than HTTP": {
			kustomization: "resources:\n  - ssh://x/deploy.yaml\n" + remote + "patches:\n  - path: x/deploy.yaml\n  - path: replicas.yaml\n",
			files:         map[string]string{"ssh:/x/deploy.yaml": deployment}, link: "x", target: "ssh:/x", colon: true,
		},
		// A fetch that fails short of an HTTP status falls back to a local
		// directory, which deploys what its kustomization lists.
		"a directory spelled as an HTTP URL": {
			kustomization: "resources:\n  - https://127.0.0.1:1/dir\npatches:\n  - path: x/deploy.yaml\n  - path: replicas.yaml\n",
			files: map[string]string{
				"https:/127.0.0.1:1/dir/kustomization.yaml": "resources:\n  - deploy.yaml\n",
				"https:/127.0.0.1:1/dir/deploy.yaml":        deployment,
			}, link: "x", target: "https:/127.0.0.1:1/dir", colon: true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			if tt.colon && runtime.GOOS == "windows" {
				t.Skip("Windows refuses ':' in a name, and so cannot load such an entry locally")
			}
			files := map[string]string{"app/kustomization.yaml": tt.kustomization, "app/replicas.yaml": deployment}
			for p, c := range tt.files {
				files["app/"+p] = c
			}
			dir := writeTree(t, files)
			if err := os.Symlink(tt.target, filepath.Join(dir, "app", tt.link)); err != nil {
				t.Skipf("symlinks unsupported: %v", err)
			}
			fragments := result(NewRenderer(nil, dir, 5<<20).Fragments(context.Background(), []string{filepath.Join(dir, "app")}))
			require.Equal(t, map[string]struct{}{filepath.Join(dir, "app", "replicas.yaml"): {}}, fragments,
				"Kustomize deploys the file the resource names")
		})
	}
}

func TestFragmentsNeedEveryKustomization(t *testing.T) {
	for name, tt := range map[string]struct {
		files    map[string]string
		scanned  []string
		link, to string
	}{
		"a scanned kustomization linking outside the repository": {
			files: map[string]string{
				"repo/other/kustomization.yaml": "resources:\n  - https://example.invalid/extra.yaml\n" +
					"patches:\n  - path: ../app/deploy.yaml\n",
			},
			scanned: []string{"app", "other"}, link: "repo/app/kustomization.yaml",
			to: filepath.Join("..", "..", "outside", "kustomization.yaml"),
		},
		"a resource directory whose kustomization links outside the repository": {
			files: map[string]string{
				"repo/other/kustomization.yaml": "resources:\n  - ../app\npatches:\n  - path: ../app/deploy.yaml\n",
			},
			scanned: []string{"other"}, link: "repo/app/kustomization.yaml",
			to: filepath.Join("..", "..", "outside", "kustomization.yaml"),
		},
	} {
		t.Run(name, func(t *testing.T) {
			tt.files["outside/kustomization.yaml"] = "resources:\n  - deploy.yaml\n"
			tt.files["repo/app/deploy.yaml"] = deployment
			dir := writeTree(t, tt.files)
			repo := filepath.Join(dir, "repo")
			if err := os.Symlink(tt.to, filepath.Join(dir, filepath.FromSlash(tt.link))); err != nil {
				t.Skipf("symlinks unsupported: %v", err)
			}
			var dirs []string
			for _, d := range tt.scanned {
				dirs = append(dirs, filepath.Join(repo, d))
			}
			r := NewRenderer(nil, repo, 5<<20)
			require.Nil(t, result(r.Fragments(context.Background(), dirs)),
				"a kustomization the planner may not read might list the patch as a resource")
			require.Nil(t, result(findFragments(dirs, r.BoundedRead(), r.Canonical, os.Stat, os.SameFile)),
				"whether or not the repository walk reaches it first")
		})
	}
}

func TestFragmentsNeverReadAnHTTPPatchLocally(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows refuses ':' in a name")
	}
	got := fragmentsOf(t, map[string]string{
		"app/kustomization.yaml":            "patches:\n  - path: https://example.invalid/p.yaml\n  - path: replicas.yaml\n",
		"app/https:/example.invalid/p.yaml": deployment,
		"app/replicas.yaml":                 deployment,
	})
	require.Equal(t, []string{"app/replicas.yaml"}, got, "Kustomize fetches the patch")
}

func TestFragmentsNeedEveryKeptFileCompared(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"app/kustomization.yaml": "resources:\n  - deploy.yaml\npatches:\n  - path: alias.yaml\n  - path: replicas.yaml\n",
		"app/deploy.yaml":        deployment,
		"app/replicas.yaml":      deployment,
	})
	if err := os.Link(filepath.Join(dir, "app", "deploy.yaml"), filepath.Join(dir, "app", "alias.yaml")); err != nil {
		t.Skipf("hard links unsupported: %v", err)
	}
	r := NewRenderer(nil, dir, 5<<20)
	dirs := []string{filepath.Join(dir, "app")}
	replicas := map[string]struct{}{filepath.Join(dir, "app", "replicas.yaml"): {}}
	require.Equal(t, replicas, result(findFragments(dirs, r.BoundedRead(), r.Canonical, os.Stat, os.SameFile)))

	// An info os.SameFile cannot compare cannot tell the link from another file.
	opaque := func(p string) (fs.FileInfo, error) {
		info, err := os.Stat(p)
		if err != nil {
			return nil, err
		}
		return struct{ fs.FileInfo }{info}, nil
	}
	require.Nil(t, result(findFragments(dirs, r.BoundedRead(), r.Canonical, opaque, os.SameFile)), "a kept file that cannot be compared")

	denied := func(p string) (fs.FileInfo, error) {
		if filepath.Base(p) == "deploy.yaml" {
			return nil, fs.ErrPermission
		}
		return os.Stat(p)
	}
	require.Nil(t, result(findFragments(dirs, r.BoundedRead(), r.Canonical, denied, os.SameFile)), "a kept file that cannot be compared")
}

func TestFragmentsNeedEveryDirectoryListed(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("permissions do not hide a directory here")
	}
	dir := writeTree(t, map[string]string{
		"app/kustomization.yaml": "resources:\n  - deploy.yaml\npatches:\n  - path: replicas.yaml\n",
		"app/replicas.yaml":      deployment,
		"locked/notes.txt":       "x\n",
	})
	locked := filepath.Join(dir, "locked")
	require.NoError(t, os.Chmod(locked, 0))
	t.Cleanup(func() { _ = os.Chmod(locked, 0o755) })
	require.Nil(t, result(NewRenderer(nil, dir, 5<<20).Fragments(context.Background(), []string{filepath.Join(dir, "app")})),
		"a directory that cannot be listed might hold a kustomization")
}

func TestFragmentsStopWithTheirContext(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"app/kustomization.yaml": "resources:\n  - deploy.yaml\npatches:\n  - path: replicas.yaml\n",
		"app/replicas.yaml":      deployment,
	})
	dirs := []string{filepath.Join(dir, "app")}
	r := NewRenderer(nil, dir, 5<<20)
	require.Equal(t, map[string]struct{}{filepath.Join(dir, "app", "replicas.yaml"): {}}, result(r.Fragments(context.Background(), dirs)))

	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	require.Nil(t, result(r.Fragments(canceled, dirs)), "a repository not read in full cannot prove a file is never a resource")

	// A canonicalization refused mid-way, as after the end, could hide a resource.
	calls := 0
	refuseLast := func(p string) (string, bool) {
		calls++
		if filepath.Base(p) == "deploy.yaml" {
			return "", false
		}
		return r.Canonical(p)
	}
	require.Nil(t, result(findFragments(dirs, r.BoundedRead(), refuseLast, os.Stat, os.SameFile)))
	require.Positive(t, calls)

	// The context ends once the graph is walked: what was skipped is unknown.
	ctx, cancelLate := context.WithCancel(context.Background())
	defer cancelLate()
	late := NewRenderer(&cancelOnStat{FS: vfs.Default(), base: "replicas.yaml", cancel: cancelLate}, dir, 5<<20)
	require.Nil(t, result(late.Fragments(ctx, dirs)))

	require.Nil(t, result(r.Fragments(context.Background(), []string{filepath.Dir(dir)})), "a scanned directory outside the repository")
	require.Nil(t, result(NewRenderer(nil, dir, 8).Fragments(context.Background(), dirs)), "a kustomization the reader refuses")
}

func TestFragmentsNameTheirCause(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"app/replicas.yaml":        deployment,
		"app/kustomization.yaml":   "resources:\n  - deploy.yaml\npatches:\n  - path: replicas.yaml\n",
		"app/deploy.yaml":          deployment,
		"other/kustomization.yaml": "generators: [gen.yaml]\n",
	})
	app := filepath.Join(dir, "app")
	r := NewRenderer(nil, dir, 5<<20)
	for name, tt := range map[string]struct {
		dirs []string
		ctx  func() context.Context
		want string
	}{
		"a kustomization that runs plugins":          {dirs: []string{app}, want: "other runs plugins"},
		"a scanned directory outside the repository": {dirs: []string{filepath.Dir(dir)}, want: "outside the repository"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := r.Fragments(context.Background(), tt.dirs)
			require.ErrorContains(t, err, tt.want)
		})
	}
	t.Run("a context that ended", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, err := r.Fragments(ctx, []string{app})
		require.ErrorIs(t, err, context.Canceled)
	})
	t.Run("a kept file that cannot be compared", func(t *testing.T) {
		opaque := func(p string) (fs.FileInfo, error) {
			info, err := os.Stat(p)
			if err != nil {
				return nil, err
			}
			return struct{ fs.FileInfo }{info}, nil
		}
		_, err := findFragments([]string{app}, r.BoundedRead(), r.Canonical, opaque, os.SameFile)
		require.ErrorContains(t, err, "cannot be compared")
	})
}

func TestFragmentPassReturnsNothingWhenItsContextEndsInTheWalk(t *testing.T) {
	// The candidate is stat'ed while the context is live, and the context ends
	// during that stat: the walk is not complete, though its result is whole.
	dir := writeTree(t, map[string]string{
		"app/kustomization.yaml": "patches:\n  - path: replicas.yaml\n",
		"app/replicas.yaml":      deployment,
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := NewRenderer(&cancelOnStat{FS: vfs.Default(), base: "replicas.yaml", cancel: cancel}, dir, 5<<20)
	fragments, err := r.newFragmentPass([]string{filepath.Join(dir, "app")}).run(ctx)
	require.Nil(t, fragments)
	require.ErrorIs(t, err, context.Canceled)
}

func TestFragmentsStopComparingWhenTheirContextEnds(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"app/kustomization.yaml": "resources:\n  - a.yaml\n  - b.yaml\npatches:\n  - path: p.yaml\n  - path: q.yaml\n",
		"app/a.yaml":             deployment,
		"app/b.yaml":             deployment,
		"app/p.yaml":             deployment,
		"app/q.yaml":             deployment,
	})
	r := NewRenderer(nil, dir, 5<<20)
	dirs := []string{filepath.Join(dir, "app")}
	candidate := func(p string) bool {
		return strings.HasPrefix(filepath.Base(p), "p.") || strings.HasPrefix(filepath.Base(p), "q.")
	}
	resource := func(p string) bool {
		return strings.HasPrefix(filepath.Base(p), "a.") || strings.HasPrefix(filepath.Base(p), "b.")
	}
	// The context ends at the nth stat of a kept file that exists, or of a
	// candidate, or before the first when n is 0.
	for name, tt := range map[string]struct {
		candidates bool
		n          int
	}{
		"before the comparisons": {n: 0},
		"on a kept file":         {n: 1},
		"on the first candidate": {candidates: true, n: 1},
		"on the last candidate":  {candidates: true, n: 2},
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if tt.n == 0 {
				cancel()
			}
			seen, after, compared := 0, 0, 0
			stat := func(p string) (fs.FileInfo, error) {
				if ctx.Err() != nil {
					after++
				}
				if tt.candidates && candidate(p) || !tt.candidates && resource(p) {
					if seen++; seen == tt.n {
						cancel()
					}
				}
				return os.Stat(p)
			}
			same := func(a, b fs.FileInfo) bool {
				if ctx.Err() != nil {
					compared++
				}
				return os.SameFile(a, b)
			}
			stopStat, stopSame := stoppableFiles(ctx, stat, same)
			read, canonical := stoppable(ctx, r.BoundedRead(), r.Canonical)
			result(findFragments(dirs, read, canonical, stopStat, stopSame))
			require.Zero(t, after, "no stat after the end")
			require.Zero(t, compared, "no comparison after the end")
		})
	}

	a, err := os.Stat(filepath.Join(dir, "app", "a.yaml"))
	require.NoError(t, err)
	b, err := os.Stat(filepath.Join(dir, "app", "b.yaml"))
	require.NoError(t, err)
	_, same := stoppableFiles(context.Background(), os.Stat, os.SameFile)
	require.False(t, same(a, b))
	ended, end := context.WithCancel(context.Background())
	end()
	_, sameAfterEnd := stoppableFiles(ended, os.Stat, func(fs.FileInfo, fs.FileInfo) bool {
		t.Fatal("compared after the end")
		return false
	})
	require.True(t, sameAfterEnd(a, b), "no comparison after the end: the file stays kept")
}

// cancelOnStat ends a context when a file named base is stat'ed.
type cancelOnStat struct {
	vfs.FS
	base   string
	cancel context.CancelFunc
}

func (c *cancelOnStat) Stat(name string) (fs.FileInfo, error) {
	if filepath.Base(name) == c.base {
		c.cancel()
	}
	return c.FS.Stat(name)
}

func TestFragmentsReturnWhileTheFilesystemStalls(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"app/kustomization.yaml":   "resources:\n  - deploy.yaml\npatches:\n  - path: replicas.yaml\n",
		"app/deploy.yaml":          deployment,
		"app/replicas.yaml":        deployment,
		"other/kustomization.yaml": "resources:\n  - deploy.yaml\n",
		"other/deploy.yaml":        deployment,
	})
	dirs := []string{filepath.Join(dir, "app")}
	other := filepath.Join(dir, "other")
	for name, s := range map[string]*stallOn{
		// Outside the scanned directory: the pass lists the whole repository.
		"listing a directory": {FS: vfs.Default(), dir: other, readDir: true},
		// The adapter holds its cache's lock while it reads.
		"reading a kustomization": {FS: vfs.Default(), dir: other, readFile: true},
	} {
		t.Run(name, func(t *testing.T) {
			s.entered, s.release = make(chan struct{}), make(chan struct{})
			t.Cleanup(func() { close(s.release) })
			r := NewRenderer(s, dir, 5<<20)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			got := make(chan map[string]struct{}, 1)
			go func() { got <- result(r.Fragments(ctx, dirs)) }()
			select {
			case <-s.entered:
			case <-time.After(10 * time.Second):
				t.Fatal("nothing stalled")
			}
			cancel()
			select {
			case fragments := <-got:
				require.Nil(t, fragments, "a repository not read in full cannot prove a file is never a resource")
			case <-time.After(10 * time.Second):
				t.Fatal("Fragments waits for a stalled filesystem call")
			}
			released := make(chan struct{})
			go func() {
				r.Release()
				close(released)
			}()
			select {
			case <-released:
			case <-time.After(10 * time.Second):
				t.Fatal("the stalled pass holds the renderer's cache")
			}
		})
	}

	free := &stallOn{FS: vfs.Default(), dir: other, readDir: true, readFile: true,
		entered: make(chan struct{}), release: make(chan struct{})}
	close(free.release)
	require.Equal(t, map[string]struct{}{filepath.Join(dir, "app", "replicas.yaml"): {}},
		result(NewRenderer(free, dir, 5<<20).Fragments(context.Background(), dirs)), "the same tree, answered")
}

func TestFragmentsReadWithinTheRendersBudget(t *testing.T) {
	other := "resources:\n  - deploy.yaml\n"
	dir := writeTree(t, map[string]string{
		"app/kustomization.yaml":   "resources:\n  - deploy.yaml\npatches:\n  - path: replicas.yaml\n",
		"app/deploy.yaml":          deployment,
		"app/replicas.yaml":        deployment,
		"other/kustomization.yaml": other,
		"other/deploy.yaml":        deployment,
	})
	dirs := []string{filepath.Join(dir, "app")}
	want := map[string]struct{}{filepath.Join(dir, "app", "replicas.yaml"): {}}

	// The pass leaves the renderer's cache as the renders left it, and a file
	// the renders read is charged once, though read again: what they left
	// of the budget is just enough for the kustomization they never read.
	r := NewRenderer(nil, dir, 5<<20)
	_, err := r.Plan(context.Background(), dirs, nil)
	require.NoError(t, err)
	require.Len(t, r.cache.files, 1)
	r.cache.served = maxServedBytes - int64(len(other))
	served, files := r.cache.served, maps.Clone(r.cache.files)
	require.Equal(t, want, result(r.Fragments(context.Background(), dirs)))
	require.Equal(t, served, r.cache.served)
	require.Equal(t, files, r.cache.files)

	// One byte less and the other kustomization does not fit.
	r.cache.served++
	require.Nil(t, result(r.Fragments(context.Background(), dirs)), "the other kustomization does not fit")

	r = NewRenderer(nil, dir, 5<<20)
	require.Equal(t, want, result(r.Fragments(context.Background(), dirs)))
	require.Zero(t, r.cache.served, "what the pass reads is its own")
	require.Empty(t, r.cache.files)

	// What the renders left of the budget bounds the pass.
	r = NewRenderer(nil, dir, 5<<20)
	r.cache.served = maxServedBytes - 1
	require.Nil(t, result(r.Fragments(context.Background(), dirs)), "a kustomization over the budget is unread")
}

func TestFragmentsReadWhatTheRendersRead(t *testing.T) {
	repo := writeTree(t, map[string]string{
		"app/kustomization.yaml":      "resources:\n  - ../link\n",
		"real/kustomization.yaml":     "resources:\n  - cm.yaml\n",
		"real/cm.yaml":                "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: base\n",
		"real/replicas.yaml":          deployment,
		"real/sub/kustomization.yaml": "resources:\n  - deploy.yaml\n",
		"real/sub/deploy.yaml":        deployment,
		"real/sub/replicas.yaml":      deployment,
	})
	repo, err := filepath.EvalSymlinks(repo)
	require.NoError(t, err)
	if err := os.Symlink(filepath.Join(repo, "real"), filepath.Join(repo, "link")); err != nil {
		t.Skipf("symlink: %v", err)
	}
	// The view serves other kustomizations under the link than under real.
	patched := "resources:\n  - %s\npatches:\n  - path: replicas.yaml\n"
	fsys := overlayOf(t, vfs.DiskFS{}, map[string][]byte{
		filepath.Join(repo, "link/kustomization.yaml"):     []byte(fmt.Sprintf(patched, "cm.yaml")),
		filepath.Join(repo, "link/sub/kustomization.yaml"): []byte(fmt.Sprintf(patched, "deploy.yaml")),
	})
	r := NewRenderer(fsys, repo, 5<<20)
	dirs := []string{filepath.Join(repo, "app")}
	_, err = r.Plan(context.Background(), dirs, nil)
	require.NoError(t, err)
	// The pass lists real before it meets the link, and still reads the
	// kustomization the renders read there, and one no render reached under
	// the spelling they met.
	require.Equal(t, map[string]struct{}{
		filepath.Join(repo, "real", "replicas.yaml"):        {},
		filepath.Join(repo, "real", "sub", "replicas.yaml"): {},
	}, result(r.Fragments(context.Background(), dirs)))
}

func TestFragmentsStalledPinNothing(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"app/kustomization.yaml":   "resources:\n  - deploy.yaml\npatches:\n  - path: replicas.yaml\n",
		"app/deploy.yaml":          deployment,
		"app/replicas.yaml":        deployment,
		"other/kustomization.yaml": "resources:\n  - deploy.yaml\n",
		"other/deploy.yaml":        deployment,
	})
	dirs := []string{filepath.Join(dir, "app")}
	other := filepath.Join(dir, "other")
	for name, s := range map[string]*stallOn{
		// While the pass lists the repository, before it reads anything.
		"listing a directory": {FS: vfs.Default(), dir: other, readDir: true},
		// Once it has read the scanned kustomization.
		"reading a kustomization": {FS: vfs.Default(), dir: other, readFile: true},
	} {
		t.Run(name, func(t *testing.T) {
			s.entered, s.release = make(chan struct{}), make(chan struct{})
			t.Cleanup(func() { close(s.release) })
			r := NewRenderer(s, dir, 5<<20)
			_, err := r.Plan(context.Background(), dirs, nil)
			require.NoError(t, err)
			cached := make([]byte, 8<<20)
			r.cache.files[filepath.Join(dir, "cached.yaml")] = cached
			renders, renderer := weak.Make(&cached[0]), weak.Make(r)
			s.mu.Lock()
			s.reads = nil
			s.mu.Unlock()

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			got := make(chan map[string]struct{}, 1)
			go func(r *Renderer) { got <- result(r.Fragments(ctx, dirs)) }(r)
			cached, r = nil, nil
			select {
			case <-s.entered:
			case <-time.After(10 * time.Second):
				t.Fatal("nothing stalled")
			}
			cancel()
			select {
			case fragments := <-got:
				require.Nil(t, fragments)
			case <-time.After(10 * time.Second):
				t.Fatal("Fragments waits for a stalled filesystem call")
			}

			// The pass is still stalled.
			runtime.GC()
			runtime.GC()
			require.Nil(t, renderer.Value(), "the stalled pass holds the renderer")
			require.Nil(t, renders.Value(), "the stalled pass holds what the renders read")
			s.mu.Lock()
			defer s.mu.Unlock()
			require.Equal(t, s.readFile, len(s.reads) > 0, "the pass reads the scanned kustomization after listing")
			for _, read := range s.reads {
				require.Nil(t, read.Value(), "the stalled pass holds what it read")
			}
		})
	}

	// Nor the decoding of what it read: only the entries count.
	r := NewRenderer(nil, dir, 5<<20)
	f := &fragmentFinder{read: r.BoundedRead(), canonical: r.Canonical, nodes: map[string]plannedKustomization{}}
	require.NoError(t, f.probe(dirs[0]))
	require.True(t, f.nodes[dirs[0]].found)
	require.NotEmpty(t, f.nodes[dirs[0]].refs.dependencies)
	require.Nil(t, f.nodes[dirs[0]].k)
}

// stallOn blocks the listing (readDir) or the reads (readFile) of dir until
// release is closed, as a filesystem that stopped answering does, and closes
// entered on the first. It records the reads it serves.
type stallOn struct {
	vfs.FS
	dir               string
	readDir, readFile bool
	entered, release  chan struct{}
	once              sync.Once
	mu                sync.Mutex
	reads             []weak.Pointer[byte]
}

func (s *stallOn) stall() {
	s.once.Do(func() { close(s.entered) })
	<-s.release
}

func (s *stallOn) ReadDir(name string) ([]fs.DirEntry, error) {
	if s.readDir && name == s.dir {
		s.stall()
	}
	return s.FS.ReadDir(name)
}

func (s *stallOn) ReadFile(name string) ([]byte, error) {
	if s.readFile && filepath.Dir(name) == s.dir {
		s.stall()
	}
	b, err := s.FS.ReadFile(name)
	if len(b) > 0 {
		s.mu.Lock()
		s.reads = append(s.reads, weak.Make(&b[0]))
		s.mu.Unlock()
	}
	return b, err
}

func TestFragmentsNeedWhatThePlanSaw(t *testing.T) {
	const kustomization = "resources:\n  - deploy.yaml\npatches:\n  - path: replicas.yaml\n"
	for name, edit := range map[string]string{
		// Same size: only the bytes tell.
		"the roles swapped":       "resources:\n  - replicas.yaml\npatches:\n  - path: deploy.yaml\n",
		"a resource made a patch": "patches:\n  - path: deploy.yaml\n  - path: replicas.yaml\n",
		"the kustomization gone":  "",
	} {
		t.Run(name, func(t *testing.T) {
			dir := writeTree(t, map[string]string{
				"app/kustomization.yaml": kustomization,
				"app/deploy.yaml":        deployment,
				"app/replicas.yaml":      deployment,
			})
			dirs := []string{filepath.Join(dir, "app")}
			kust := filepath.Join(dir, "app", "kustomization.yaml")
			r := NewRenderer(nil, dir, 5<<20)
			_, err := r.Plan(context.Background(), dirs, nil)
			require.NoError(t, err)
			if edit == "" {
				require.NoError(t, os.Remove(kust))
			} else {
				require.NoError(t, os.WriteFile(kust, []byte(edit), 0o600))
			}
			// The plan scans as written whatever it saw a root list as a
			// resource: a role read after the plan cannot drop it.
			require.Nil(t, result(r.Fragments(context.Background(), dirs)))
		})
	}

	// A file grown past what the plan read is not read again: the budget
	// charged it once, as it was.
	dir := writeTree(t, map[string]string{"app/kustomization.yaml": kustomization, "app/replicas.yaml": deployment})
	reads := &countReads{FS: vfs.Default()}
	r := NewRenderer(reads, dir, 5<<20)
	dirs := []string{filepath.Join(dir, "app")}
	_, err := r.Plan(context.Background(), dirs, nil)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "app", "kustomization.yaml"), []byte(kustomization+"# grown\n"), 0o600))
	reads.n.Store(0)
	require.Nil(t, result(r.Fragments(context.Background(), dirs)))
	require.Zero(t, reads.n.Load())

	// A kustomization the plan never read is read as it is.
	dir = writeTree(t, map[string]string{"app/kustomization.yaml": kustomization, "app/replicas.yaml": deployment})
	r = NewRenderer(nil, dir, 5<<20)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "app", "kustomization.yaml"),
		[]byte("patches:\n  - path: replicas.yaml\n"), 0o600))
	require.Equal(t, map[string]struct{}{filepath.Join(dir, "app", "replicas.yaml"): {}},
		result(r.Fragments(context.Background(), []string{filepath.Join(dir, "app")})))
}

func TestReadsThroughARelinkedSpelling(t *testing.T) {
	for name, target := range map[string]string{"outside the repository": "outside", "elsewhere inside it": "repo/decoy"} {
		t.Run(name, func(t *testing.T) {
			base := writeTree(t, map[string]string{
				"repo/real/kustomization.yaml":  "resources:\n  - deploy.yaml\n",
				"outside/kustomization.yaml":    "patches:\n  - path: deploy.yaml\n",
				"repo/decoy/kustomization.yaml": "patches:\n  - path: deploy.yaml\n",
			})
			base, err := filepath.EvalSymlinks(base)
			require.NoError(t, err)
			repo := filepath.Join(base, "repo")
			link := filepath.Join(repo, "link")
			if err := os.Symlink(filepath.Join(repo, "real"), link); err != nil {
				t.Skipf("symlink: %v", err)
			}
			a := &adapter{fsys: vfs.Default(), root: repo, reads: map[string]struct{}{}, cache: &sourceCache{
				files: map[string][]byte{}, maxFile: 5 << 20, resolved: map[string]string{},
			}}
			// Met through the link: the cache keeps that spelling.
			_, err = a.planRead(filepath.Join(link, "kustomization.yaml"))
			require.NoError(t, err)
			require.NoError(t, os.Remove(link))
			require.NoError(t, os.Symlink(filepath.Join(base, target), link))

			// The spelling asked, its resolution cached before the relink.
			_, err = a.planRead(filepath.Join(link, "kustomization.yaml"))
			require.ErrorIs(t, err, errChanged, "a cached resolution is checked again")

			for _, fresh := range []bool{false, true} {
				if fresh {
					// A cache that met the spelling before, as the pass's does.
					a.cache = &sourceCache{files: map[string][]byte{}, maxFile: 5 << 20,
						resolved: map[string]string{}, spelled: a.cache.spelled}
				}
				p := filepath.Join(repo, "real", "kustomization.yaml")
				_, ok := a.resolve(p)
				require.False(t, ok, "confinement holds for the path read, not the one asked")
				_, err := a.planRead(p)
				var changed *planReadError
				require.ErrorAs(t, err, &changed, "a file that may exist elsewhere is not absent")
				require.ErrorIs(t, err, errChanged)
			}
		})
	}
}

func TestFragmentsReadNoRelinkedSpelling(t *testing.T) {
	repo := writeTree(t, map[string]string{
		"app/kustomization.yaml":       "resources:\n  - ../link\n",
		"real/kustomization.yaml":      "resources:\n  - cm.yaml\n",
		"real/cm.yaml":                 "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: base\n",
		"real/sub/kustomization.yaml":  "resources:\n  - deploy.yaml\n",
		"real/sub/deploy.yaml":         deployment,
		"decoy/kustomization.yaml":     "resources:\n  - cm.yaml\n",
		"decoy/sub/kustomization.yaml": "patches:\n  - path: deploy.yaml\n",
	})
	repo, err := filepath.EvalSymlinks(repo)
	require.NoError(t, err)
	link := filepath.Join(repo, "link")
	if err := os.Symlink(filepath.Join(repo, "real"), link); err != nil {
		t.Skipf("symlink: %v", err)
	}
	r := NewRenderer(nil, repo, 5<<20)
	dirs := []string{filepath.Join(repo, "app")}
	_, err = r.Plan(context.Background(), dirs, nil)
	require.NoError(t, err)
	// The link now leads to a kustomization with the bytes the plan read,
	// beside one that would make real/sub/deploy.yaml a patch.
	require.NoError(t, os.Remove(link))
	require.NoError(t, os.Symlink(filepath.Join(repo, "decoy"), link))
	require.Nil(t, result(r.Fragments(context.Background(), dirs)), "real is no longer where its spelling leads")
}

// countReads counts the files read through it.
type countReads struct {
	vfs.FS
	n atomic.Int64
}

func (c *countReads) ReadFile(name string) ([]byte, error) {
	c.n.Add(1)
	return c.FS.ReadFile(name)
}

func TestFragmentPassReadsNoRelinkedDirectory(t *testing.T) {
	for name, target := range map[string]string{"outside the repository": "outside", "elsewhere inside it": "repo/decoy"} {
		t.Run(name, func(t *testing.T) {
			base := writeTree(t, map[string]string{
				"repo/a/kustomization.yaml":     "resources:\n  - deploy.yaml\n",
				"repo/a/deploy.yaml":            deployment,
				"outside/kustomization.yaml":    "patches:\n  - path: deploy.yaml\n",
				"outside/deploy.yaml":           deployment,
				"repo/decoy/kustomization.yaml": "patches:\n  - path: deploy.yaml\n",
				"repo/decoy/deploy.yaml":        deployment,
			})
			base, err := filepath.EvalSymlinks(base)
			require.NoError(t, err)
			repo := filepath.Join(base, "repo")
			dir := filepath.Join(repo, "a")
			r := NewRenderer(nil, repo, 5<<20)
			_, err = r.Plan(context.Background(), []string{dir}, nil)
			require.NoError(t, err)
			// The renderer resolved a/ while it was a directory, and so did a
			// pass already running.
			deploy := filepath.Join(dir, "deploy.yaml")
			_, ok := r.Canonical(deploy)
			require.True(t, ok)
			p := r.newFragmentPass([]string{dir})
			_, _, ok = p.resolve(deploy)
			require.True(t, ok)
			require.NoError(t, os.RemoveAll(dir))
			if err := os.Symlink(filepath.Join(base, target), dir); err != nil {
				t.Skipf("symlink: %v", err)
			}
			require.Nil(t, result(r.Fragments(context.Background(), []string{dir})),
				"what the plan saw a/ list is no longer where the pass reads")
			// The pass resolves every path as it uses it.
			_, got, ok := p.resolve(deploy)
			require.Equal(t, target != "outside", ok, got)
			require.NotEqual(t, deploy, got)
		})
	}
}
