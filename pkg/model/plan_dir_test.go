/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2026 Datadog, Inc.
 */
package model

import (
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestPlanDirSizeExempt(t *testing.T) {
	root := t.TempDir()
	plans := filepath.Join(root, "plans")
	write := func(p string) string {
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
		require.NoError(t, os.WriteFile(p, []byte("{}"), 0o600))
		return p
	}
	direct := write(filepath.Join(plans, "tfplan.json"))
	nested := write(filepath.Join(plans, "prod", "tfplan.json"))
	sibling := write(filepath.Join(root, "plans-old", "tfplan.json"))
	other := write(filepath.Join(root, "main.json"))
	linkOut := filepath.Join(plans, "link.json")
	require.NoError(t, os.Symlink(other, linkOut))
	linkIn := filepath.Join(plans, "prod", "link.json")
	require.NoError(t, os.Symlink(direct, linkIn))

	d := NewPlanDir(root, plans)
	for path, want := range map[string]int{
		direct:  -1,
		nested:  -1,
		linkIn:  -1,
		linkOut: 5,
		sibling: 5,
		other:   5,
		plans:   5,
	} {
		require.Equal(t, want, d.MaxFileSize(path, 5), path)
	}
	require.Nil(t, NewPlanDir(root, ""))
	require.Equal(t, 5, NewPlanDir(root, "").MaxFileSize(direct, 5))
}

func TestPlanDirSizeExemptDirSymlink(t *testing.T) {
	root := t.TempDir()
	generated := filepath.Join(root, "generated")
	require.NoError(t, os.MkdirAll(generated, 0o755))
	plan := filepath.Join(generated, "tfplan.json")
	require.NoError(t, os.WriteFile(plan, []byte("{}"), 0o600))
	other := filepath.Join(root, "other.json")
	require.NoError(t, os.WriteFile(other, []byte("{}"), 0o600))
	plans := filepath.Join(root, "plans")
	require.NoError(t, os.Symlink("generated", plans))

	d := NewPlanDir(root, plans)
	require.Equal(t, -1, d.MaxFileSize(plan, 5), "walked through the real directory")
	require.Equal(t, -1, d.MaxFileSize(filepath.Join(plans, "tfplan.json"), 5), "walked through the alias")
	require.Equal(t, 5, d.MaxFileSize(other, 5))
}

func TestPlanDirRepositoryPath(t *testing.T) {
	cwd, err := filepath.Abs(".")
	require.NoError(t, err)
	tests := map[string]struct{ repo, dir, want string }{
		"absolute":          {repo: cwd, dir: filepath.Join(cwd, "plans", "prod"), want: "plans/prod"},
		"relative repo":     {repo: ".", dir: filepath.Join(cwd, "plans"), want: "plans"},
		"repo root":         {repo: cwd, dir: cwd, want: "."},
		"outside repo root": {repo: filepath.Join(cwd, "repo"), dir: filepath.Join(cwd, "other"), want: ""},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			require.Equal(t, tc.want, NewPlanDir(tc.repo, tc.dir).rel)
		})
	}
}

func TestPlanDirWalkRoots(t *testing.T) {
	// Resolved, as a temporary directory beneath a link (macOS) would hide a missing plan dir.
	repo, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	plans := filepath.Join(repo, "plans")
	require.NoError(t, os.MkdirAll(plans, 0o755))
	d := NewPlanDir(repo, plans)

	require.Empty(t, NewPlanDir(repo, filepath.Join(repo, "missing")).WalkRoots([]string{repo}), "missing plan dir")
	require.Equal(t, []string{plans}, d.WalkRoots([]string{repo}), "plan dir inside the scanned path")
	require.Equal(t, []string{plans}, d.WalkRoots([]string{plans, repo}), "deduplicated")
	prod := filepath.Join(plans, "prod")
	require.Equal(t, []string{prod}, d.WalkRoots([]string{prod}), "scanned path inside the plan dir")
	require.Empty(t, d.WalkRoots([]string{filepath.Join(repo, "infra")}), "plan dir outside the scanned paths")
	require.Empty(t, NewPlanDir(repo, "").WalkRoots([]string{repo}))
}

func TestPlanDirSymlink(t *testing.T) {
	repo := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(repo, "generated", "plans"), 0o755))
	require.NoError(t, os.Symlink(filepath.Join("generated", "plans"), filepath.Join(repo, "plans")))
	require.NoError(t, os.Symlink(".", filepath.Join(repo, "self")))

	d := NewPlanDir(repo, filepath.Join(repo, "plans"))
	require.Equal(t, []string{filepath.Join(repo, "generated", "plans")}, d.WalkRoots([]string{repo}),
		"the walk does not follow links: the target is walked")
	self := filepath.Join(repo, "self")
	require.Empty(t, NewPlanDir(repo, self).WalkRoots([]string{repo}),
		"a link to the repository root is not walked, as the walk does not follow it")
	require.Equal(t, []string{filepath.Join(repo, "plans")}, d.WalkRoots([]string{filepath.Join(repo, "plans")}),
		"a scan starting at the link is left to the walk, as the main walk")
	require.Equal(t, []string{filepath.Join(repo, "plans"), filepath.Join(repo, "generated", "plans")},
		d.WalkRoots([]string{filepath.Join(repo, "plans"), filepath.Join(repo, "generated", "plans")}),
		"a link root does not cover its target")
	require.NoError(t, os.MkdirAll(filepath.Join(repo, "generated", "plans", "prod"), 0o755))
	linkedProd := filepath.Join(repo, "plans", "prod")
	require.Equal(t, []string{linkedProd}, d.WalkRoots([]string{linkedProd}), "a scan through the link keeps its spelling")
	require.Equal(t, []string{filepath.Join(repo, "generated", "plans")}, d.WalkRoots([]string{repo, linkedProd}),
		"a root covered by another one is not walked twice")
	require.NoError(t, os.WriteFile(filepath.Join(repo, "generated", "plans", "prod", "tfplan.json"), []byte("{}"), 0o600))
	latest := filepath.Join(repo, "plans", "latest.json")
	require.NoError(t, os.Symlink(filepath.Join("prod", "tfplan.json"), latest))
	require.Equal(t, []string{latest}, d.WalkRoots([]string{latest}), "a scan starting at a file link reads it, as the main walk")

	for _, p := range []string{"plans/prod/tfplan.json", "generated/plans/prod/tfplan.json"} {
		require.Equal(t, "prod/tfplan.json", d.ReportedPath(p), p)
		require.Equal(t, planDirFingerprintPrefix+filepath.Join("prod", "tfplan.json"), d.FingerprintPath(filepath.FromSlash(p)), p)
	}
}

func TestPlanDirWalkRootsBeneathLinkedAncestor(t *testing.T) {
	repo := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(repo, "generated", "workspace", "plans"), 0o755))
	require.NoError(t, os.Symlink("generated", filepath.Join(repo, "alias")))

	plans := filepath.Join(repo, "alias", "workspace", "plans")
	d := NewPlanDir(repo, plans)
	require.Equal(t, []string{plans}, d.WalkRoots([]string{filepath.Join(repo, "alias", "workspace")}),
		"a scan beneath the link walks the plan directory by the link's spelling")
	require.Equal(t, []string{filepath.Join(repo, "generated", "workspace", "plans")}, d.WalkRoots([]string{repo}),
		"a repository scan walks the target, as the main walk")
}

func TestPlanDirWalkRootsStopAtLinksBelowTheScannedPath(t *testing.T) {
	repo := t.TempDir()
	outside := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(repo, "infra"), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(repo, "other", "plans"), 0o755))
	require.NoError(t, os.Symlink(filepath.Join("..", "other"), filepath.Join(repo, "infra", "sibling")))
	require.NoError(t, os.Symlink(outside, filepath.Join(repo, "infra", "outside")))

	infra := filepath.Join(repo, "infra")
	require.Empty(t, NewPlanDir(repo, filepath.Join(infra, "sibling", "plans")).WalkRoots([]string{infra}),
		"a link to a sibling of the scanned path")
	require.Empty(t, NewPlanDir(repo, filepath.Join(infra, "outside")).WalkRoots([]string{infra}),
		"a link out of the repository")
}

func TestPlanDirWalkRootsIgnoreCaseOnWindows(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("paths are case-sensitive keys outside Windows")
	}
	repo, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	prod := filepath.Join(repo, "plans", "prod")
	require.NoError(t, os.MkdirAll(prod, 0o755))
	d := NewPlanDir(repo, filepath.Join(repo, "plans"))

	upper := filepath.Join(repo, "plans", "PROD")
	require.Equal(t, []string{upper}, d.WalkRoots([]string{upper, filepath.Join(prod, "tfplan.json")}),
		"a root covered by another one spelled in a different case")
	upperPlans := filepath.Join(repo, "PLANS")
	require.Equal(t, []string{upperPlans}, d.WalkRoots([]string{upperPlans}),
		"a scanned path spelled in a different case reaches the plan dir")
}

func TestPlanDirContains(t *testing.T) {
	repo := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(repo, "generated", "plans"), 0o755))
	require.NoError(t, os.Symlink(filepath.Join("generated", "plans"), filepath.Join(repo, "plans")))

	d := NewPlanDir(repo, filepath.Join(repo, "plans"))
	require.True(t, d.Contains(filepath.Join(repo, "plans", "prod", "tfplan.json")))
	require.True(t, d.Contains(filepath.Join(repo, "generated", "plans", "tfplan.json")), "the target it is walked at")
	require.True(t, d.Contains(filepath.Join(repo, "plans")))
	require.False(t, d.Contains(filepath.Join(repo, "plans-old", "tfplan.json")))
	require.False(t, d.Contains(filepath.Join(repo, "infra", "main.tf")))
	require.False(t, NewPlanDir(repo, "").Contains(filepath.Join(repo, "plans", "tfplan.json")))
}

func TestPlanDirResolvesBeforeCleaning(t *testing.T) {
	repo := t.TempDir()
	write := func(p string) string {
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
		require.NoError(t, os.WriteFile(p, []byte("{}"), 0o600))
		return p
	}
	require.NoError(t, os.MkdirAll(filepath.Join(repo, "generated", "run"), 0o755))
	require.NoError(t, os.Symlink(filepath.Join("generated", "run"), filepath.Join(repo, "link")))
	intended := write(filepath.Join(repo, "generated", "plans", "tfplan.json"))
	unrelated := write(filepath.Join(repo, "plans", "tfplan.json"))

	d := NewPlanDir(repo, filepath.Join(repo, "link")+string(filepath.Separator)+".."+string(filepath.Separator)+"plans")
	require.True(t, d.SizeExempt(intended))
	require.False(t, d.SizeExempt(unrelated))
}

func TestPlanDirFingerprintPath(t *testing.T) {
	repo := t.TempDir()
	d := NewPlanDir(repo, filepath.Join(repo, "plans"))
	inPlans := filepath.Join("plans", "prod", "tfplan.json")
	require.Equal(t, planDirFingerprintPrefix+filepath.Join("prod", "tfplan.json"), d.FingerprintPath(inPlans))
	require.Equal(t, filepath.Join("prod", "tfplan.json"), d.FingerprintPath(filepath.Join("prod", "tfplan.json")))
	require.Empty(t, d.FingerprintPath(""))
	require.Equal(t, inPlans, NewPlanDir(repo, "").FingerprintPath(inPlans))
}

func TestPlanDirContext(t *testing.T) {
	d := NewPlanDir("/repo", "/repo/plans")
	require.Same(t, d, PlanDirFromContext(WithPlanDir(t.Context(), d)))
	require.Nil(t, PlanDirFromContext(t.Context()))
}

func BenchmarkPlanDirWalkRootsFiles(b *testing.B) {
	repo := b.TempDir()
	plans := filepath.Join(repo, "plans")
	paths := make([]string, 5000)
	for i := range paths {
		dir := filepath.Join(plans, strconv.Itoa(i%50))
		require.NoError(b, os.MkdirAll(dir, 0o755))
		paths[i] = filepath.Join(dir, strconv.Itoa(i)+".json")
	}
	d := NewPlanDir(repo, plans)
	for b.Loop() {
		require.Len(b, d.WalkRoots(paths), len(paths))
	}
}
