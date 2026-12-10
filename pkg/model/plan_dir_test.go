/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2026 Datadog, Inc.
 */
package model

import (
	"os"
	"path/filepath"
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

func TestPlanDirScope(t *testing.T) {
	repo := t.TempDir()
	plans := filepath.Join(repo, "plans")
	infra := filepath.Join(repo, "infra")
	d := NewPlanDir(repo, plans)

	require.Equal(t, []string{infra, plans}, d.Scope([]string{infra}))
	require.Equal(t, []string{plans}, d.Scope([]string{plans}), "already in scope")
	require.Empty(t, d.Scope(nil), "no only-paths keeps everything in scope")
	require.Equal(t, []string{infra}, NewPlanDir(repo, "").Scope([]string{infra}))

	only := make([]string, 1, 2)
	only[0] = infra
	require.Equal(t, []string{infra, plans}, d.Scope(only))
	require.Empty(t, only[:2][1], "the caller's spare capacity is not written")
}

func TestPlanDirScopeSymlink(t *testing.T) {
	repo := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(repo, "generated", "plans"), 0o755))
	require.NoError(t, os.Symlink(filepath.Join("generated", "plans"), filepath.Join(repo, "plans")))
	require.NoError(t, os.Symlink(".", filepath.Join(repo, "self")))
	infra := filepath.Join(repo, "infra")

	require.Equal(t,
		[]string{infra, filepath.Join(repo, "plans"), filepath.Join(repo, "generated", "plans")},
		NewPlanDir(repo, filepath.Join(repo, "plans")).Scope([]string{infra}),
		"the walk finds the files at the link's target")
	require.Equal(t, []string{infra, filepath.Join(repo, "self")},
		NewPlanDir(repo, filepath.Join(repo, "self")).Scope([]string{infra}),
		"a link to the repository root does not bring the whole repository in scope")

	d := NewPlanDir(repo, filepath.Join(repo, "plans"))
	for _, p := range []string{"plans/prod/tfplan.json", "generated/plans/prod/tfplan.json"} {
		require.Equal(t, "prod/tfplan.json", d.ReportedPath(p), p)
		require.Equal(t, planDirFingerprintPrefix+filepath.Join("prod", "tfplan.json"), d.FingerprintPath(filepath.FromSlash(p)), p)
	}
}

func TestPlanDirCheckScope(t *testing.T) {
	repo := t.TempDir()
	for _, dir := range []string{"plans", "plans[prod]", "generated[prod]"} {
		require.NoError(t, os.MkdirAll(filepath.Join(repo, dir), 0o755))
	}
	require.NoError(t, os.Symlink("generated[prod]", filepath.Join(repo, "linked")))
	only := []string{filepath.Join(repo, "infra")}

	require.NoError(t, NewPlanDir(repo, filepath.Join(repo, "plans")).CheckScope(only))
	require.NoError(t, NewPlanDir(repo, "").CheckScope(only))
	for _, dir := range []string{"plans[prod]", "linked", "plans*"} {
		d := NewPlanDir(repo, filepath.Join(repo, dir))
		require.ErrorContains(t, d.CheckScope(only), "glob character", dir)
		require.NoError(t, d.CheckScope(nil), "without only-paths the directory is never a filter: %s", dir)
	}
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
