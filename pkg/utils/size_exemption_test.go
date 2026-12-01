/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2026 Datadog, Inc.
 */
package utils

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSizeExemption(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "repo")
	write := func(p string) string {
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
		require.NoError(t, os.WriteFile(p, []byte("{}"), 0o600))
		return p
	}
	exact := write(filepath.Join(root, "exact.json"))
	nested := write(filepath.Join(root, "envs", "prod", "tfplan.json"))
	other := write(filepath.Join(root, "envs", "prod", "main.json"))
	outside := write(filepath.Join(dir, "outside.json"))
	escape := filepath.Join(root, "envs", "escape", "tfplan.json")
	require.NoError(t, os.MkdirAll(filepath.Dir(escape), 0o755))
	require.NoError(t, os.Symlink(outside, escape))
	inside := filepath.Join(root, "envs", "link", "tfplan.json")
	require.NoError(t, os.MkdirAll(filepath.Dir(inside), 0o755))
	require.NoError(t, os.Symlink(nested, inside))

	e := NewSizeExemption(root, []string{"exact.json", filepath.Join("**", "tfplan.json")})
	for path, want := range map[string]int{
		exact:   -1,
		nested:  -1,
		inside:  -1,
		other:   5,
		escape:  5,
		outside: 5,
	} {
		require.Equal(t, want, e.MaxFileSize(path, 5), path)
	}

	var none *SizeExemption
	require.Equal(t, 5, none.MaxFileSize(exact, 5))
}

func TestSizeExemptionRootWithGlobSyntax(t *testing.T) {
	root := filepath.Join(t.TempDir(), "repo[1]")
	require.NoError(t, os.MkdirAll(root, 0o755))
	plan := filepath.Join(root, "tfplan.json")
	require.NoError(t, os.WriteFile(plan, []byte("{}"), 0o600))

	require.Equal(t, -1, NewSizeExemption(root, []string{"*.json"}).MaxFileSize(plan, 5))
	require.Equal(t, -1, NewSizeExemption(root, []string{"tfplan.json"}).MaxFileSize(plan, 5))
}

func TestSizeExemptionContext(t *testing.T) {
	e := NewSizeExemption("/repo", []string{"plan.json"})
	require.Same(t, e, SizeExemptionFromContext(WithSizeExemption(t.Context(), e)))
	require.Nil(t, SizeExemptionFromContext(t.Context()))
}
