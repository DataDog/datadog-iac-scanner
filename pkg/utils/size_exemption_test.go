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

	e := NewSizeExemption(plans)
	for path, want := range map[string]int{
		direct:  -1,
		nested:  -1,
		linkIn:  -1,
		linkOut: 5,
		sibling: 5,
		other:   5,
		plans:   5,
	} {
		require.Equal(t, want, e.MaxFileSize(path, 5), path)
	}
	require.Nil(t, NewSizeExemption(""))
	require.Equal(t, 5, NewSizeExemption("").MaxFileSize(direct, 5))
}

func TestSizeExemptionDirSymlink(t *testing.T) {
	root := t.TempDir()
	generated := filepath.Join(root, "generated")
	require.NoError(t, os.MkdirAll(generated, 0o755))
	plan := filepath.Join(generated, "tfplan.json")
	require.NoError(t, os.WriteFile(plan, []byte("{}"), 0o600))
	other := filepath.Join(root, "other.json")
	require.NoError(t, os.WriteFile(other, []byte("{}"), 0o600))
	plans := filepath.Join(root, "plans")
	require.NoError(t, os.Symlink("generated", plans))

	e := NewSizeExemption(plans)
	require.Equal(t, -1, e.MaxFileSize(plan, 5), "walked through the real directory")
	require.Equal(t, -1, e.MaxFileSize(filepath.Join(plans, "tfplan.json"), 5), "walked through the alias")
	require.Equal(t, 5, e.MaxFileSize(other, 5))
}

func TestSizeExemptionContext(t *testing.T) {
	e := NewSizeExemption("/repo/plans")
	require.Same(t, e, SizeExemptionFromContext(WithSizeExemption(t.Context(), e)))
	require.Nil(t, SizeExemptionFromContext(t.Context()))
}
