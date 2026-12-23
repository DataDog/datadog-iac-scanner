/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2026 Datadog, Inc.
 */
package cdk

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCopyAssembly(t *testing.T) {
	src, dst := t.TempDir(), filepath.Join(t.TempDir(), AssemblyDir)
	writeFile(t, src, manifestFile, `{"missing":[{"key":"b"},{"key":"a"},{"key":"b"}]}`)
	writeFile(t, src, "Stack.template.json", "{}")
	writeFile(t, src, "Stack.metadata.json", "{}")
	writeFile(t, src, "tree.json", "{}")
	writeFile(t, src, "asset.1234/Dockerfile", "FROM scratch")
	writeFile(t, src, "asset.5678.template.json", "{}")
	writeFile(t, src, "assembly-Prod/"+manifestFile, "{}")
	writeFile(t, src, "assembly-Prod/Prod-Stack.template.json", "{}")
	require.NoError(t, os.Symlink("/etc/hosts", filepath.Join(src, "Linked.template.json")))

	missing, err := copyAssembly(src, dst)
	require.NoError(t, err)
	require.Equal(t, []string{"a", "b"}, missing)
	var copied []string
	require.NoError(t, filepath.WalkDir(dst, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			rel, _ := filepath.Rel(dst, p)
			copied = append(copied, filepath.ToSlash(rel))
		}
		return err
	}))
	require.ElementsMatch(t, []string{manifestFile, "Stack.template.json", "Stack.metadata.json",
		"asset.5678.template.json", "assembly-Prod/" + manifestFile, "assembly-Prod/Prod-Stack.template.json"}, copied)

	_, err = copyAssembly(t.TempDir(), filepath.Join(t.TempDir(), AssemblyDir))
	require.ErrorIs(t, err, os.ErrNotExist)
}

func TestReadAssemblyFile(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "Stack.template.json", "{}")
	require.NoError(t, os.Mkdir(filepath.Join(dir, "dir.json"), 0o700))
	require.NoError(t, os.Symlink("/etc/hosts", filepath.Join(dir, "outside.json")))

	data, err := readAssemblyFile(dir, "Stack.template.json")
	require.NoError(t, err)
	require.Equal(t, "{}", string(data))
	for _, rel := range []string{"../x.json", "/etc/hosts", "outside.json", "dir.json"} {
		_, err := readAssemblyFile(dir, rel)
		require.Error(t, err, rel)
	}
}

func TestReadRegular(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.Symlink(os.DevNull, filepath.Join(dir, contextFile)))
	_, err := readRegular(filepath.Join(dir, contextFile))
	require.Error(t, err)
	_, err = readRegular(filepath.Join(dir, "missing.json"))
	require.ErrorIs(t, err, os.ErrNotExist)
}
