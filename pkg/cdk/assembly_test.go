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
	require.NoError(t, os.Mkdir(dst, 0o700))
	writeFile(t, src, manifestFile, `{"missing":[{"key":"b"},{"key":"a"},{"key":"b"}],"artifacts":{
		"Stack":{"type":"aws:cloudformation:stack","properties":{"templateFile":"Stack.template.json"},
			"additionalMetadataFile":"Stack.metadata.json"},
		"Stack.assets":{"type":"cdk:asset-manifest","properties":{"file":"Stack.assets.json"}},
		"Prod":{"type":"cdk:cloud-assembly","properties":{"directoryName":"assembly-Prod"}},
		"Tree":{"type":"cdk:tree","properties":{"file":"tree.json"}}}}`)
	writeFile(t, src, "Stack.template.json", "{}")
	writeFile(t, src, "Stack.metadata.json", "{}")
	// CDK writes a nested stack's template as a file asset of its parent.
	writeFile(t, src, "Stack.assets.json", `{"files":{
		"1":{"source":{"path":"StackInner.nested.template.json","packaging":"file"}},
		"2":{"source":{"path":"asset.1234","packaging":"zip"}}}}`)
	writeFile(t, src, "StackInner.nested.template.json", "{}")
	writeFile(t, src, "tree.json", "{}")
	writeFile(t, src, "asset.1234/Dockerfile", "FROM scratch")
	writeFile(t, src, "Other.template.json", "{}")
	writeFile(t, src, "assembly-Prod/"+manifestFile,
		`{"artifacts":{"S":{"type":"aws:cloudformation:stack","properties":{"templateFile":"Prod-Stack.template.json"}}}}`)
	writeFile(t, src, "assembly-Prod/Prod-Stack.template.json", "{}")

	missing, err := copyAssembly(openRoot(t, src), openRoot(t, dst))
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
	require.ElementsMatch(t, []string{manifestFile, "Stack.template.json", "Stack.metadata.json", "Stack.assets.json",
		"StackInner.nested.template.json", "assembly-Prod/" + manifestFile, "assembly-Prod/Prod-Stack.template.json"}, copied)

	// Found through a linked plan directory too.
	link := filepath.Join(t.TempDir(), "plans")
	require.NoError(t, os.Symlink(filepath.Dir(dst), link))
	require.ElementsMatch(t, []string{realFile(t, dst, "Stack.template.json"), realFile(t, dst, "StackInner.nested.template.json"),
		realFile(t, dst, "assembly-Prod/Prod-Stack.template.json")}, keys(Templates(link)))

	_, err = copyAssembly(openRoot(t, t.TempDir()), openRoot(t, t.TempDir()))
	require.ErrorIs(t, err, os.ErrNotExist)

	// What the manifest names must be there, in the assembly.
	outside := t.TempDir()
	writeFile(t, outside, manifestFile, `{}`)
	for name, template := range map[string]func(dir string){
		"missing": func(string) {},
		"outside": func(dir string) { require.NoError(t, os.Symlink("/etc/hosts", filepath.Join(dir, "S.template.json"))) },
		"nested outside": func(dir string) {
			writeFile(t, dir, "S.template.json", "{}")
			require.NoError(t, os.Symlink(outside, filepath.Join(dir, "nested")))
		},
	} {
		src := t.TempDir()
		writeFile(t, src, manifestFile, `{"artifacts":{"S":{"type":"aws:cloudformation:stack","properties":{"templateFile":"S.template.json"}},
			"N":{"type":"cdk:cloud-assembly","properties":{"directoryName":"nested"}}}}`)
		template(src)
		_, err := copyAssembly(openRoot(t, src), openRoot(t, t.TempDir()))
		require.ErrorIs(t, err, errIncomplete, name)
	}

	// A name that stays in the assembly through a link of it is still no name in staging.
	src = t.TempDir()
	writeFile(t, src, "a/b/S.template.json", "{}")
	require.NoError(t, os.Symlink(filepath.Join(src, "a", "b"), filepath.Join(src, "link")))
	writeFile(t, src, manifestFile, `{"artifacts":{"S":{"type":"aws:cloudformation:stack","properties":{"templateFile":"link/../../a/b/S.template.json"}}}}`)
	staging := filepath.Join(t.TempDir(), "staging")
	require.NoError(t, os.Mkdir(staging, 0o700))
	_, err = copyAssembly(openRoot(t, src), openRoot(t, staging))
	require.Error(t, err)
	require.NoFileExists(t, filepath.Join(filepath.Dir(staging), "a", "b", "S.template.json"))
}

func openRoot(t *testing.T, dir string) *os.Root {
	t.Helper()
	root, err := os.OpenRoot(dir)
	require.NoError(t, err)
	t.Cleanup(func() { _ = root.Close() })
	return root
}

func realFile(t *testing.T, dir, rel string) string {
	p, err := filepath.EvalSymlinks(filepath.Join(dir, rel))
	require.NoError(t, err)
	return p
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
