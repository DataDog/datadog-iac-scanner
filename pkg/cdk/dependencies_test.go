/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2026 Datadog, Inc.
 */
package cdk

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/DataDog/datadog-iac-scanner/pkg/evaluate"
	"github.com/stretchr/testify/require"
)

func TestCheckRequirements(t *testing.T) {
	for _, tc := range []struct {
		name, file string
		ok         bool
	}{
		{"packages", "aws-cdk-lib==2.150.0\nconstructs>=10.0.0,<11  # pinned\nboto3[crt]~=1.34 ; python_version >= \"3.9\"\n", true},
		{"include", "-r base.txt\n", true},
		{"another index", "--index-url https://example.invalid/simple\nconstructs\n", false},
		{"editable", "-e .\n", false},
		{"path", "./vendor/lib\n", false},
		{"url", "https://example.invalid/lib.whl\n", false},
		{"direct reference", "lib @ git+https://example.invalid/lib.git\n", false},
		{"builds sources", "--no-binary :all:\nconstructs\n", false},
		{"include outside", "-r ../../outside.txt\n", false},
		{"local archive", "evil-1.0.tar.gz\n", false},
		{"version archive", "x==1.tar.gz\n", false},
		{"version path", "x==/pkg\n", false},
		{"other separator", "x(1.whl\n", false},
		// pip-compile --generate-hashes: one requirement can carry hundreds of hashes.
		{"many hashes", "constructs==10.0.0 \\\n" + strings.Repeat("    --hash=sha256:"+strings.Repeat("a", 64)+" \\\n", 200) + "\n", true},
		{"includes itself", "-r requirements.txt\nconstructs\n", true},
		{"second option on an option line", "--pre --no-binary :all:\nconstructs\n", false},
		{"second option on an include line", "-r base.txt --no-binary :all:\n", false},
		{"flag with a value", "--pre --no-binary\n", false},
		{"extra index", "--extra-index-url=https://example.invalid/simple\nconstructs\n", false},
		// pip downloads it, even when the repository holds a file of that path.
		{"include by URL", "-r https://example.invalid/base.txt\n", false},
		{"include by absolute path", "-c /etc/hosts\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeFile(t, root, "app/requirements.txt", tc.file)
			writeFile(t, root, "app/base.txt", "constructs\n")
			if runtime.GOOS != "windows" {
				// A decoy at the path the URL collapses to.
				writeFile(t, root, "app/https:/example.invalid/base.txt", "constructs\n")
			}
			err := checkRequirements(root, filepath.Join(root, "app", requirements), map[string]bool{})
			if tc.ok {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
			}
		})
	}
}

func TestCheckNpmrc(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, npmrcFile)
	require.NoError(t, checkNpmrc(file))
	writeFile(t, dir, npmrcFile, "# settings\nregistry=https://registry.npmjs.org/\n@acme:registry=https://registry.npmjs.org/\nsave-exact=true\n")
	require.NoError(t, checkNpmrc(file))
	for _, line := range []string{"git=./run.sh", "script-shell=./run.sh", "//registry.npmjs.org/:_authToken=${TOKEN}",
		"@acme:registry=https://npm.example.com/"} {
		writeFile(t, dir, npmrcFile, line+"\n")
		require.Error(t, checkNpmrc(file), line)
	}
}

func TestCheckNpmSources(t *testing.T) {
	for name, tc := range map[string]struct {
		files map[string]string
		ok    bool
	}{
		"registry lockfile": {map[string]string{"package-lock.json": `{"packages":{"node_modules/a":{"resolved":"https://registry.npmjs.org/a/-/a-1.0.0.tgz"},"node_modules/w":{"resolved":"packages/w","link":true}}}`}, true},
		"tarball elsewhere": {map[string]string{"package-lock.json": `{"packages":{"node_modules/a":{"resolved":"https://example.com/a.tgz"}}}`}, false},
		"registry specs":    {map[string]string{"package.json": `{"dependencies":{"a":"^1.0.0","b":"npm:@x/b@2","c":"file:../c"}}`}, true},
		"url spec":          {map[string]string{"package.json": `{"dependencies":{"a":"https://example.com/a.tgz"}}`}, false},
		"url override":      {map[string]string{"package.json": `{"overrides":{"a":{"b":"https://example.com/b.tgz"}}}`}, false},
		// Which one npm reads depends on its version: both are checked.
		"both lockfiles": {map[string]string{"npm-shrinkwrap.json": `{}`,
			"package-lock.json": `{"packages":{"node_modules/a":{"resolved":"https://example.com/a.tgz"}}}`}, false},
	} {
		dir := t.TempDir()
		for rel, data := range tc.files {
			writeFile(t, dir, rel, data)
		}
		_, _, err := checkNpmSources(dir)
		require.Equal(t, tc.ok, err == nil, name)
	}
}

func TestCheckWorkspaces(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("apps are evaluated on Linux")
	}
	if _, err := exec.LookPath("npm"); err != nil {
		t.Skip("npm lists the workspaces")
	}
	for name, tc := range map[string]struct {
		patterns string
		ok       bool
	}{
		"github dependency": {`["packages/*"]`, false},
		"excluded":          {`["packages/*","!packages/w"]`, true},
		// A later pattern brings back what an earlier one excluded.
		"included again": {`["packages/*","!packages/w","packages/w"]`, false},
		// npm installs the root alone.
		"none selected": {`["apps/*"]`, true},
	} {
		dir := t.TempDir()
		writeFile(t, dir, packageFile, `{"name":"root","workspaces":`+tc.patterns+`}`)
		writeFile(t, dir, "packages/w/package.json", `{"name":"w","devDependencies":{"a":"user/repo"}}`)
		// npm applies no override of a workspace.
		writeFile(t, dir, "packages/v/package.json", `{"name":"v","overrides":{"b":"https://example.com/b.tgz"}}`)
		locked, workspaces, err := checkNpmSources(dir)
		require.NoError(t, err)
		require.False(t, locked)
		require.True(t, workspaces)
		scratch := t.TempDir()
		config, err := npmConfig(scratch, dir)
		require.NoError(t, err)
		failed := (&Dependencies{Timeout: time.Minute}).checkWorkspaces(context.Background(), scratch, dir, config)
		if tc.ok {
			require.Nil(t, failed, name)
		} else {
			require.NotNil(t, failed, name)
			require.Equal(t, evaluate.ReasonUnsupportedDependencies, failed.Reason, name)
		}
	}
}

func TestInstallNode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("npm is a shell script")
	}
	bin := t.TempDir()
	writeFile(t, bin, "npm", "#!/bin/sh\nmkdir node_modules && echo \"$@\" > node_modules/args\n")
	require.NoError(t, os.Chmod(filepath.Join(bin, "npm"), 0o700))
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	root := t.TempDir()
	for _, f := range []string{"package.json", "package-lock.json"} {
		writeFile(t, root, f, "{}")
	}
	writeFile(t, root, "infra/a/cdk.json", `{"app":"npx ts-node bin/a.ts"}`)
	writeFile(t, root, "infra/b/cdk.json", `{"app":"npx ts-node bin/b.ts"}`)
	writeFile(t, root, "vendored/package.json", "{}")
	writeFile(t, root, "vendored/node_modules/aws-cdk-lib/package.json", "{}")
	writeFile(t, root, "vendored/cdk.json", `{"app":"node app.js"}`)

	d := &Dependencies{}
	for _, project := range []string{"infra/a", "infra/b", "vendored"} {
		require.Nil(t, d.Install(context.Background(), evaluate.Request{Root: root, Project: project}))
	}
	// One install for the workspace, from its lockfile, with no script.
	args, err := os.ReadFile(filepath.Join(root, nodeModules, "args"))
	require.NoError(t, err)
	require.Contains(t, string(args), "ci --ignore-scripts")

	// An app of its own below an unrelated npm project installs on its own;
	// a workspace of it installs from its lockfile.
	writeFile(t, root, "tools/package.json", "{}")
	writeFile(t, root, "tools/cdk.json", `{"app":"node app.js"}`)
	writeFile(t, root, "ws/package.json", "{}")
	writeFile(t, root, "ws/cdk.json", `{"app":"node app.js"}`)
	writeFile(t, root, "package-lock.json", `{"packages":{"":{},"ws":{}}}`)
	dir, ok := nodeRoot(root, filepath.Join(root, "tools"))
	require.True(t, ok)
	require.Equal(t, filepath.Join(root, "tools"), dir)
	dir, ok = nodeRoot(root, filepath.Join(root, "ws"))
	require.True(t, ok)
	require.Equal(t, root, dir)

	// A repository whose .npmrc runs code is refused.
	require.NoError(t, os.RemoveAll(filepath.Join(root, nodeModules)))
	writeFile(t, root, npmrcFile, "git=./run.sh\n")
	got := (&Dependencies{}).Install(context.Background(), evaluate.Request{Root: root, Project: "infra/a"})
	require.NotNil(t, got)
	require.Equal(t, evaluate.ReasonUnsupportedDependencies, got.Reason)
}
