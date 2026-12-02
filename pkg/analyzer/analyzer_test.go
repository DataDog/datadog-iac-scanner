/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package analyzer

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/DataDog/datadog-iac-scanner/pkg/model"

	"github.com/DataDog/datadog-iac-scanner/pkg/platforms"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
	"github.com/stretchr/testify/require"
)

func TestAnalyzer_Analyze(t *testing.T) {
	tests := []struct {
		name              string
		paths             []string
		typesFromFlag     []string
		wantTypes         []string
		wantExclude       []string
		wantLOC           int
		wantErr           bool
		gitIgnoreFileName string
		excludeGitIgnore  bool
		MaxFileSize       int
		repoPath          string
	}{
		{
			name:  "analyze_test_dir_single_path",
			paths: []string{filepath.FromSlash("../../test/fixtures/analyzer_test")},
			// The following test is changed by the json gating that only allows terraform plans to be scanned.
			// It will be changed when support for json files for other platforms is added.
			// wantTypes: []string{"ansible", "azureresourcemanager", "cicd", "cloudformation", "crossplane", "googledeploymentmanager", "knative", "kubernetes", "openapi", "pulumi", "serverlessfw", "terraform"},
			wantTypes: []string{"ansible", "cicd", "cloudformation", "crossplane", "googledeploymentmanager", "knative", "kubernetes", "openapi", "pulumi", "serverlessfw", "terraform"},
			wantExclude: []string{
				filepath.FromSlash("../../test/fixtures/analyzer_test/azureResourceManager.json"),
				filepath.FromSlash("../../test/fixtures/analyzer_test/not_openapi.json"),
				filepath.FromSlash("../../test/fixtures/analyzer_test/openAPI.json"),
				filepath.FromSlash("../../test/fixtures/analyzer_test/openAPI_test/openAPI.json"),
				filepath.FromSlash("../../test/fixtures/analyzer_test/pnpm-lock.yaml"),
				filepath.FromSlash("../../test/fixtures/analyzer_test/undetected.yaml"),
			},
			typesFromFlag:     []string{""},
			wantLOC:           680, // Reduced from 819 due to JSON file exclusion
			wantErr:           false,
			gitIgnoreFileName: "",
			excludeGitIgnore:  false,
			MaxFileSize:       -1,
		},
		{
			name:              "analyze_test_helm_single_path",
			paths:             []string{filepath.FromSlash("../../test/fixtures/analyzer_test/helm")},
			wantTypes:         []string{"kubernetes"},
			wantExclude:       []string{},
			typesFromFlag:     []string{""},
			wantLOC:           118,
			wantErr:           false,
			gitIgnoreFileName: "",
			excludeGitIgnore:  false,
			MaxFileSize:       -1,
		},
		{
			name: "analyze_test_multiple_path",
			paths: []string{
				filepath.FromSlash("../../test/fixtures/analyzer_test/terraform.tf"),
			},
			wantTypes:         []string{"terraform"},
			wantExclude:       []string{},
			typesFromFlag:     []string{""},
			wantLOC:           10,
			wantErr:           false,
			gitIgnoreFileName: "",
			excludeGitIgnore:  false,
			MaxFileSize:       -1,
		},
		{
			name: "analyze_test_multi_checks_path",
			paths: []string{
				filepath.FromSlash("../../test/fixtures/analyzer_test/openAPI_test"),
			},
			wantTypes: []string{"openapi"},
			wantExclude: []string{
				filepath.FromSlash("../../test/fixtures/analyzer_test/openAPI_test/openAPI.json"),
			},
			typesFromFlag:     []string{""},
			wantLOC:           39, // Reduced from 107 due to JSON file exclusion (107 - 68 = 39)
			wantErr:           false,
			gitIgnoreFileName: "",
			excludeGitIgnore:  false,
			MaxFileSize:       -1,
		},
		{
			name: "analyze_test_not_openapi",
			paths: []string{
				filepath.FromSlash("../../test/fixtures/analyzer_test/not_openapi.json"),
			},
			wantTypes:         []string{},
			wantExclude:       []string{filepath.FromSlash("../../test/fixtures/analyzer_test/not_openapi.json")},
			typesFromFlag:     []string{""},
			wantLOC:           0,
			wantErr:           false,
			gitIgnoreFileName: "",
			excludeGitIgnore:  false,
			MaxFileSize:       -1,
		},
		{
			name: "analyze_test_error_path",
			paths: []string{
				filepath.FromSlash("../../test/fixtures/analyzer_test/Dockserfile"),
				filepath.FromSlash("../../test/fixtures/analyzer_test/terraform.tf")},
			wantTypes:         []string{},
			wantExclude:       []string{},
			typesFromFlag:     []string{""},
			wantLOC:           0,
			wantErr:           true,
			gitIgnoreFileName: "",
			excludeGitIgnore:  false,
			MaxFileSize:       -1,
		},
		{
			name: "analyze_test_tfplan",
			paths: []string{
				filepath.FromSlash("../../test/fixtures/tfplan"),
			},
			wantTypes:         []string{"terraform"},
			wantExclude:       []string{},
			typesFromFlag:     []string{""},
			wantLOC:           26,
			wantErr:           false,
			gitIgnoreFileName: "",
			excludeGitIgnore:  false,
			MaxFileSize:       -1,
		},
		{
			name: "analyze_test_considering_ignore_file",
			paths: []string{
				filepath.FromSlash("../../test/fixtures/gitignore"),
			},
			wantTypes: []string{"kubernetes"},
			wantExclude: []string{
				filepath.FromSlash("../../test/fixtures/gitignore/positive.dockerfile"),
				filepath.FromSlash("../../test/fixtures/gitignore/secrets.tf"),
			},
			typesFromFlag:     []string{""},
			wantLOC:           13,
			wantErr:           false,
			gitIgnoreFileName: "gitignore",
			excludeGitIgnore:  false,
			MaxFileSize:       -1,
			repoPath:          "../../test/fixtures/gitignore",
		},
		{
			name: "analyze_test_not_considering_ignore_file",
			paths: []string{
				filepath.FromSlash("../../test/fixtures/gitignore"),
			},
			wantTypes:         []string{"dockerfile", "kubernetes", "terraform"},
			wantExclude:       []string{},
			typesFromFlag:     []string{""},
			wantLOC:           42,
			wantErr:           false,
			gitIgnoreFileName: "gitignore",
			excludeGitIgnore:  true,
			MaxFileSize:       -1,
		},
		{
			name: "analyze_test_knative_file",
			paths: []string{
				filepath.FromSlash("../../test/fixtures/analyzer_test/knative.yaml"),
			},
			wantTypes:         []string{"knative", "kubernetes"},
			wantExclude:       []string{},
			typesFromFlag:     []string{""},
			wantLOC:           15,
			wantErr:           false,
			gitIgnoreFileName: "",
			excludeGitIgnore:  false,
			MaxFileSize:       -1,
		},
		{
			name: "analyze_test_servelessfw_file",
			paths: []string{
				filepath.FromSlash("../../test/fixtures/analyzer_test/serverlessfw.yml"),
			},
			wantTypes:         []string{"serverlessfw", "cloudformation"},
			wantExclude:       []string{},
			typesFromFlag:     []string{""},
			wantLOC:           88,
			wantErr:           false,
			gitIgnoreFileName: "",
			excludeGitIgnore:  false,
			MaxFileSize:       -1,
		},
		{
			name: "analyze_test_undetected_yaml",
			paths: []string{
				filepath.FromSlash("../../test/fixtures/analyzer_test/undetected.yaml"),
			},
			wantTypes:         []string{},
			wantExclude:       []string{filepath.FromSlash("../../test/fixtures/analyzer_test/undetected.yaml")},
			typesFromFlag:     []string{""},
			wantLOC:           0,
			wantErr:           false,
			gitIgnoreFileName: "",
			excludeGitIgnore:  false,
			MaxFileSize:       -1,
		},
		{
			name:      "analyze_test_dir_single_path_types_value",
			paths:     []string{filepath.FromSlash("../../test/fixtures/analyzer_test")},
			wantTypes: []string{"ansible", "pulumi"},
			wantExclude: []string{
				filepath.FromSlash("../../test/fixtures/analyzer_test/azureResourceManager.json"),
				filepath.FromSlash("../../test/fixtures/analyzer_test/cloudformation.yaml"),
				filepath.FromSlash("../../test/fixtures/analyzer_test/crossplane.yaml"),
				filepath.FromSlash("../../test/fixtures/analyzer_test/gdm.yaml"),
				filepath.FromSlash("../../test/fixtures/analyzer_test/helm/Chart.yaml"),
				filepath.FromSlash("../../test/fixtures/analyzer_test/helm/templates/service.yaml"),
				filepath.FromSlash("../../test/fixtures/analyzer_test/helm/values.yaml"),
				filepath.FromSlash("../../test/fixtures/analyzer_test/k8s.yaml"),
				filepath.FromSlash("../../test/fixtures/analyzer_test/knative.yaml"),
				filepath.FromSlash("../../test/fixtures/analyzer_test/not_openapi.json"),
				filepath.FromSlash("../../test/fixtures/analyzer_test/openAPI.json"),
				filepath.FromSlash("../../test/fixtures/analyzer_test/openAPI_test/openAPI.json"),
				filepath.FromSlash("../../test/fixtures/analyzer_test/openAPI_test/openAPI.yaml"),
				filepath.FromSlash("../../test/fixtures/analyzer_test/pnpm-lock.yaml"),
				filepath.FromSlash("../../test/fixtures/analyzer_test/undetected.yaml"),
				filepath.FromSlash("../../test/fixtures/analyzer_test/github.yaml"),
			},
			typesFromFlag:     []string{"ansible", "pulumi"},
			wantLOC:           374,
			wantErr:           false,
			gitIgnoreFileName: "",
			excludeGitIgnore:  false,
			MaxFileSize:       -1,
		},
		{
			name:  "analyze_test_ignore_pnpm_lock_yaml_file",
			paths: []string{filepath.FromSlash("../../test/fixtures/analyzer_test")},
			// The following test is changed by the json gating that only allows terraform plans to be scanned.
			// It will be changed when support for json files for other platforms is added.
			// wantTypes: []string{"ansible", "azureresourcemanager", "cicd", "cloudformation", "crossplane", "googledeploymentmanager", "knative", "kubernetes", "openapi", "pulumi", "serverlessfw", "terraform"},
			wantTypes: []string{"ansible", "cicd", "cloudformation", "crossplane", "googledeploymentmanager", "knative", "kubernetes", "openapi", "pulumi", "serverlessfw", "terraform"},
			wantExclude: []string{
				filepath.FromSlash("../../test/fixtures/analyzer_test/azureResourceManager.json"),
				filepath.FromSlash("../../test/fixtures/analyzer_test/not_openapi.json"),
				filepath.FromSlash("../../test/fixtures/analyzer_test/openAPI.json"),
				filepath.FromSlash("../../test/fixtures/analyzer_test/openAPI_test/openAPI.json"),
				filepath.FromSlash("../../test/fixtures/analyzer_test/pnpm-lock.yaml"),
				filepath.FromSlash("../../test/fixtures/analyzer_test/undetected.yaml"),
			},
			typesFromFlag:     []string{""},
			wantLOC:           680, // Reduced from 819 due to JSON file exclusion
			wantErr:           false,
			gitIgnoreFileName: "",
			excludeGitIgnore:  false,
			MaxFileSize:       -1,
		},
		{
			name:              "analyze_test_ansible_host",
			paths:             []string{filepath.FromSlash("../../test/fixtures/analyzer_test/hosts.ini")},
			wantTypes:         []string{"ansible"},
			wantExclude:       []string{},
			typesFromFlag:     []string{""},
			wantLOC:           39,
			wantErr:           false,
			gitIgnoreFileName: "",
			excludeGitIgnore:  false,
			MaxFileSize:       -1,
		},
		{
			name:              "analyze_test_ansible_cfg",
			paths:             []string{filepath.FromSlash("../../test/fixtures/analyzer_test/ansible.cfg")},
			wantTypes:         []string{"ansible"},
			wantExclude:       []string{},
			typesFromFlag:     []string{""},
			wantLOC:           173,
			wantErr:           false,
			gitIgnoreFileName: "",
			excludeGitIgnore:  false,
			MaxFileSize:       -1,
		},
		{
			name:              "analyze_test_ansible_conf",
			paths:             []string{filepath.FromSlash("../../test/fixtures/analyzer_test/ansible.conf")},
			wantTypes:         []string{"ansible"},
			wantExclude:       []string{},
			typesFromFlag:     []string{""},
			wantLOC:           18,
			wantErr:           false,
			gitIgnoreFileName: "",
			excludeGitIgnore:  false,
			MaxFileSize:       -1,
		},
		{
			name:              "analyze_test_cicd_github",
			paths:             []string{filepath.FromSlash("../../test/fixtures/analyzer_test/github.yaml")},
			wantTypes:         []string{"cicd"},
			wantExclude:       []string{},
			typesFromFlag:     []string{""},
			wantLOC:           42,
			wantErr:           false,
			gitIgnoreFileName: "",
			excludeGitIgnore:  false,
			MaxFileSize:       -1,
		},
		{
			name:              "ansible_host",
			paths:             []string{filepath.FromSlash("../../test/fixtures/analyzer_test_ansible_host/ansiblehost.yaml")},
			wantTypes:         []string{"ansible"},
			wantExclude:       []string{},
			typesFromFlag:     []string{""},
			wantLOC:           33,
			wantErr:           false,
			gitIgnoreFileName: "",
			excludeGitIgnore:  false,
			MaxFileSize:       -1,
		},
		{
			name:              "ansible_by_children",
			paths:             []string{filepath.FromSlash("../../test/fixtures/analyzer_test_ansible_host/ansiblehost2.yaml")},
			wantTypes:         []string{"ansible"},
			wantExclude:       []string{},
			typesFromFlag:     []string{""},
			wantLOC:           22,
			wantErr:           false,
			gitIgnoreFileName: "",
			excludeGitIgnore:  false,
			MaxFileSize:       -1,
		},
		{
			name:              "ansible_by_host",
			paths:             []string{filepath.FromSlash("../../test/fixtures/analyzer_test_ansible_host/ansiblehost3.yaml")},
			wantTypes:         []string{"ansible"},
			wantExclude:       []string{},
			typesFromFlag:     []string{""},
			wantLOC:           9,
			wantErr:           false,
			gitIgnoreFileName: "",
			excludeGitIgnore:  false,
			MaxFileSize:       -1,
		},
		{
			name:      "analyze_test_file_size_too_big",
			paths:     []string{filepath.FromSlash("../../test/fixtures/max_file_size")},
			wantTypes: []string{},
			wantExclude: []string{
				filepath.FromSlash("../../test/fixtures/max_file_size/sample.tf"),
			},
			typesFromFlag:     []string{""},
			wantLOC:           0,
			wantErr:           false,
			gitIgnoreFileName: "",
			excludeGitIgnore:  false,
			MaxFileSize:       3,
		},
		{
			name:              "analyze_ansible_by_path",
			paths:             []string{filepath.FromSlash("../../test/fixtures/ansible_project_path")},
			wantTypes:         []string{"ansible"},
			wantExclude:       []string{},
			typesFromFlag:     []string{""},
			wantLOC:           54,
			wantErr:           false,
			gitIgnoreFileName: "",
			excludeGitIgnore:  false,
			MaxFileSize:       -1,
		},
		{
			name:              "analyze_test_bicep",
			paths:             []string{filepath.FromSlash("../../test/fixtures/bicep_test")},
			wantTypes:         []string{"bicep"},
			wantExclude:       []string{},
			typesFromFlag:     []string{""},
			wantLOC:           697,
			wantErr:           false,
			gitIgnoreFileName: "",
			excludeGitIgnore:  false,
			MaxFileSize:       -1,
		},
	}

	ctx := context.Background()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			exc := []string{""}

			repoPath := "../../test/fixtures"
			if tt.repoPath != "" {
				repoPath = tt.repoPath
			}

			analyzer := &Analyzer{
				RepoPath:          repoPath,
				Paths:             tt.paths,
				Types:             tt.typesFromFlag,
				Exc:               exc,
				ExcludeGitIgnore:  tt.excludeGitIgnore,
				GitIgnoreFileName: tt.gitIgnoreFileName,
				MaxFileSize:       tt.MaxFileSize,
			}

			got, err := Analyze(ctx, analyzer)
			if (err != nil) != tt.wantErr {
				t.Errorf("Analyze = %v, wantErr = %v", err, tt.wantErr)
			}
			sort.Strings(tt.wantTypes)
			sort.Strings(tt.wantExclude)
			sort.Strings(got.Types)
			sort.Strings(got.Exc)
			for i := range tt.wantExclude {
				tt.wantExclude[i] = filepath.ToSlash(tt.wantExclude[i])
			}
			for i := range got.Exc {
				got.Exc[i] = filepath.ToSlash(got.Exc[i])
			}
			sort.Strings(tt.wantExclude)
			sort.Strings(got.Exc)

			require.Equal(t, tt.wantTypes, got.Types, "wrong types from analyzer")
			require.Equal(t, tt.wantExclude, got.Exc, "wrong excludes from analyzer")
			require.Equal(t, tt.wantLOC, got.ExpectedLOC, "wrong loc from analyzer")
		})
	}
}

func Test_checkYamlPlatform_emptyFile(t *testing.T) {
	tests := []struct {
		name    string
		content []byte
	}{
		{"comment-only vars file", []byte("---\n# vars file for sshconf\n\n")},
		{"blank document", []byte("---\n")},
		{"completely empty", []byte("")},
	}
	ctx := context.Background()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := checkYamlPlatform(ctx, nil, tt.content, "ansible/roles/sshd/vars/main.yml", nil, nil)
			require.Equal(t, "", got)
		})
	}
}

func TestClassifyFile_SwaggerOpenAPI(t *testing.T) {
	content := []byte("swagger: \"2.0\"\ninfo:\n  title: api\n  version: v1\npaths: {}\n")
	path := filepath.Join(t.TempDir(), "swagger.yaml")
	require.NoError(t, os.WriteFile(path, content, 0o600))

	got := ClassifyFile(context.Background(), nil, path, content, []string{""})

	require.Equal(t, "openapi", got)
}

// GitHub Actions workflows are recognized by the on and jobs keys of their
// root, not by any key ending in "on" (condition:, version:) or a nested on::
// Azure Pipelines files also have jobs, and must not be scanned as workflows.
func TestClassifyFile_CICDNeedsTopLevelOnAndJobs(t *testing.T) {
	for name, tt := range map[string]struct {
		content string
		want    bool
	}{
		"azure pipelines template": {
			content: "jobs:\n  - job: build\n    condition: succeeded()\n  - template: t0.yml\n",
		},
		"azure pipelines template with an unindented sequence": {
			content: "jobs:\n- job: build\n  condition: succeeded()\n- template: t0.yml\n",
		},
		"azure pipelines deployment hooks": {
			content: "jobs:\n  - deployment: deploy\n    strategy:\n      runOnce:\n        deploy:\n" +
				"          steps:\n            - script: echo deploy\n        on:\n          failure:\n" +
				"            steps:\n              - script: echo rollback\n",
		},
		"workflow": {
			content: "name: ci\non: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n",
			want:    true,
		},
		"workflow with double-quoted on": {
			content: "\"on\": [push]\njobs:\n  build:\n    runs-on: ubuntu-latest\n",
			want:    true,
		},
		"workflow with single-quoted on": {
			content: "'on':\n  push:\njobs:\n  build:\n    runs-on: ubuntu-latest\n",
			want:    true,
		},
		"workflow with quoted jobs": {
			content: "on: push\n\"jobs\": {build: {runs-on: ubuntu-latest}}\n",
			want:    true,
		},
		"workflow with padded jobs": {
			content: "on: push\njobs : {build: {runs-on: ubuntu-latest}}\n",
			want:    true,
		},
		"workflow with an indented root": {
			content: "  on: push\n  jobs:\n    build:\n      runs-on: ubuntu-latest\n",
			want:    true,
		},
		"workflow with a BOM": {
			content: "\xef\xbb\xbfon: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n",
			want:    true,
		},
		"workflow that does not parse is left to the parser to report": {
			content: "on: push\njobs:\n\tbuild:\n\t\truns-on: ubuntu-latest\n",
			want:    true,
		},
		"workflow with CRLF line endings": {
			content: "on: push\r\njobs:\r\n  build:\r\n    runs-on: ubuntu-latest\r\n",
			want:    true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "pipeline.yml")
			require.NoError(t, os.WriteFile(path, []byte(tt.content), 0o600))

			got := ClassifyFile(context.Background(), nil, path, []byte(tt.content), []string{""})

			require.Equal(t, tt.want, got == cicd, "classified as %q", got)
		})
	}
}

func TestClassifyFile_DockerCompose(t *testing.T) {
	content := []byte("services:\n  web:\n    image: nginx:latest\n")
	path := filepath.Join(t.TempDir(), "compose.yaml")
	require.NoError(t, os.WriteFile(path, content, 0o600))

	require.Equal(t, dockercompose,
		ClassifyFile(context.Background(), nil, path, content, []string{"DockerCompose"}))
	require.Equal(t, dockercompose,
		ClassifyFile(context.Background(), nil, path, content, []string{""}))
}

func TestClassifyFile_DockerComposeExplicitOverrideFile(t *testing.T) {
	content := []byte(`services:
  web:
    ports:
      - "8080:80"
    environment:
      APP_ENV: production
`)
	path := filepath.Join(t.TempDir(), "prod.yaml")
	require.NoError(t, os.WriteFile(path, content, 0o600))

	require.Equal(t, dockercompose,
		ClassifyFile(context.Background(), nil, path, content, []string{"DockerCompose"}))
	require.Equal(t, "",
		ClassifyFile(context.Background(), nil, path, content, []string{""}))
	require.Equal(t, "",
		ClassifyFile(context.Background(), nil, path, content, platforms.Supported))
	require.Equal(t, "",
		ClassifyFile(context.Background(), nil, path, content, []string{"Terraform", "DockerCompose"}))
}

func TestAnalyze_DockerComposeExcludedWhenNotRequested(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "compose.yaml")
	require.NoError(t, os.WriteFile(path, []byte("services:\n  web:\n    image: nginx:latest\n"), 0o600))

	enabled, err := Analyze(context.Background(), &Analyzer{
		RepoPath:    dir,
		Paths:       []string{path},
		Types:       []string{"DockerCompose"},
		MaxFileSize: -1,
	})
	require.NoError(t, err)
	require.Equal(t, []string{dockercompose}, enabled.Types)
	require.Equal(t, dockercompose, enabled.FilePlatform[filepath.ToSlash(path)])

	disabled, err := Analyze(context.Background(), &Analyzer{
		RepoPath:    dir,
		Paths:       []string{path},
		Types:       []string{"Terraform"},
		MaxFileSize: -1,
	})
	require.NoError(t, err)
	require.Empty(t, disabled.Types)
	require.Contains(t, disabled.Exc, filepath.ToSlash(path))
}

func TestAnalyze_ValidSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target.tf")
	link := filepath.Join(dir, "linked.tf")
	require.NoError(t, os.WriteFile(target, []byte("resource \"aws_s3_bucket\" \"b\" {}\n"), 0o600))
	require.NoError(t, os.Symlink(target, link))

	got, err := Analyze(context.Background(), &Analyzer{
		RepoPath:    dir,
		Paths:       []string{link},
		Types:       []string{""},
		MaxFileSize: -1,
	})

	require.NoError(t, err)
	require.Equal(t, []string{terraform}, got.Types)
	require.Contains(t, got.Inventory, filepath.ToSlash(link))
	require.Empty(t, got.Exc)
}

func TestAnalyze_JSONConfigClassifiesAsTerraform(t *testing.T) {
	dir := t.TempDir()
	tfJSON := filepath.Join(dir, "main.tf.json")
	tofuJSON := filepath.Join(dir, "main.tofu.json")
	plainJSON := filepath.Join(dir, "data.json")
	require.NoError(t, os.WriteFile(tfJSON, []byte(`{"resource":{"aws_s3_bucket":{"b":{"acl":"public-read"}}}}`), 0o600))
	require.NoError(t, os.WriteFile(tofuJSON, []byte(`{"resource":{"aws_s3_bucket":{"c":{"acl":"private"}}}}`), 0o600))
	require.NoError(t, os.WriteFile(plainJSON, []byte(`{"hello":"world"}`), 0o600))

	got, err := Analyze(context.Background(), &Analyzer{
		RepoPath:    dir,
		Paths:       []string{dir},
		Types:       []string{""},
		MaxFileSize: -1,
	})

	require.NoError(t, err)
	require.Equal(t, []string{terraform}, got.Types)
	require.Equal(t, terraform, got.FilePlatform[filepath.ToSlash(tfJSON)])
	require.Equal(t, terraform, got.FilePlatform[filepath.ToSlash(tofuJSON)])
	require.ElementsMatch(t, []string{
		filepath.ToSlash(tfJSON),
		filepath.ToSlash(tofuJSON),
	}, got.Inventory)
	require.NotContains(t, got.Inventory, filepath.ToSlash(plainJSON))
}

func TestAnalyze_TofuClassifiesAsTerraform(t *testing.T) {
	dir := t.TempDir()
	tofu := filepath.Join(dir, "main.tofu")
	require.NoError(t, os.WriteFile(tofu, []byte("resource \"aws_s3_bucket\" \"b\" {}\n"), 0o600))

	got, err := Analyze(context.Background(), &Analyzer{
		RepoPath:    dir,
		Paths:       []string{tofu},
		Types:       []string{""},
		MaxFileSize: -1,
	})

	require.NoError(t, err)
	require.Equal(t, []string{terraform}, got.Types)
	require.Equal(t, terraform, got.FilePlatform[filepath.ToSlash(tofu)])
	require.Equal(t, []string{filepath.ToSlash(tofu)}, got.Inventory)
	require.Empty(t, got.Exc)
}

func TestAnalyze_TofuKeepsTfTwin(t *testing.T) {
	dir := t.TempDir()
	tofu := filepath.Join(dir, "main.tofu")
	twin := filepath.Join(dir, "main.tf")
	require.NoError(t, os.WriteFile(tofu, []byte("resource \"aws_s3_bucket\" \"b\" {}\n"), 0o600))
	require.NoError(t, os.WriteFile(twin, []byte("resource \"aws_s3_bucket\" \"shadowed\" {}\n"), 0o600))
	independent := filepath.Join(dir, "other.tf")
	require.NoError(t, os.WriteFile(independent, []byte("resource \"aws_s3_bucket\" \"c\" {}\n"), 0o600))

	got, err := Analyze(context.Background(), &Analyzer{
		RepoPath:    dir,
		Paths:       []string{dir},
		Types:       []string{""},
		MaxFileSize: -1,
	})

	require.NoError(t, err)
	require.Equal(t, []string{terraform}, got.Types)
	require.ElementsMatch(t, []string{
		filepath.ToSlash(tofu),
		filepath.ToSlash(twin),
		filepath.ToSlash(independent),
	}, got.Inventory)
	require.NotContains(t, got.Exc, filepath.ToSlash(twin))
}

func Test_checkHelm_memoizesEveryWalkedDirectory(t *testing.T) {
	dir := t.TempDir()
	chart := filepath.Join(dir, "mychart")
	templates := filepath.Join(chart, "templates")
	require.NoError(t, os.MkdirAll(templates, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(chart, "Chart.yaml"), []byte("name: x\n"), 0o600))

	cache := &sync.Map{}
	require.True(t, checkHelm(context.Background(), filepath.Join(templates, "service.yaml"), cache))

	// The chart root is reached by walking up from the file, so both it and the
	// directories passed on the way share the answer.
	for _, d := range []string{templates, chart} {
		v, ok := cache.Load(d)
		require.True(t, ok, d)
		require.Equal(t, []string{filepath.ToSlash(chart)}, v.([]string), d)
	}
}

// Only the files Helm itself reads are forced to Kubernetes; other YAML under a
// chart root falls through to content classification.
func Test_checkHelm_onlyHelmChartFiles(t *testing.T) {
	dir := t.TempDir()
	chart := filepath.Join(dir, "k8s")
	sub := filepath.Join(chart, "charts", "sub")
	require.NoError(t, os.MkdirAll(filepath.Join(sub, "ci"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(chart, "Chart.yaml"), []byte("name: x\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(sub, "Chart.yaml"), []byte("name: sub\n"), 0o600))

	ctx := context.Background()
	cache := &sync.Map{}
	for _, rel := range []string{"Chart.yaml", "values.yaml", "values-prod.yaml", "templates/a/b.yaml",
		"crds/crd.yaml", "requirements.yaml", "charts/sub/ci/values.yaml"} {
		require.True(t, checkHelm(ctx, filepath.Join(chart, filepath.FromSlash(rel)), cache), rel)
	}
	for _, rel := range []string{"values/us1.yaml", "lint.yaml", "lint_values.yaml", "ci/test-values.yaml", "deploy.yaml",
		"fabric/permission.yaml", "service.datadog.yaml", "service-catalog/x/service.datadog.yaml"} {
		require.False(t, checkHelm(ctx, filepath.Join(chart, filepath.FromSlash(rel)), cache), rel)
	}
}

func Test_classifyFile_emptyChartValuesIsNotKubernetes(t *testing.T) {
	chart := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(chart, "Chart.yaml"), []byte("name: x\n"), 0o600))
	ctx := context.Background()
	for content, want := range map[string]string{
		"":                            "",
		"\n\n":                        "",
		"# only comments\n---\n# x\n": "",
		"replicaCount: 1\n":           kubernetes,
	} {
		path := filepath.Join(chart, "values.yaml")
		require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
		require.Equal(t, want, classifyFile(ctx, nil, path, []byte(content), nil, nil, nil), "content %q", content)
	}
}

func Test_classifyFile_catalogEntityIsNotKubernetes(t *testing.T) {
	ctx := context.Background()
	tests := []struct {
		name    string
		content string
		want    string
	}{
		{"datadog v3", "apiVersion: v3\nkind: service\nmetadata:\n  name: x\n", ""},
		{"quoted datadog v3", "apiVersion: \"v3\"\nkind: system\n", ""},
		{"backstage", "apiVersion: backstage.io/v1alpha1\nkind: Component\n", ""},
		{"core v1", "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: x\n", kubernetes},
		{"mixed documents", "apiVersion: v3\nkind: service\n---\napiVersion: apps/v1\nkind: Deployment\n", kubernetes},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "entity.yaml")
			require.NoError(t, os.WriteFile(path, []byte(tt.content), 0o600))
			require.Equal(t, tt.want, classifyFile(ctx, nil, path, []byte(tt.content), nil, nil, nil))
		})
	}
}

// A negative answer is memoized for the whole chain too, so a sibling subtree
// stops at the first cached ancestor instead of walking to the root again.
func Test_checkHelm_memoizesNegativeResultForAncestors(t *testing.T) {
	dir := t.TempDir()
	nested := filepath.Join(dir, "a", "b")
	require.NoError(t, os.MkdirAll(nested, 0o755))
	sibling := filepath.Join(dir, "a", "c")
	require.NoError(t, os.MkdirAll(sibling, 0o755))

	cache := &sync.Map{}
	ctx := context.Background()
	require.False(t, checkHelm(ctx, filepath.Join(nested, "svc.yaml"), cache))

	for _, d := range []string{nested, filepath.Join(dir, "a"), dir} {
		v, ok := cache.Load(d)
		require.True(t, ok, d)
		require.Empty(t, v.([]string), d)
	}

	require.False(t, checkHelm(ctx, filepath.Join(sibling, "svc.yaml"), cache))
	v, ok := cache.Load(sibling)
	require.True(t, ok)
	require.Empty(t, v.([]string))
}

// An ignored directory is pruned rather than expanded into its files, so the
// subtree is never walked and only the directory is reported as excluded.
func TestAnalyze_PrunesGitIgnoredDirectory(t *testing.T) {
	dir := t.TempDir()
	body := []byte("resource \"aws_s3_bucket\" \"b\" {}\n")
	require.NoError(t, os.WriteFile(filepath.Join(dir, ".gitignore"), []byte("vendor/\n!vendor/keep.tf\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "main.tf"), body, 0o600))
	vendorDir := filepath.Join(dir, "vendor", "nested")
	require.NoError(t, os.MkdirAll(vendorDir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "vendor", "keep.tf"), body, 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(vendorDir, "deep.tf"), body, 0o600))

	got, err := Analyze(context.Background(), &Analyzer{
		RepoPath:          dir,
		Paths:             []string{dir},
		Types:             []string{""},
		GitIgnoreFileName: ".gitignore",
		MaxFileSize:       -1,
	})

	require.NoError(t, err)
	require.Equal(t, []string{filepath.ToSlash(filepath.Join(dir, "vendor"))}, got.Exc)
	require.Equal(t, []string{filepath.ToSlash(filepath.Join(dir, "main.tf"))}, got.Inventory)
}

// Ignored lists the gitignored files, apart from the files Exc adds for other reasons.
func TestAnalyze_ReportsGitIgnoredFiles(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, ".gitignore"), []byte("terraform.tfvars\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "main.tf"), []byte("resource \"aws_s3_bucket\" \"b\" {}\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "terraform.tfvars"), []byte("acl = \"private\"\n"), 0o600))

	got, err := Analyze(context.Background(), &Analyzer{
		RepoPath:          dir,
		Paths:             []string{dir},
		Types:             []string{""},
		GitIgnoreFileName: ".gitignore",
		MaxFileSize:       -1,
	})

	require.NoError(t, err)
	require.Equal(t, []string{filepath.ToSlash(filepath.Join(dir, "terraform.tfvars"))}, got.Ignored)
}

func TestAnalyze_DoesNotApplyGitIgnoreOutsideRepo(t *testing.T) {
	repo := t.TempDir()
	scanRoot := t.TempDir()
	vendorDir := filepath.Join(scanRoot, "vendor")
	require.NoError(t, os.WriteFile(filepath.Join(repo, ".gitignore"), []byte("vendor/\n"), 0o600))
	require.NoError(t, os.MkdirAll(vendorDir, 0o755))
	externalFile := filepath.Join(vendorDir, "main.tf")
	require.NoError(t, os.WriteFile(externalFile, []byte("resource \"aws_s3_bucket\" \"b\" {}\n"), 0o600))

	got, err := Analyze(context.Background(), &Analyzer{
		RepoPath:          repo,
		Paths:             []string{scanRoot},
		Types:             []string{""},
		GitIgnoreFileName: ".gitignore",
		MaxFileSize:       -1,
	})

	require.NoError(t, err)
	require.Contains(t, got.Inventory, filepath.ToSlash(externalFile))
}

func TestAnalyze_SkipsWalkRootBelowGitIgnoredDirectory(t *testing.T) {
	repo := t.TempDir()
	build := filepath.Join(repo, "build", "nested")
	require.NoError(t, os.MkdirAll(build, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(repo, ".gitignore"), []byte("build/\n"), 0o600))
	nestedFile := filepath.Join(build, "main.tf")
	require.NoError(t, os.WriteFile(nestedFile, []byte("resource \"aws_s3_bucket\" \"b\" {}\n"), 0o600))

	got, err := Analyze(context.Background(), &Analyzer{
		RepoPath:          repo,
		Paths:             []string{build},
		Types:             []string{""},
		GitIgnoreFileName: ".gitignore",
		MaxFileSize:       -1,
	})
	require.NoError(t, err)
	require.Contains(t, got.Exc, filepath.ToSlash(build))
	require.NotContains(t, got.Inventory, filepath.ToSlash(nestedFile))
	require.NotContains(t, got.Types, terraform)
}

func TestAnalyze_ChartRootsFromChartYamlFile(t *testing.T) {
	dir := t.TempDir()
	chartDir := filepath.Join(dir, "mychart")
	require.NoError(t, os.MkdirAll(chartDir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(chartDir, "Chart.yaml"), []byte("name: x\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(chartDir, "values.yaml"), []byte("replicaCount: 1\n"), 0o600))

	got, err := Analyze(context.Background(), &Analyzer{
		RepoPath:    dir,
		Paths:       []string{dir},
		Types:       []string{""},
		MaxFileSize: -1,
	})

	require.NoError(t, err)
	require.Contains(t, got.ChartRoots, filepath.ToSlash(chartDir))
}

func TestAnalyze_ChartRootsWhenScanPathOutsideRepo(t *testing.T) {
	repo := t.TempDir()
	scanRoot := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(scanRoot, ".helmignore"), []byte("patterns\n"), 0o600))
	chartDir := filepath.Join(scanRoot, "mychart")
	require.NoError(t, os.MkdirAll(chartDir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(chartDir, "Chart.yaml"), []byte("name: x\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(chartDir, "values.yaml"), []byte("replicaCount: 1\n"), 0o600))

	got, err := Analyze(context.Background(), &Analyzer{
		RepoPath:    repo,
		Paths:       []string{scanRoot},
		Types:       []string{""},
		MaxFileSize: -1,
	})

	require.NoError(t, err)
	require.Contains(t, got.ChartRoots, filepath.ToSlash(chartDir))
}

func TestAnalyze_ChartRootsIgnoresDanglingChartYamlSymlink(t *testing.T) {
	dir := t.TempDir()
	chartDir := filepath.Join(dir, "mixed")
	require.NoError(t, os.MkdirAll(chartDir, 0o755))
	require.NoError(t, os.Symlink("/nonexistent/Chart.yaml", filepath.Join(chartDir, "Chart.yaml")))
	mainTF := filepath.Join(chartDir, "main.tf")
	require.NoError(t, os.WriteFile(mainTF, []byte(`resource "aws_s3_bucket" "b" { bucket = "x" }`), 0o600))

	got, err := Analyze(context.Background(), &Analyzer{
		RepoPath:    dir,
		Paths:       []string{dir},
		Types:       []string{"terraform"},
		MaxFileSize: -1,
	})
	require.NoError(t, err)
	require.NotContains(t, got.ChartRoots, filepath.ToSlash(chartDir))
	require.Contains(t, got.Inventory, filepath.ToSlash(mainTF))
}

func Test_checkHelm(t *testing.T) {
	helm := filepath.FromSlash("../../test/fixtures/analyzer_test/helm")
	tests := []struct {
		name string
		path string
		want bool
	}{
		{
			name: "template one level below chart root",
			path: filepath.Join(helm, "templates", "service.yaml"),
			want: true,
		},
		{
			name: "template nested several levels below chart root",
			path: filepath.Join(helm, "templates", "sub", "deep", "service.yaml"),
			want: true,
		},
		{
			name: "chart root file",
			path: filepath.Join(helm, "values.yaml"),
			want: true,
		},
		{
			name: "file outside any chart",
			path: filepath.FromSlash("../../test/fixtures/analyzer_test/k8s.yaml"),
			want: false,
		},
	}

	ctx := context.Background()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, checkHelm(ctx, tt.path, nil))
		})
	}
}

func Test_isInsideAnsibleTemplatesDir(t *testing.T) {
	tests := []struct {
		path string
		want bool
	}{
		{"templates", false},
		{"my-templates/foo.yaml", false},
		{"frontend/templates/config.yaml", false},
		{"roles/web/templates/nginx.conf.j2", true},
		{"ansible/roles/kube-scheduler/templates/config.yaml", true},
		{"ansible/templates/main.yaml", true},
	}
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			require.Equal(t, tt.want, isInsideAnsibleTemplatesDir(tt.path))
		})
	}
}

func Test_isCatalogEntity(t *testing.T) {
	tests := map[string]bool{
		"apiVersion: v3\nkind: service":                                           true,
		"apiVersion: backstage.io/v1alpha1\nkind: Component\n---\napiVersion: v3": true,
		"apiVersion: v3\n---\napiVersion: apps/v1\nkind: Deployment":              false,
		"apiVersion: apps/v1\nkind: Deployment\nimage: foo:v3":                    false,
		"kind: service\n  apiVersion: v3":                                         false,
		"":                                                                        false,
	}
	for content, want := range tests {
		require.Equal(t, want, isCatalogEntity([]byte(content)), content)
	}
}

func Test_hasYAMLContent(t *testing.T) {
	tests := map[string]bool{
		"":                         false,
		"# comment\n---\n  \n":     false,
		"---":                      false,
		"# c\nkey: v":              true,
		"\n\n  key: v\n# trailing": true,
	}
	for content, want := range tests {
		require.Equal(t, want, hasYAMLContent([]byte(content)), content)
	}
}

func TestAnalyze_IgnorePathsDirectoryExcludesFilesBelow(t *testing.T) {
	dir := t.TempDir()
	allFiles := []string{"main.tf", "modules/main.tf", "modules/a/main.tf", "modules_other/main.tf", "modules_other.tf"}
	for _, file := range allFiles {
		path := filepath.Join(dir, filepath.FromSlash(file))
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
		require.NoError(t, os.WriteFile(path, []byte("resource \"aws_s3_bucket\" \"b\" {}\n"), 0o600))
	}
	outsideModules := []string{"main.tf", "modules_other/main.tf", "modules_other.tf"}
	outsideNested := []string{"main.tf", "modules/main.tf", "modules_other/main.tf", "modules_other.tf"}
	tests := []struct {
		name    string
		pattern string
		want    []string
	}{
		{"directory", "modules", outsideModules},
		{"directory with separator", "modules/", outsideModules},
		{"dot slash directory", "./modules", outsideModules},
		{"nested directory", "modules/a", outsideNested},
		{"single star", "modules/*", outsideModules},
		{"double star", "modules/**", outsideModules},
		{"exact file", "modules/a/main.tf", outsideNested},
		{"partial prefix", "module", allFiles},
		{"unmatched glob", "missing/*", allFiles},
		{"empty entry", "", allFiles},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pattern := tt.pattern
			if pattern != "" {
				// Keep ./ and trailing separators intact to exercise normalization.
				pattern = dir + string(os.PathSeparator) + filepath.FromSlash(pattern)
			}
			got, err := Analyze(context.Background(), &Analyzer{
				RepoPath:    dir,
				Paths:       []string{dir},
				Types:       []string{""},
				Exc:         []string{pattern},
				MaxFileSize: -1,
			})
			require.NoError(t, err)
			want := make([]string, 0, len(tt.want))
			for _, file := range tt.want {
				want = append(want, filepath.ToSlash(filepath.Join(dir, filepath.FromSlash(file))))
			}
			require.ElementsMatch(t, want, got.Inventory)
		})
	}
}

func TestAnalyze_KustomizeRoots(t *testing.T) {
	dir := t.TempDir()
	for p, c := range map[string]string{
		"a/kustomization.yaml":        "resources: []\n",
		"b/Kustomization":             "resources: []\n",
		"c/kustomization.yml":         "resources: []\n",
		"ignored/kustomization.yaml":  "resources: []\n",
		"excluded/kustomization.yaml": "resources: []\n",
		".gitignore":                  "ignored/\n",
	} {
		full := filepath.Join(dir, p)
		require.NoError(t, os.MkdirAll(filepath.Dir(full), 0o755))
		require.NoError(t, os.WriteFile(full, []byte(c), 0o600))
	}
	require.NoError(t, os.MkdirAll(filepath.Join(dir, ".git"), 0o755))
	analyze := func(collect bool) []string {
		got, err := Analyze(context.Background(), &Analyzer{
			RepoPath: dir, Paths: []string{dir}, Types: []string{""}, MaxFileSize: -1,
			GitIgnoreFileName: ".gitignore", Exc: []string{filepath.Join(dir, "excluded")},
			CollectKustomizeRoots: collect,
		})
		require.NoError(t, err)
		return got.KustomizeRoots
	}
	require.ElementsMatch(t, []string{
		filepath.ToSlash(filepath.Join(dir, "a")), filepath.ToSlash(filepath.Join(dir, "b")),
		filepath.ToSlash(filepath.Join(dir, "c")),
	}, analyze(true))
	require.Empty(t, analyze(false))
	// only-paths selects the files to scan, not the roots to render: a root
	// outside it still decides what a selected source looks like. Ignore and
	// exclude paths still apply.
	require.NoError(t, os.WriteFile(filepath.Join(dir, "a", "deploy.yaml"), []byte("kind: Pod\n"), 0o600))
	onlyA, err := Analyze(context.Background(), &Analyzer{
		RepoPath: dir, Paths: []string{dir}, Types: []string{""}, MaxFileSize: -1,
		GitIgnoreFileName: ".gitignore", Exc: []string{filepath.Join(dir, "excluded")},
		Only: []string{filepath.Join(dir, "a", "deploy.yaml")}, CollectKustomizeRoots: true,
	})
	require.NoError(t, err)
	require.ElementsMatch(t, analyze(true), onlyA.KustomizeRoots)
	// A single-file target under a git-ignored directory is out of scan
	// scope, so its directory is not a Kustomize root either; a target that
	// is not ignored still is.
	analyzeOne := func(path string) []string {
		got, err := Analyze(context.Background(), &Analyzer{
			RepoPath: dir, Paths: []string{path}, Types: []string{""}, MaxFileSize: -1,
			GitIgnoreFileName: ".gitignore", CollectKustomizeRoots: true,
		})
		require.NoError(t, err)
		return got.KustomizeRoots
	}
	// A single source file is scanned as its sibling kustomization renders it,
	// unless that kustomization is itself out of scope.
	require.NoError(t, os.WriteFile(filepath.Join(dir, "ignored", "deploy.yaml"), []byte("kind: Pod\n"), 0o600))
	require.Equal(t, []string{filepath.ToSlash(filepath.Join(dir, "a"))}, analyzeOne(filepath.Join(dir, "a", "deploy.yaml")))
	// Kustomize loads a listed resource whatever its name: no extension either.
	require.NoError(t, os.WriteFile(filepath.Join(dir, "a", "deployment"), []byte("kind: Pod\n"), 0o600))
	require.Equal(t, []string{filepath.ToSlash(filepath.Join(dir, "a"))}, analyzeOne(filepath.Join(dir, "a", "deployment")))
	require.Empty(t, analyzeOne(filepath.Join(dir, "ignored", "deploy.yaml")))
	require.Empty(t, analyzeOne(filepath.Join(dir, "ignored", "kustomization.yaml")))
	require.Equal(t, []string{filepath.ToSlash(filepath.Join(dir, "a"))},
		analyzeOne(filepath.Join(dir, "a", "kustomization.yaml")))
}

func TestAnalyze_DeployedBaseCandidates(t *testing.T) {
	dir := t.TempDir()
	for p, c := range map[string]string{
		"argo.yaml":            "apiVersion: argoproj.io/v1alpha1\nkind: Application\n",
		"flux.yaml":            "apiVersion: kustomize.toolkit.fluxcd.io/v1\nkind: Kustomization\n",
		"source.yaml":          "apiVersion: source.toolkit.fluxcd.io/v1\nkind: GitRepository\n",
		"plain.yaml":           "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: x\n",
		"a/kustomization.yaml": "resources: []\n",
	} {
		full := filepath.Join(dir, p)
		require.NoError(t, os.MkdirAll(filepath.Dir(full), 0o755))
		require.NoError(t, os.WriteFile(full, []byte(c), 0o600))
	}
	analyze := func(collect bool) []string {
		got, err := Analyze(context.Background(), &Analyzer{
			RepoPath: dir, Paths: []string{dir}, Types: []string{""}, MaxFileSize: -1,
			CollectKustomizeRoots: collect,
		})
		require.NoError(t, err)
		return got.DeployedBaseCandidates
	}
	require.Equal(t, []string{
		filepath.ToSlash(filepath.Join(dir, "argo.yaml")),
		filepath.ToSlash(filepath.Join(dir, "flux.yaml")),
		filepath.ToSlash(filepath.Join(dir, "source.yaml")),
	}, analyze(true), "only files naming Argo CD or Flux objects, sorted")
	require.Empty(t, analyze(false), "nothing is collected unless Kustomize roots are")
}

// TestAnalyze_DeployedBaseCandidatesIgnoreOnlyPaths: only-paths selects the
// files a scan reports, not the declarations that decide which bases are
// deployed as-is; excluded and oversized files are still left out.
func TestAnalyze_DeployedBaseCandidatesIgnoreOnlyPaths(t *testing.T) {
	dir := t.TempDir()
	const app = "apiVersion: argoproj.io/v1alpha1\nkind: Application\n"
	for p, c := range map[string]string{
		"base/kustomization.yaml": "resources: []\n",
		"argo/app.yaml":           app,
		"excluded/app.yaml":       app,
		"big/app.yaml":            app + "# " + strings.Repeat("x", 2<<20) + "\n",
		"argo/notes.txt":          app,
		"argo/extensionless":      app,
		"argo/escaped.json":       `{"apiVersion":"argoproj.io\/v1alpha1","kind":"Application"}`,
		"argo/unicode.json":       `{"apiVersion":"argoproj.io\u002fv1alpha1","kind":"Application"}`,
		"argo/other.json":         `{"name":"package","version":"1.0.0"}`,
		"argo/broken.json":        `{"apiVersion": "argoproj.io/v1alpha1", `,
		"argo/plain.yaml":         "apiVersion: v1\nkind: ConfigMap\n",
	} {
		full := filepath.Join(dir, p)
		require.NoError(t, os.MkdirAll(filepath.Dir(full), 0o755))
		require.NoError(t, os.WriteFile(full, []byte(c), 0o600))
	}
	analyze := func(collect bool) []string {
		got, err := Analyze(context.Background(), &Analyzer{
			RepoPath: dir, Paths: []string{dir}, Types: []string{""}, MaxFileSize: 1,
			CollectKustomizeRoots: collect,
			Only:                  []string{filepath.Join(dir, "base")},
			Exc:                   []string{filepath.Join(dir, "excluded")},
		})
		require.NoError(t, err)
		return got.DeployedBaseCandidates
	}
	require.Equal(t, []string{
		filepath.ToSlash(filepath.Join(dir, "argo", "app.yaml")),
		filepath.ToSlash(filepath.Join(dir, "argo", "broken.json")),
		filepath.ToSlash(filepath.Join(dir, "argo", "escaped.json")),
		filepath.ToSlash(filepath.Join(dir, "argo", "unicode.json")),
	}, analyze(true), "JSON escapes are resolved before looking for the markers")
	require.Empty(t, analyze(false))
}

// TestAnalyze_DeployedBaseCandidatesStayInTheRepository: a declaration
// candidate that is a symlink to a file outside the repository is not read.
func TestAnalyze_DeployedBaseCandidatesStayInTheRepository(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks")
	}
	dir, outside := t.TempDir(), t.TempDir()
	const app = "apiVersion: argoproj.io/v1alpha1\nkind: Application\n"
	require.NoError(t, os.WriteFile(filepath.Join(outside, "secret.yaml"), []byte(app), 0o600))
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "argo"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "argo", "app.yaml"), []byte(app), 0o600))
	require.NoError(t, os.Symlink(filepath.Join(outside, "secret.yaml"), filepath.Join(dir, "argo", "linked.yaml")))
	require.NoError(t, os.Symlink(filepath.Join(dir, "argo", "app.yaml"), filepath.Join(dir, "argo", "inside.yaml")))
	got, err := Analyze(context.Background(), &Analyzer{
		RepoPath: dir, Paths: []string{dir}, Types: []string{""}, MaxFileSize: 1, CollectKustomizeRoots: true,
	})
	require.NoError(t, err)
	require.NotContains(t, got.DeployedBaseCandidates, filepath.ToSlash(filepath.Join(dir, "argo", "linked.yaml")))
	require.Contains(t, got.DeployedBaseCandidates, filepath.ToSlash(filepath.Join(dir, "argo", "app.yaml")))

	// Without a repository path, the scan's path is the repository.
	got, err = Analyze(context.Background(), &Analyzer{
		Paths: []string{dir}, Types: []string{""}, MaxFileSize: 1, CollectKustomizeRoots: true,
	})
	require.NoError(t, err)
	require.Contains(t, got.DeployedBaseCandidates, filepath.ToSlash(filepath.Join(dir, "argo", "app.yaml")))
	require.NotContains(t, got.DeployedBaseCandidates, filepath.ToSlash(filepath.Join(dir, "argo", "linked.yaml")))
}

// TestAnalyze_DeployedBaseCandidatesSkipAFIFO: a FIFO named like a
// declaration is not opened, which would block.
func TestAnalyze_DeployedBaseCandidatesSkipAFIFO(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("FIFOs")
	}
	dir := t.TempDir()
	fifo := filepath.Join(dir, "app.yaml")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	root, err := os.OpenRoot(dir)
	require.NoError(t, err)
	defer func() { _ = root.Close() }()
	done := make(chan bool, 1)
	go func() {
		_, ok := readDeclaration(root, dir, fifo, 1<<20)
		done <- ok
	}()
	select {
	case ok := <-done:
		require.False(t, ok)
	case <-time.After(5 * time.Second):
		t.Fatal("reading a FIFO blocked")
	}
}

func TestAnalyze_DockerfileVariants(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"dockerfile":            "FROM alpine:3.20\n",
		"app.DOCKERFILE":        "FROM scratch\nCOPY bin /bin\n",
		"Dockerfile.prod":       "FROM scratch\nCOPY app /app\n",
		"DOCKERFILE.dev":        "ARG BASE=alpine:3.20\nFROM ${BASE}\n",
		"Dockerfile.debian":     "FROM debian:bookworm\n",
		"valid.debian":          "FROM debian:bookworm\n",
		"Dockerfile.txt":        "README notes: pull FROM registry and RUN build\n",
		"decoy.debian":          "just notes\n",
		"decoy.ubi8":            "just notes\n",
		"Dockerfile.yaml":       "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n",
		"Dockerfile.tf":         "resource \"aws_s3_bucket\" \"b\" {}\n",
		"upper/Dockerfile.YAML": "FROM alpine\n",
	}
	for name, content := range files {
		full := filepath.Join(dir, filepath.FromSlash(name))
		require.NoError(t, os.MkdirAll(filepath.Dir(full), 0o755))
		require.NoError(t, os.WriteFile(full, []byte(content), 0o600))
	}

	got, err := Analyze(context.Background(), &Analyzer{
		RepoPath:    dir,
		Paths:       []string{dir},
		Types:       []string{""},
		MaxFileSize: -1,
	})
	require.NoError(t, err)

	join := func(name string) string { return filepath.ToSlash(filepath.Join(dir, name)) }

	require.ElementsMatch(t, []string{"dockerfile", "kubernetes", "terraform"}, got.Types)
	require.ElementsMatch(t, []string{
		join("dockerfile"),
		join("app.DOCKERFILE"),
		join("Dockerfile.prod"),
		join("DOCKERFILE.dev"),
		join("Dockerfile.debian"),
		join("valid.debian"),
		join("Dockerfile.yaml"),
		join("Dockerfile.tf"),
	}, got.Inventory)
	require.ElementsMatch(t, []string{
		join("Dockerfile.txt"),
		join("decoy.debian"),
		join("decoy.ubi8"),
	}, got.Exc)

	for _, name := range []string{"dockerfile", "app.DOCKERFILE", "Dockerfile.prod", "DOCKERFILE.dev", "Dockerfile.debian", "valid.debian"} {
		require.Equal(t, "dockerfile", got.FilePlatform[join(name)], name)
	}
	require.Equal(t, "kubernetes", got.FilePlatform[join("Dockerfile.yaml")])
	require.Equal(t, "terraform", got.FilePlatform[join("Dockerfile.tf")])
	require.NotContains(t, got.FilePlatform, join("upper/Dockerfile.YAML"))
	require.Contains(t, got.ContentCache, join("Dockerfile.prod"))
	require.NotContains(t, got.ContentCache, join("Dockerfile.txt"))

	// Filtering to Terraform drops content-checked Dockerfile candidates cleanly.
	tfOnly, err := Analyze(context.Background(), &Analyzer{
		RepoPath:    dir,
		Paths:       []string{dir},
		Types:       []string{"terraform"},
		MaxFileSize: -1,
	})
	require.NoError(t, err)
	require.Equal(t, []string{"terraform"}, tfOnly.Types)
	require.NotContains(t, tfOnly.Inventory, join("Dockerfile.prod"))
	require.Contains(t, tfOnly.Inventory, join("Dockerfile.tf"))

	// In-memory classification uses the supplied FS and applies the same content check.
	mem := vfs.NewMemFS(map[string][]byte{
		"Dockerfile.prod": []byte("FROM scratch\nCOPY app /app\n"),
		"Dockerfile.txt":  []byte("not a dockerfile\n"),
		"app.debian":      []byte("FROM debian:bookworm\n"),
	})
	ctx := context.Background()
	require.Equal(t, "dockerfile", ClassifyFile(ctx, mem, "Dockerfile.prod", nil, platforms.Supported))
	require.Equal(t, "", ClassifyFile(ctx, mem, "Dockerfile.txt", nil, platforms.Supported))
	require.Equal(t, "dockerfile", ClassifyFile(ctx, mem, "app.debian", nil, platforms.Supported))
}

func TestClassifyFile_CIEntrypoints(t *testing.T) {
	for _, path := range []string{".gitlab-ci.yml", "ci/.gitlab-ci.yaml", ".github/workflows/ci.yml", "azure-pipelines.yml", "ci/azure-pipelines.yaml"} {
		for _, content := range []string{
			"build: {script: echo ok}\n",
			".template: {image: alpine}\n",
			"version: {script: echo version}\nupdates: {script: echo updates}\n",
			"apiVersion: {script: echo api}\nkind: {script: echo kind}\n",
			"build: [\n", "scalar\n", "# empty\n",
		} {
			t.Run(path+"/"+content, func(t *testing.T) {
				for _, enabled := range [][]string{nil, {""}, {"CICD"}} {
					require.Equal(t, "cicd", ClassifyFile(context.Background(), vfs.NewMemFS(map[string][]byte{path: []byte(content)}), path, []byte(content), enabled))
				}
				require.Empty(t, ClassifyFile(context.Background(), vfs.NewMemFS(map[string][]byte{path: []byte(content)}), path, []byte(content), []string{"Terraform"}))
			})
		}
	}
	for _, path := range []string{"pipeline.yml", "custom.gitlab-ci.yml", ".gitlab/ci/build.yml", ".gitlab-ci.YML", "custom.azure-pipelines.yml", "azure-pipelines.YML"} {
		require.Empty(t, ClassifyFile(context.Background(), vfs.NewMemFS(map[string][]byte{path: []byte("build: {script: echo ok}\n")}), path, []byte("build: {script: echo ok}\n"), nil))
	}
	path := filepath.Join(".github", "workflows", ".gitlab-ci.yml")
	content := []byte("on: push\njobs: {build: {runs-on: ubuntu-latest}}\n")
	require.Equal(t, "cicd", ClassifyFile(context.Background(), vfs.NewMemFS(map[string][]byte{path: content}), path, content, nil))
}

func TestClassifyFile_AzureGitHubPathBoundary(t *testing.T) {
	for _, tc := range []struct {
		path  string
		azure string
	}{
		{".github/azure-pipelines.yml", ""},
		{"ci/.github/tools/azure-pipelines.yaml", ""},
		{".github/workflows/sub/azure-pipelines.yml", ""},
		{".github/workflows/azure-pipelines.yml", "cicd"},
		{".github-extra/azure-pipelines.yml", "cicd"},
		{"prefix.github/azure-pipelines.yaml", "cicd"},
		{"ci/azure-pipelines.yml", "cicd"},
	} {
		for _, content := range []string{
			"trigger: [main]\npool: {vmImage: ubuntu-latest}\njobs: [{job: build, container: 'node:latest', steps: [{script: echo ok}]}]\n",
			"on: push\njobs: {build: {steps: [{run: echo ok}]}}\n",
		} {
			data := []byte(content)
			want := tc.azure
			if strings.HasPrefix(content, "on:") {
				want = "cicd"
			}
			fs := vfs.NewMemFS(map[string][]byte{tc.path: data})
			require.Equal(t, want, ClassifyFile(t.Context(), fs, tc.path, data, nil), tc.path)
			require.Empty(t, ClassifyFile(t.Context(), fs, tc.path, data, []string{"Terraform"}), tc.path)
		}
	}
}

func TestClassifyFile_ActionNameDoesNotOverrideContent(t *testing.T) {
	for _, tc := range []struct{ path, content, want string }{
		{"k8s/action.yaml", "apiVersion: v1\nkind: Pod\nmetadata: {name: app}\nspec: {containers: []}\n", "kubernetes"},
		{"roles/web/tasks/action.yml", "- name: deploy\n  debug: {msg: hello}\n", "ansible"},
		{"action.yml", "runs: {using: composite, steps: [{run: echo ok, shell: bash}]}\n", "cicd"},
		{"tools/action.yaml", "runs: {using: node24, main: index.js}\n", "cicd"},
		{"action.yaml", "scalar\n", ""},
	} {
		t.Run(tc.path, func(t *testing.T) {
			content := []byte(tc.content)
			fsys := vfs.NewMemFS(map[string][]byte{tc.path: content})
			for _, enabled := range [][]string{nil, {"Kubernetes", "Ansible", "CICD"}, {"Kubernetes", "Ansible"}} {
				want := tc.want
				if len(enabled) == 2 && want == "cicd" {
					want = ""
				}
				require.Equal(t, want, ClassifyFile(t.Context(), fsys, tc.path, content, enabled))
			}
		})
	}
}

func TestAnalyze_TerragruntUnitsNeedTheFlag(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		path := filepath.Join(dir, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
		require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
		return filepath.ToSlash(path)
	}
	unit := write("live/terragrunt.hcl", "terraform {\n  source = \"../m\"\n}\n")
	nested := write("live/prod/terragrunt.hcl", "terraform {\n  source = \"../../m\"\n}\n")
	main := write("m/main.tf", "resource \"a\" \"b\" {}\n")
	others := []string{
		write("live/root.hcl", "locals {}\n"),
		write("live/Terragrunt.hcl", "locals {}\n"),
		write("live/terragrunt.hcl.bak", "locals {}\n"),
		write("live/packer.pkr.hcl", "source \"x\" \"y\" {}\n"),
	}

	run := func(terragrunt bool) model.AnalyzedPaths {
		got, err := Analyze(context.Background(), &Analyzer{
			RepoPath:    dir,
			Paths:       []string{dir},
			Types:       []string{""},
			MaxFileSize: -1,
			Terragrunt:  terragrunt,
		})
		require.NoError(t, err)
		return got
	}

	off := run(false)
	require.Equal(t, []string{main}, off.Inventory)
	require.NotContains(t, off.FilePlatform, unit)
	require.Equal(t, []string{terraform}, off.Types)

	on := run(true)
	require.ElementsMatch(t, []string{main, unit, nested}, on.Inventory)
	require.Equal(t, terraform, on.FilePlatform[unit])
	require.Equal(t, terraform, on.FilePlatform[nested])
	for _, other := range others {
		require.NotContains(t, on.Inventory, other)
	}
	// The flag only adds units: the same walk, one more file counted as scanned.
	require.Equal(t, off.TotalFiles, on.TotalFiles)
	require.Greater(t, on.ExpectedLOC, off.ExpectedLOC)
}

func TestAnalyze_TerragruntUnitNeedsTerraformPlatform(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "terragrunt.hcl")
	require.NoError(t, os.WriteFile(path, []byte("terraform {}\n"), 0o600))

	got, err := Analyze(context.Background(), &Analyzer{
		RepoPath:    dir,
		Paths:       []string{dir},
		Types:       []string{"Kubernetes"},
		MaxFileSize: -1,
		Terragrunt:  true,
	})
	require.NoError(t, err)
	require.Empty(t, got.Types)
	require.NotContains(t, got.FilePlatform, filepath.ToSlash(path))
}

// GitIgnored answers for any path of the repository, walked or not, and is
// absent when .gitignore is not applied.
func TestAnalyze_GitIgnoredCoversUnwalkedPaths(t *testing.T) {
	repo := t.TempDir()
	scanDir := filepath.Join(repo, "live", "prod")
	require.NoError(t, os.MkdirAll(scanDir, 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(repo, "modules", "bucket"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(repo, ".gitignore"), []byte("terraform.tfvars\nsecrets/\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(scanDir, "main.tf"), []byte("resource \"aws_s3_bucket\" \"b\" {}\n"), 0o600))
	analyze := func(exclude bool) model.AnalyzedPaths {
		got, err := Analyze(context.Background(), &Analyzer{
			RepoPath:          repo,
			Paths:             []string{scanDir},
			Types:             []string{""},
			GitIgnoreFileName: ".gitignore",
			ExcludeGitIgnore:  exclude,
			MaxFileSize:       -1,
		})
		require.NoError(t, err)
		return got
	}

	got := analyze(false)
	require.NotNil(t, got.GitIgnored)
	require.Empty(t, got.Ignored)
	require.True(t, got.GitIgnored(filepath.Join(repo, "modules", "bucket", "terraform.tfvars")))
	require.True(t, got.GitIgnored(filepath.Join(repo, "secrets", "deep", "a.tf")))
	require.False(t, got.GitIgnored(filepath.Join(repo, "modules", "bucket", "main.tf")))
	require.False(t, got.GitIgnored(filepath.Join(filepath.Dir(repo), "terraform.tfvars")))

	require.Nil(t, analyze(true).GitIgnored)
}
