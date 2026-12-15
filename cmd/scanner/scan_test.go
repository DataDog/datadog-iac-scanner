package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/config"
	iacplatforms "github.com/DataDog/datadog-iac-scanner/pkg/platforms"
	"github.com/DataDog/datadog-iac-scanner/pkg/scan"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	cli "github.com/urfave/cli/v3"
)

func TestGetRepositoryCommitInfoWithRefStorage(t *testing.T) {
	repoDir := filepath.Join(t.TempDir(), "repo")
	initCommand := exec.Command("git", "init", "--ref-format=reftable", "--initial-branch=main", repoDir)
	if output, err := initCommand.CombinedOutput(); err != nil {
		t.Skipf("Git does not support reftable: %s", strings.TrimSpace(string(output)))
	}

	runTestGit(t, repoDir, "config", "user.name", "Test User")
	runTestGit(t, repoDir, "config", "user.email", "test@example.com")
	runTestGit(t, repoDir, "config", "commit.gpgsign", "false")
	runTestGit(t, repoDir, "remote", "add", "origin", "https://example.com/repository.git")
	require.NoError(t, os.WriteFile(filepath.Join(repoDir, "main.tf"), []byte("resource \"test\" \"example\" {}\n"), 0o600))
	runTestGit(t, repoDir, "add", "main.tf")
	runTestGit(t, repoDir, "commit", "-m", "initial commit")
	wantSHA := runTestGit(t, repoDir, "rev-parse", "HEAD")
	runTestGit(t, repoDir, "update-ref", "refs/remotes/origin/main", "HEAD")
	runTestGit(t, repoDir, "update-ref", "refs/remotes/origin/second", "HEAD")
	runTestGit(t, repoDir, "symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/main")
	runTestGit(t, repoDir, "checkout", "--detach", "HEAD")
	for _, name := range []string{
		"GIT_DIR",
		"GIT_WORK_TREE",
		"GIT_COMMON_DIR",
		"GIT_INDEX_FILE",
		"GIT_OBJECT_DIRECTORY",
		"GIT_ALTERNATE_OBJECT_DIRECTORIES",
		"GIT_NAMESPACE",
	} {
		t.Setenv(name, filepath.Join(t.TempDir(), "override"))
	}

	info, gotRepoDir, err := getRepositoryCommitInfo([]string{filepath.Join(repoDir, "main.tf")})

	require.NoError(t, err)
	resolvedRepoDir, err := filepath.EvalSymlinks(repoDir)
	require.NoError(t, err)
	assert.Equal(t, resolvedRepoDir, gotRepoDir)
	assert.Equal(t, "https://example.com/repository.git", info.RepositoryUrl)
	assert.Equal(t, wantSHA, info.CommitSHA)
	assert.Equal(t, "origin/main", info.Branch)
}

func TestTrimGitOutputTerminator(t *testing.T) {
	assert.Equal(t, "/tmp/repo ", trimGitOutputTerminator("/tmp/repo \n"))
	assert.Equal(t, "/tmp/repo ", trimGitOutputTerminator("/tmp/repo \r\n"))
	assert.Equal(t, " value ", trimGitOutputTerminator(" value "))
}

func TestFirstRemoteBranch(t *testing.T) {
	refs := "origin\x00refs/remotes/origin/main\r\norigin/main\x00\r\norigin/second\x00"
	assert.Equal(t, "origin/main", firstRemoteBranch(refs))
	assert.Empty(t, firstRemoteBranch("origin\x00refs/remotes/origin/main"))
}

func runTestGit(t *testing.T, repoDir string, args ...string) string {
	t.Helper()
	cmdArgs := append([]string{"-C", repoDir}, args...)
	output, err := exec.Command("git", cmdArgs...).CombinedOutput()
	require.NoError(t, err, strings.TrimSpace(string(output)))
	return strings.TrimSpace(string(output))
}

func TestApplyPlatformFilters(t *testing.T) {
	all := []string{"Ansible", "CICD", "CloudFormation", "Dockerfile", "Kubernetes", "Terraform"}

	tests := []struct {
		name            string
		cliPlatforms    []string
		onlyPlatforms   []string
		ignorePlatforms []string
		want            []string
	}{
		{
			name:         "no filters returns cli platforms unchanged",
			cliPlatforms: all,
			want:         all,
		},
		{
			name:          "only-platforms restricts to subset",
			cliPlatforms:  all,
			onlyPlatforms: []string{"Terraform", "Kubernetes"},
			want:          []string{"Terraform", "Kubernetes"},
		},
		{
			name:            "ignore-platforms removes entries",
			cliPlatforms:    all,
			ignorePlatforms: []string{"Dockerfile"},
			want:            []string{"Ansible", "CICD", "CloudFormation", "Kubernetes", "Terraform"},
		},
		{
			name:          "case-insensitive only-platforms",
			cliPlatforms:  all,
			onlyPlatforms: []string{"terraform"},
			want:          []string{"Terraform"},
		},
		{
			name:            "case-insensitive ignore-platforms",
			cliPlatforms:    all,
			ignorePlatforms: []string{"kubernetes"},
			want:            []string{"Ansible", "CICD", "CloudFormation", "Dockerfile", "Terraform"},
		},
		{
			name:            "only and ignore combined",
			cliPlatforms:    all,
			onlyPlatforms:   []string{"Terraform", "Kubernetes", "Dockerfile"},
			ignorePlatforms: []string{"Dockerfile"},
			want:            []string{"Kubernetes", "Terraform"},
		},
		{
			name:          "only-platforms not in cli list returns empty",
			cliPlatforms:  []string{"Terraform"},
			onlyPlatforms: []string{"Kubernetes"},
			want:          []string{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := scan.ApplyPlatformFilters(tt.cliPlatforms, tt.onlyPlatforms, tt.ignorePlatforms)
			assert.ElementsMatch(t, tt.want, got)
		})
	}
}

func TestSelectPlatformsDockerCompose(t *testing.T) {
	assert.Equal(t, []string{"DockerCompose"}, selectPlatforms([]string{"dockercompose"}))
	assert.Contains(t, iacplatforms.Supported, "DockerCompose")
}

func TestTerraformPlanFlag(t *testing.T) {
	tests := []struct {
		name     string
		flagSet  bool
		expected bool
	}{
		{
			name:     "flag is present in command definition",
			flagSet:  false,
			expected: false,
		},
		{
			name:     "flag defaults to false",
			flagSet:  false,
			expected: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Verify flag exists in scanAction command
			var foundFlag *cli.BoolFlag
			for _, flag := range scanAction.Flags {
				if boolFlag, ok := flag.(*cli.BoolFlag); ok && boolFlag.Name == "x-terraform-plan" {
					foundFlag = boolFlag
					break
				}
			}

			assert.NotNil(t, foundFlag, "x-terraform-plan flag should be defined")
			assert.True(t, foundFlag.Hidden, "x-terraform-plan flag should be hidden")
			assert.Equal(t, false, foundFlag.Value, "x-terraform-plan flag should default to false")
			assert.Contains(t, foundFlag.Usage, "experimental", "flag usage should indicate experimental status")
		})
	}
}

func TestTerraformModuleFlagsUseAuthoritativeMode(t *testing.T) {
	names := make(map[string]bool)
	for _, flag := range scanAction.Flags {
		switch typed := flag.(type) {
		case *cli.StringFlag:
			names[typed.Name] = true
		case *cli.StringSliceFlag:
			names[typed.Name] = true
		case *cli.IntFlag:
			names[typed.Name] = true
		case *cli.Int64Flag:
			names[typed.Name] = true
		case *cli.DurationFlag:
			names[typed.Name] = true
		case *cli.BoolFlag:
			names[typed.Name] = true
		}
	}

	require.True(t, names["terraform-modules"])
	require.True(t, names["terraform-modules-manifest"])
	require.True(t, names["module-resolution-timeout"])
	require.True(t, names["module-cache-dir"])
	require.True(t, names["module-cache-max-bytes"])
	require.True(t, names["module-allowed-hosts"])
	require.False(t, names["x-remote-modules"])
}

func TestTerraformModulesFlagDefaultsToOn(t *testing.T) {
	for _, flag := range scanAction.Flags {
		if typed, ok := flag.(*cli.StringFlag); ok && typed.Name == "terraform-modules" {
			assert.Equal(t, string(scan.TerraformModulesOn), typed.Value)
			return
		}
	}
	t.Fatal("terraform-modules flag should be defined")
}

func TestValidateQueriesPaths(t *testing.T) {
	tmp := t.TempDir()

	validDir := filepath.Join(tmp, "queries")
	require.NoError(t, os.Mkdir(validDir, 0o755))

	missingPath := filepath.Join(tmp, "missing")

	filePath := filepath.Join(tmp, "queries.rego")
	require.NoError(t, os.WriteFile(filePath, []byte("package test"), 0o644))

	tests := []struct {
		name    string
		paths   []string
		wantErr string
	}{
		{
			name:  "valid dir",
			paths: []string{validDir},
		},
		{
			name:    "non-existent path",
			paths:   []string{missingPath},
			wantErr: "invalid queries path",
		},
		{
			name:    "path is a file",
			paths:   []string{filePath},
			wantErr: "is not a directory",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := validateQueriesPaths(tt.paths)

			if tt.wantErr != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.wantErr)
				return
			}

			require.NoError(t, err)
			require.Len(t, got, len(tt.paths))
			assert.True(t, filepath.IsAbs(got[0]))
		})
	}
}

func TestCreateOutputDirs(t *testing.T) {
	root := t.TempDir()
	// A file where a directory is needed: nothing can be created under it.
	blocker := filepath.Join(root, "blocker")
	require.NoError(t, os.WriteFile(blocker, nil, 0o600))

	out := filepath.Join(root, "out")
	payload := filepath.Join(root, "payload", "payload.json")
	require.NoError(t, createOutputDirs(out, payload))
	require.DirExists(t, out)
	require.DirExists(t, filepath.Dir(payload))

	require.Error(t, createOutputDirs(out, filepath.Join(blocker, "sub", "payload.json")),
		"a payload directory that cannot be created stops the scan")
}

func TestGetRepoDir(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "repo")
	require.NoError(t, os.MkdirAll(filepath.Join(repo, "plans", "prod"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(repo, "plan.json"), []byte("{}"), 0o600))
	require.NoError(t, os.MkdirAll(filepath.Join(root, "elsewhere"), 0o755))
	require.NoError(t, os.Symlink(filepath.Join(root, "elsewhere"), filepath.Join(repo, "escape")))

	for _, dir := range []string{"plans", "plans/prod/", "./plans/../plans", filepath.Join(repo, "plans")} {
		got, err := getRepoDir(repo, dir)
		require.NoError(t, err, dir)
		assert.Equal(t, filepath.Join(repo, filepath.Clean(strings.TrimPrefix(dir, repo+string(filepath.Separator)))), got, dir)
	}
	got, err := getRepoDir(repo, "")
	require.NoError(t, err)
	assert.Empty(t, got)

	for name, dir := range map[string]string{
		"dot-dot":          "../elsewhere",
		"absolute outside": filepath.Join(root, "elsewhere"),
		"symlink outside":  "escape",
		"missing":          "nope",
		"file":             "plan.json",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := getRepoDir(repo, dir)
			require.Error(t, err)
		})
	}
}

func TestXTerragruntFlag(t *testing.T) {
	var found *cli.BoolFlag
	for _, flag := range scanAction.Flags {
		if boolFlag, ok := flag.(*cli.BoolFlag); ok && boolFlag.Name == "x-terragrunt" {
			found = boolFlag
		}
	}
	require.NotNil(t, found, "x-terragrunt flag should be defined")
	assert.True(t, found.Hidden)
	assert.False(t, found.Value)
	assert.Equal(t, "(experimental) scan Terragrunt units", found.Usage)
}

func TestResolveIgnoredResourcePaths(t *testing.T) {
	repoDir := t.TempDir()
	resolved, err := resolveResourceEntryPaths(repoDir, []config.IacResourceEntry{
		{ResourceID: "aws_s3_bucket.a"},
		{ResourceID: "aws_s3_bucket.b", Paths: []string{"infra/prod/**", "./envs"}},
	})
	require.NoError(t, err)
	assert.Equal(t, []config.IacResourceEntry{
		{ResourceID: "aws_s3_bucket.a"},
		{ResourceID: "aws_s3_bucket.b", Paths: []string{filepath.Join(repoDir, "infra/prod/**"), filepath.Join(repoDir, "envs")}},
	}, resolved)

	_, err = resolveResourceEntryPaths(repoDir, []config.IacResourceEntry{{ResourceID: "a.b", Paths: []string{"../outside"}}})
	require.Error(t, err)

	resolved, err = resolveResourceEntryPaths(repoDir, nil)
	require.NoError(t, err)
	assert.Nil(t, resolved)
}

func TestResolveConfigResourcePaths(t *testing.T) {
	repoDir := t.TempDir()
	entry := func(paths ...string) []config.IacResourceEntry {
		return []config.IacResourceEntry{{ResourceID: "a.b", Paths: paths}}
	}
	cfg := &config.IacConfig{
		IgnoreResources: config.IacPlatformResources{Terraform: entry("ignore")},
		OnlyResources:   config.IacPlatformResources{Terraform: entry("only")},
		RuleConfigs:     map[string]config.IacRuleConfig{"r": {IgnoreResources: entry("rule-ignore"), OnlyResources: entry("rule-only")}},
	}
	require.NoError(t, resolveConfigResourcePaths(repoDir, cfg))
	assert.Equal(t, entry(filepath.Join(repoDir, "ignore")), cfg.IgnoreResources.Terraform)
	assert.Equal(t, entry(filepath.Join(repoDir, "only")), cfg.OnlyResources.Terraform)
	assert.Equal(t, entry(filepath.Join(repoDir, "rule-ignore")), cfg.RuleConfigs["r"].IgnoreResources)
	assert.Equal(t, entry(filepath.Join(repoDir, "rule-only")), cfg.RuleConfigs["r"].OnlyResources)

	err := resolveConfigResourcePaths(repoDir, &config.IacConfig{RuleConfigs: map[string]config.IacRuleConfig{"r": {OnlyResources: entry("../x")}}})
	require.ErrorContains(t, err, `invalid only-resources path in rule-config "r"`)
}
