package scan

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/stretchr/testify/require"
)

// The reporting filter drops a file the analyzer's .gitignore matcher ignores,
// walked or not; the chart filter is unchanged.
func TestPrepareBuildsReportFilterFromGitIgnoreMatcher(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "main.tf"), []byte("# x\n"), 0o600))
	hidden := filepath.Join(dir, "elsewhere", "terraform.tfvars")
	client, err := NewClient(context.Background(), &Parameters{
		PreviewLines: 3, Path: []string{dir}, OutputPath: t.TempDir(), RepoPath: dir,
		Platform: []string{"Terraform"}, QueriesPath: []string{dir}, ChangedDefaultQueryPath: true,
	}, nil)
	require.NoError(t, err)
	client.analyzerOverride = func(context.Context) (model.AnalyzedPaths, error) {
		return model.AnalyzedPaths{
			Types:      []string{"terraform"},
			GitIgnored: func(p string) bool { return strings.HasSuffix(filepath.ToSlash(p), ".tfvars") },
		}, nil
	}

	_, _, err = client.prepareAndAnalyzePaths(context.Background())
	require.NoError(t, err)
	require.True(t, client.reportFilter.ExcludesAny(hidden))
	require.False(t, client.reportFilter.ExcludesAny(filepath.Join(dir, "elsewhere", "main.tf")))
	require.False(t, client.chartFilter.ExcludesAny(hidden))
}
