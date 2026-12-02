package test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func Test_GetCurrentDirName(t *testing.T) {
	tests := []struct {
		name           string
		path           string
		expectedOutput string
	}{
		{
			name:           "path without \"\"",
			path:           filepath.Join("some", "valid", "dir"),
			expectedOutput: "dir",
		},
		{
			name:           "path with \"\"",
			path:           filepath.Join("some", "valid", "dir") + string(os.PathSeparator),
			expectedOutput: "dir",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v := GetCurrentDirName(tt.path)
			require.Equal(t, tt.expectedOutput, v)
		})
	}

}

func Test_ChangeCurrentDir(t *testing.T) {
	origDir, err := os.Getwd()
	require.NoError(t, err)

	tests := []struct {
		name          string
		desiredDir    string
		startDir      string
		expectedError bool
	}{
		{
			name:          "single level up",
			startDir:      filepath.Join("fixtures"),
			desiredDir:    "test",
			expectedError: false,
		},
		{
			name:          "multiple levels up",
			startDir:      filepath.Join("fixtures", "all_auth_users_get_read_access"),
			desiredDir:    "test",
			expectedError: false,
		},
		{
			name:          "repo root fallback",
			startDir:      filepath.Join("fixtures"),
			desiredDir:    "datadog-iac-scanner",
			expectedError: false,
		},
		{
			name:          "nonexistent directory",
			startDir:      filepath.Join("fixtures"),
			desiredDir:    "nonexistent-dir-name-for-test",
			expectedError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Cleanup(func() {
				require.NoError(t, os.Chdir(origDir))
			})
			require.NoError(t, os.Chdir(tt.startDir))

			err := ChangeCurrentDir(tt.desiredDir)
			if tt.expectedError {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			wd, err := os.Getwd()
			require.NoError(t, err)
			if tt.desiredDir == "datadog-iac-scanner" {
				_, statErr := os.Stat(filepath.Join(wd, "go.mod"))
				require.NoError(t, statErr)
			} else {
				require.Equal(t, tt.desiredDir, filepath.Base(wd))
			}
		})
	}
}

func Test_ChangeToRepoRoot(t *testing.T) {
	origDir, err := os.Getwd()
	require.NoError(t, err)
	t.Cleanup(func() {
		require.NoError(t, os.Chdir(origDir))
	})

	require.NoError(t, os.Chdir(filepath.Join("fixtures")))
	require.NoError(t, ChangeToRepoRoot())

	wd, err := os.Getwd()
	require.NoError(t, err)
	_, err = os.Stat(filepath.Join(wd, "go.mod"))
	require.NoError(t, err)
}
