package scan

import (
	"context"
	"fmt"
	"io/ioutil"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/engine/provider"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/stretchr/testify/require"
)

func Test_GetQueryPath(t *testing.T) {
	tests := []struct {
		name       string
		scanParams Parameters
		want       int
	}{
		{
			name: "multiple queries path",
			scanParams: Parameters{
				QueriesPath: []string{
					filepath.Join("..", "..", "assets", "queries", "terraform", "aws"),
					filepath.Join("..", "..", "assets", "queries", "terraform", "azure"),
				},
				ChangedDefaultQueryPath: true,
			},
			want: 2,
		},
		{
			name: "single query path",
			scanParams: Parameters{
				QueriesPath: []string{
					filepath.Join("..", "..", "assets", "queries", "terraform", "aws"),
				},
				ChangedDefaultQueryPath: true,
			},
			want: 1,
		},
		{
			name: "default query path",
			scanParams: Parameters{
				QueriesPath: []string{filepath.Join("..", "..", "assets", "queries")},
			},
			want: 1,
		},
	}

	ctx := context.Background()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := Client{
				ScanParams: &tt.scanParams,
			}

			client.GetQueryPath(ctx)

			if got := client.ScanParams.QueriesPath; !reflect.DeepEqual(len(got), tt.want) {
				t.Errorf("GetQueryPath() = %v, want %v", len(got), tt.want)
			}
		})
	}
}

func Test_LogLoadingQueriesType(t *testing.T) {
	tests := []struct {
		name           string
		types          []string
		expectedOutput string
	}{
		{
			name:           "empty types",
			types:          []string{},
			expectedOutput: "",
		},
		{
			name:           "type terraform",
			types:          []string{"terraform"},
			expectedOutput: "",
		},
		{
			name:           "multiple types",
			types:          []string{"terraform", "cloudformation"},
			expectedOutput: "",
		},
	}

	ctx := context.Background()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rescueStdout := os.Stdout
			r, w, _ := os.Pipe()
			os.Stdout = w

			logLoadingQueriesType(ctx, tt.types)

			w.Close()
			out, _ := ioutil.ReadAll(r)
			os.Stdout = rescueStdout

			require.Equal(t, tt.expectedOutput, string(out))

		})
	}

}

func Test_CombinePaths(t *testing.T) {
	tests := []struct {
		name           string
		regular        provider.ExtractedPath
		expectedOutput provider.ExtractedPath
	}{
		{
			name: "one regular ExtractedPath",
			regular: provider.ExtractedPath{
				Path: []string{"kics/assets/queries/terraform/alicloud/action_trail_logging_all_regions_disabled"},
				ExtractionMap: map[string]model.ExtractedPathObject{
					"": {
						Path:      "./assets/queries/terraform/alicloud/action_trail_logging_all_regions_disabled",
						LocalPath: true,
					},
				},
			},
			expectedOutput: provider.ExtractedPath{
				Path: []string{"kics/assets/queries/terraform/alicloud/action_trail_logging_all_regions_disabled"},
				ExtractionMap: map[string]model.ExtractedPathObject{
					"": {
						Path:      "./assets/queries/terraform/alicloud/action_trail_logging_all_regions_disabled",
						LocalPath: true,
					},
				},
			},
		},
		{
			name: "multiple regular ExtractedPath",
			regular: provider.ExtractedPath{
				Path: []string{
					"/home/miguel/cx/kics/assets/queries/terraform/alicloud/action_trail_logging_all_regions_disabled",
					"/home/miguel/cx/kics/assets/queries/terraform/alicloud/actiontrail_trail_oss_bucket_is_publicly_accessible",
				},
				ExtractionMap: map[string]model.ExtractedPathObject{
					"/tmp/kics-extract-872644142": {
						Path:      "github.com/DataDog/datadog-iac-scanner/pkg/model.ExtractedPathObject",
						LocalPath: true,
					},
					"/tmp/kics-extract-539696053": {
						Path:      "github.com/DataDog/datadog-iac-scanner/pkg/model.ExtractedPathObject",
						LocalPath: true,
					},
				},
			},
			expectedOutput: provider.ExtractedPath{
				Path: []string{
					"/home/miguel/cx/kics/assets/queries/terraform/alicloud/action_trail_logging_all_regions_disabled",
					"/home/miguel/cx/kics/assets/queries/terraform/alicloud/actiontrail_trail_oss_bucket_is_publicly_accessible",
				},
				ExtractionMap: map[string]model.ExtractedPathObject{
					"/tmp/kics-extract-872644142": {
						Path:      "github.com/DataDog/datadog-iac-scanner/pkg/model.ExtractedPathObject",
						LocalPath: true,
					},
					"/tmp/kics-extract-539696053": {
						Path:      "github.com/DataDog/datadog-iac-scanner/pkg/model.ExtractedPathObject",
						LocalPath: true,
					},
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			extPath := provider.ExtractedPath{
				Path:          []string{},
				ExtractionMap: make(map[string]model.ExtractedPathObject),
			}
			v := combinePaths(tt.regular, extPath, extPath)

			require.Equal(t, tt.expectedOutput, v)
		})
	}
}

func Test_GetLibraryPath(t *testing.T) {
	tmpLibDir := t.TempDir()

	tests := []struct {
		name           string
		scanParameters Parameters
		expectedError  bool
	}{
		{
			name: "default without flag",
			scanParameters: Parameters{
				LibrariesPath:               "./assets/libraries",
				ChangedDefaultLibrariesPath: false,
			},
			expectedError: false,
		},
		{
			name: "default with flag",
			scanParameters: Parameters{
				LibrariesPath:               tmpLibDir,
				ChangedDefaultLibrariesPath: true,
			},
			expectedError: false,
		},
	}

	ctx := context.Background()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := &Client{}

			c.ScanParams = &tt.scanParameters
			_, v := c.getLibraryPath(ctx)

			if tt.expectedError {
				require.Error(t, v)
			} else {
				require.NoError(t, v)
			}

		})
	}
}

func Test_PreparePaths(t *testing.T) {
	tmpLibDir := t.TempDir()

	tests := []struct {
		name            string
		scanParameters  Parameters
		expectedError   bool
		queriesQuantity int
	}{
		{
			name: "default without flag",
			scanParameters: Parameters{
				LibrariesPath:               "./assets/libraries",
				ChangedDefaultLibrariesPath: false,
				QueriesPath: []string{
					filepath.Join("..", "..", "assets", "queries", "terraform", "aws"),
					filepath.Join("..", "..", "assets", "queries", "terraform", "azure"),
				},
				ChangedDefaultQueryPath: true,
			},
			expectedError:   false,
			queriesQuantity: 2,
		},
		{
			name: "default with flag",
			scanParameters: Parameters{
				LibrariesPath:               tmpLibDir,
				ChangedDefaultLibrariesPath: true,
				QueriesPath: []string{
					filepath.Join("..", "..", "assets", "queries", "terraform", "aws"),
					filepath.Join("..", "..", "assets", "queries", "terraform", "azure"),
				},
				ChangedDefaultQueryPath: true,
			},
			queriesQuantity: 2,
			expectedError:   false,
		},
	}

	ctx := context.Background()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := &Client{}
			c.ScanParams = &tt.scanParameters
			_, _, v := c.preparePaths(ctx)

			require.Equal(t, tt.queriesQuantity, len(c.ScanParams.QueriesPath))
			if tt.expectedError {
				require.Error(t, v)
			} else {
				require.NoError(t, v)
			}

		})
	}
}

func TestBuildDefaultParsers(t *testing.T) {
	ctx := context.Background()

	expectedBase := []string{
		"*defaultYaml.Parser",
		"*dockercompose.Parser",
		"*terraform.Parser",
		"*bicep.Parser",
		"*cicd.Parser",
		"*docker.Parser",
		"*grpc.Parser",
		"*buildah.Parser",
		"*ansibleconfig.Parser",
		"*hosts.Parser",
	}

	withoutJSON, err := BuildDefaultParsers(ctx, &ParserOptions{
		IncludeJSON:    false,
		Types:          []string{""},
		CloudProviders: []string{""},
	})
	require.NoError(t, err)
	gotWithoutJSON := make([]string, len(withoutJSON))
	for i, p := range withoutJSON {
		gotWithoutJSON[i] = fmt.Sprintf("%T", p.Parsers)
	}
	require.Equal(t, expectedBase, gotWithoutJSON)

	withJSON, err := BuildDefaultParsers(ctx, &ParserOptions{
		IncludeJSON:    true,
		Types:          []string{""},
		CloudProviders: []string{""},
	})
	require.NoError(t, err)
	gotWithJSON := make([]string, len(withJSON))
	for i, p := range withJSON {
		gotWithJSON[i] = fmt.Sprintf("%T", p.Parsers)
	}
	require.Equal(t, append(expectedBase, "*json.Parser"), gotWithJSON)
}
