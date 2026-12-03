/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package runner

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/internal/storage"
	"github.com/DataDog/datadog-iac-scanner/internal/tracker"
	"github.com/DataDog/datadog-iac-scanner/pkg/engine"
	"github.com/DataDog/datadog-iac-scanner/pkg/engine/provider"
	"github.com/DataDog/datadog-iac-scanner/pkg/engine/source"
	"github.com/DataDog/datadog-iac-scanner/pkg/featureflags"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser"
	jsonParser "github.com/DataDog/datadog-iac-scanner/pkg/parser/json"
	terraformParser "github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform"
	tfparser "github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform"
	yamlParser "github.com/DataDog/datadog-iac-scanner/pkg/parser/yaml/default"
	"github.com/DataDog/datadog-iac-scanner/pkg/resolver"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
	"github.com/stretchr/testify/require"
)

// emptyQuerySource serves no queries and returns a minimal common library stub.
type emptyQuerySource struct{}

func (e *emptyQuerySource) GetQueries(_ context.Context, _ *source.QueryInspectorParameters) ([]model.QueryMetadata, error) {
	return nil, nil
}

func (e *emptyQuerySource) GetQueryLibrary(_ context.Context, _ string) (source.RegoLibraries, error) {
	return source.RegoLibraries{LibraryCode: "package generic.common\n", LibraryInputData: "{}"}, nil
}

// TestStartScan checks StartScan returns nil on an uncancelled ctx when rules are served by the backend.
func TestStartScan(t *testing.T) {
	services, store, err := createTestServices([]string{""})
	require.NoError(t, err)
	require.NoError(t, StartScan(context.Background(), "console", services))
	require.NotEmpty(t, &store)
}

// A config or platform filter can leave no service. That is an empty scan, which
// must not fail as if the services used mixed source providers.
func TestPrepareAndScanWithoutServices(t *testing.T) {
	require.NoError(t, PrepareAndScan(context.Background(), "server", 5, nil))
}

func TestHasTerraformServiceAndReleasePrepareState(t *testing.T) {
	tfServices, _, err := createTestServices([]string{"terraform"})
	require.NoError(t, err)
	require.True(t, hasTerraformService(tfServices))

	jsonServices, _, err := createTestServices([]string{"json"})
	require.NoError(t, err)
	require.False(t, hasTerraformService(jsonServices))

	cache := tfparser.NewHCLCache(0)
	_, diags := cache.ParseConfig([]byte(`resource "aws_s3_bucket" "b" {}`), "/repo/main.tf")
	require.False(t, diags.HasErrors())
	require.Equal(t, 1, cache.Len())

	releasePrepareState(tfServices, cache)
	require.Equal(t, 0, cache.Len())

	// Closed cache must not retain entries parsed after releasePrepareState.
	_, diags = cache.ParseConfig([]byte(`resource "aws_s3_bucket" "c" {}`), "/repo/other.tf")
	require.False(t, diags.HasErrors())
	require.Equal(t, 0, cache.Len())
}

func createTestServices(types []string) (serviceSlice, *storage.MemoryStorage, error) {
	ctx := context.Background()
	filesSource, err := provider.NewFileSystemSourceProvider(ctx, []string{filepath.FromSlash("../../test")}, []string{}, []string{})
	if err != nil {
		return nil, nil, err
	}

	t, err := tracker.NewTracker(1)
	if err != nil {
		return nil, nil, err
	}
	querySource := &emptyQuerySource{}

	inspector, err := engine.NewInspector(context.Background(), &engine.InspectorOptions{
		QueriesSource: querySource,
		VulnBuilder:   engine.DefaultVulnerabilityBuilder,
		Tracker:       t,
		QueryParams:   &source.QueryInspectorParameters{},
		RepoPath:      ".",
		NeedsLog:      true,
		NumWorkers:    1,
		FlagEvaluator: featureflags.NewLocalEvaluator(),
		FS:            vfs.DiskFS{},
	})
	if err != nil {
		return nil, nil, err
	}

	combinedParser, err := parser.NewBuilder(ctx).
		Add(&jsonParser.Parser{}).
		Add(&yamlParser.Parser{}).
		Add(terraformParser.NewDefault()).
		Build(types)
	if err != nil {
		return nil, nil, err
	}

	combinedResolver, err := resolver.NewBuilder().
		Build(ctx)
	if err != nil {
		return nil, nil, err
	}

	store := storage.NewMemoryStorage()

	services := make([]*Service, 0, len(combinedParser))
	for _, p := range combinedParser {
		services = append(services, &Service{
			SourceProvider: filesSource,
			Storage:        store,
			Parser:         p,
			Inspector:      inspector,
			Tracker:        t,
			Resolver:       combinedResolver,
			MaxFileSize:    100,
		})
	}
	return services, store, nil
}
