/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package tfengine

import (
	"context"
	"testing"
	"time"

	"github.com/DataDog/datadog-iac-scanner/internal/tracker"
	"github.com/DataDog/datadog-iac-scanner/pkg/config"
	"github.com/DataDog/datadog-iac-scanner/pkg/detector"
	"github.com/DataDog/datadog-iac-scanner/pkg/engine"
	"github.com/DataDog/datadog-iac-scanner/pkg/engine/source"
	"github.com/DataDog/datadog-iac-scanner/pkg/featureflags"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
	"github.com/stretchr/testify/require"
)

var DefaultVulnerabilityBuilder = engine.DefaultVulnerabilityBuilder

type stubQueriesSource struct {
	queries   []model.QueryMetadata
	libraries map[string]source.RegoLibraries
}

func (s *stubQueriesSource) GetQueries(_ context.Context, _ *source.QueryInspectorParameters) ([]model.QueryMetadata, error) {
	return s.queries, nil
}

func (s *stubQueriesSource) GetQueryLibrary(_ context.Context, platform string) (source.RegoLibraries, error) {
	if lib, ok := s.libraries[platform]; ok {
		return lib, nil
	}
	return source.RegoLibraries{
		LibraryCode:      "package generic." + platform,
		LibraryInputData: "{}",
	}, nil
}

type inspectorOpts struct {
	queries          []model.QueryMetadata
	querySource      source.QueriesSource
	queryParameters  *source.QueryInspectorParameters
	ruleConfigs      map[string]config.IacRuleConfig
	repoPath         string
	useOldSeverities bool
	needsLog         bool
	numWorkers       int
	vb               engine.VulnerabilityBuilder
	tracker          engine.Tracker
	flagEvaluator    featureflags.FlagEvaluator
	fsys             vfs.FS
	useRulesCache    bool
	inventory        engine.InventorySink
	indexOccurrences bool
	ignoreResources  []config.IacResourceEntry
	onlyResources    []config.IacResourceEntry
}

func newTestInspector(t *testing.T, opts inspectorOpts) *engine.Inspector {
	t.Helper()
	ins, _ := newTestInspectorWithHook(t, opts)
	return ins
}

func newTestInspectorWithHook(t *testing.T, opts inspectorOpts) (*engine.Inspector, *Orchestrator) {
	t.Helper()

	if opts.querySource == nil {
		opts.querySource = &stubQueriesSource{queries: opts.queries}
	}
	if opts.queryParameters == nil {
		opts.queryParameters = &source.QueryInspectorParameters{}
	}
	if opts.repoPath == "" {
		opts.repoPath = "."
	}
	if opts.numWorkers == 0 {
		opts.numWorkers = 1
	}
	if opts.vb == nil {
		opts.vb = func(_ context.Context, _ *engine.QueryContext, _ engine.Tracker, _ interface{},
			_ *detector.DetectLine, _ time.Duration) (*model.Vulnerability, error) {
			return &model.Vulnerability{}, nil
		}
	}
	if opts.tracker == nil {
		tr, err := tracker.NewTracker(1)
		require.NoError(t, err)
		opts.tracker = tr
	}
	if opts.fsys == nil {
		opts.fsys = vfs.DiskFS{}
	}

	hook := NewOrchestrator()
	hook.SetResourceSettings(opts.ignoreResources, opts.onlyResources)
	settings := config.IacConfig{
		IgnoreResources: config.IacPlatformResources{Terraform: opts.ignoreResources},
		OnlyResources:   config.IacPlatformResources{Terraform: opts.onlyResources},
		RuleConfigs:     opts.ruleConfigs,
	}
	ins, err := engine.NewInspector(context.Background(), &engine.InspectorOptions{
		QueriesSource:            opts.querySource,
		VulnBuilder:              opts.vb,
		Tracker:                  opts.tracker,
		QueryParams:              opts.queryParameters,
		RuleConfigs:              opts.ruleConfigs,
		RepoPath:                 opts.repoPath,
		NeedsLog:                 opts.needsLog,
		NumWorkers:               opts.numWorkers,
		FlagEvaluator:            opts.flagEvaluator,
		FS:                       opts.fsys,
		UseRulesCache:            opts.useRulesCache,
		PlatformHook:             hook,
		Inventory:                opts.inventory,
		IndexResourceOccurrences: opts.indexOccurrences || settings.HasResourceEntries(),
	})
	require.NoError(t, err)

	return ins, hook
}
