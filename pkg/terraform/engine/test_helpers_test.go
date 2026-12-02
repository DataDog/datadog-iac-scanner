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

type stubQueriesSource struct {
	queries []model.QueryMetadata
}

func (s *stubQueriesSource) GetQueries(_ context.Context, _ *source.QueryInspectorParameters) ([]model.QueryMetadata, error) {
	return s.queries, nil
}

func (s *stubQueriesSource) GetQueryLibrary(_ context.Context, platform string) (source.RegoLibraries, error) {
	if platform == "common" {
		return source.RegoLibraries{LibraryCode: "package generic.common\n", LibraryInputData: "{}"}, nil
	}
	return source.RegoLibraries{LibraryCode: "package generic." + platform + "\n", LibraryInputData: "{}"}, nil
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
}

type testInspector struct {
	*engine.Inspector
	*Orchestrator
	repoPath string
	fsys     vfs.FS
}

func newTestInspector(t *testing.T, opts inspectorOpts) *testInspector {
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
			_ *detector.DetectLine, _ bool, _ time.Duration) (*model.Vulnerability, error) {
			return &model.Vulnerability{}, nil
		}
	}
	if opts.tracker == nil {
		opts.tracker = &tracker.CITracker{}
	}
	if opts.flagEvaluator == nil {
		opts.flagEvaluator = featureflags.NewLocalEvaluator()
	}
	if opts.fsys == nil {
		opts.fsys = vfs.DiskFS{}
	}

	ins, err := engine.NewInspector(
		context.Background(),
		opts.querySource,
		opts.vb,
		opts.tracker,
		opts.queryParameters,
		opts.ruleConfigs,
		opts.repoPath,
		opts.useOldSeverities,
		opts.needsLog,
		opts.numWorkers,
		opts.flagEvaluator,
		opts.fsys,
		opts.useRulesCache,
	)
	require.NoError(t, err)

	orch := NewOrchestrator()
	ins.SetPlatformHook(orch)
	return &testInspector{
		Inspector:    ins,
		Orchestrator: orch,
		repoPath:     opts.repoPath,
		fsys:         opts.fsys,
	}
}

func (ti *testInspector) instantiateLocalModules(
	ctx context.Context,
	files model.FileMetadatas,
	targets *engine.RuleTargets,
	occurrences engine.DocumentOccurrenceIndex,
) ([]model.Document, []*model.FileMetadata, map[string][]extraCallerInfo, map[string]*moduleFileCalls) {
	return ti.Orchestrator.instantiateLocalModules(ctx, files, ti.repoPath, ti.fsys, nil, targets, occurrences)
}
