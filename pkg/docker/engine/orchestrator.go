/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package dockerengine

import (
	"context"

	"github.com/DataDog/datadog-iac-scanner/pkg/engine"
	"github.com/DataDog/datadog-iac-scanner/pkg/logger"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
)

// Orchestrator implements engine.PlatformHook for Dockerfile, streaming one
// ScopedUnit per Dockerfile so Peak RSS stays bounded by a single file.
type Orchestrator struct{}

// NewOrchestrator creates a Dockerfile PlatformHook ready to be composed with
// other platform hooks via engine.CombinePlatformHooks.
func NewOrchestrator() *Orchestrator {
	return &Orchestrator{}
}

// IsExternalPath implements engine.PlatformHook.
func (o *Orchestrator) IsExternalPath(_ string) bool {
	return false
}

// PrepareEval implements engine.PlatformHook.
func (o *Orchestrator) PrepareEval(_ context.Context, req *engine.PlatformEvalRequest) (*engine.PlatformEvalPlan, error) {
	if req == nil || !req.NeedsScoped {
		return nil, nil
	}

	var dockerFiles []*model.FileMetadata
	for _, f := range req.Files {
		if f != nil && f.Kind == model.KindDOCKER {
			dockerFiles = append(dockerFiles, f)
		}
	}
	if len(dockerFiles) == 0 {
		return nil, nil
	}

	repoPath := req.RepoPath
	stats := &engine.ScopedUncertaintyStats{}
	produce := func(ctx context.Context, emit func(*engine.ScopedUnit) error) error {
		for _, f := range dockerFiles {
			if err := ctx.Err(); err != nil {
				return err
			}
			stats.AttemptedUnits++
			unit, err := BuildDockerfileScopedUnit(f, repoPath)
			if err != nil {
				stats.FailedUnits++
				log := logger.FromContext(ctx)
				log.Warn().Err(err).Msgf("dockerfile scoped: failed to project %s", f.FilePath)
				continue
			}
			if unit == nil {
				continue
			}
			stats.EvaluatedUnits++
			if unit.Incomplete.Parse {
				stats.IncompleteParseUnits++
			}
			if err := emit(unit); err != nil {
				return err
			}
		}
		return nil
	}

	return &engine.PlatformEvalPlan{
		ProduceScopedUnits: produce,
		ScopedStats:        stats,
	}, nil
}
