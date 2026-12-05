/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package engine

import (
	"context"

	"github.com/DataDog/datadog-iac-scanner/pkg/config"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
)

// FindingRouter transforms a rule's decoded findings into reportable scan
// findings (e.g. expanding deduplicated module findings to extra callers,
// attributing external module file findings, resolving call-site locations,
// and applying caller-level path filters and suppressions).
type FindingRouter interface {
	Route(ctx context.Context, ruleConfigs map[string]config.IacRuleConfig, vulns []model.Vulnerability) []model.Vulnerability
}

// PlatformEvalRequest carries the generic scan inputs needed by a PlatformHook
// during pre-eval preparation.
type PlatformEvalRequest struct {
	Files         model.FileMetadatas
	Platforms     []string
	Queries       []model.QueryMetadata
	LegacyQueries []model.QueryMetadata
	NeedsLegacy   bool
	NeedsScoped   bool
	RepoPath      string
	FS            vfs.FS
	Inventory     InventorySink
	Occurrences   DocumentOccurrenceIndex
	RuleLibraries func(platform string) []string
}

// ScopedUnitProducer streams ScopedUnits one at a time after legacy evaluation
// has finished and released its input.document payload so Peak RSS stays
// bounded by max(legacy, one scoped unit).
type ScopedUnitProducer func(ctx context.Context, emit func(*ScopedUnit) error) error

// ScopedUncertaintyStats records concrete, Go-observed scoped projection
// uncertainty counts (separate from legacy duplicate-document Incomplete).
type ScopedUncertaintyStats struct {
	AttemptedUnits       int
	EvaluatedUnits       int
	FailedUnits          int
	IncompleteParseUnits int
	IncompleteTypeUnits  int
	IncompleteRefUnits   int
}

// PlatformEvalPlan holds the pre-eval outputs, lazy scoped unit producer, and
// post-eval finding router produced by a PlatformHook for a single Inspect call.
type PlatformEvalPlan struct {
	ExtraDocs          []model.Document
	SyntheticFiles     []*model.FileMetadata
	ProduceScopedUnits ScopedUnitProducer
	ScopedStats        *ScopedUncertaintyStats
	Router             FindingRouter
}

// PlatformHook decouples platform-specific pre-eval document expansion,
// base-store enrichment, external-path classification, and post-eval finding
// routing from the generic Rego evaluation engine.
type PlatformHook interface {
	PrepareEval(ctx context.Context, req *PlatformEvalRequest) (*PlatformEvalPlan, error)
	IsExternalPath(filePath string) bool
}

// CombinePlatformHooks composes multiple PlatformHooks into a single hook.
// Non-nil hooks run sequentially; their ScopedUnitProducers stream one platform
// at a time so Peak RSS stays bounded by a single unit across all platforms.
func CombinePlatformHooks(hooks ...PlatformHook) PlatformHook {
	active := make([]PlatformHook, 0, len(hooks))
	for _, h := range hooks {
		if h != nil {
			active = append(active, h)
		}
	}
	switch len(active) {
	case 0:
		return nil
	case 1:
		return active[0]
	default:
		return &multiPlatformHook{hooks: active}
	}
}

type multiPlatformHook struct {
	hooks []PlatformHook
}

type scopedProducerEntry struct {
	produce ScopedUnitProducer
	stats   *ScopedUncertaintyStats
}

func combineScopedProducers(producers []scopedProducerEntry, combinedStats *ScopedUncertaintyStats) ScopedUnitProducer {
	if len(producers) == 0 {
		return nil
	}
	return func(ctx context.Context, emit func(*ScopedUnit) error) error {
		for _, entry := range producers {
			err := entry.produce(ctx, emit)
			if combinedStats != nil && entry.stats != nil {
				addScopedStats(combinedStats, entry.stats)
			}
			if err != nil {
				return err
			}
		}
		return nil
	}
}

func (m *multiPlatformHook) PrepareEval(ctx context.Context, req *PlatformEvalRequest) (*PlatformEvalPlan, error) {
	var (
		plan      PlatformEvalPlan
		producers []scopedProducerEntry
		routers   []FindingRouter
		hasAny    bool
	)
	for _, h := range m.hooks {
		p, err := h.PrepareEval(ctx, req)
		if err != nil {
			return nil, err
		}
		if p == nil {
			continue
		}
		hasAny = true
		plan.ExtraDocs = append(plan.ExtraDocs, p.ExtraDocs...)
		plan.SyntheticFiles = append(plan.SyntheticFiles, p.SyntheticFiles...)
		if p.ProduceScopedUnits != nil {
			producers = append(producers, scopedProducerEntry{produce: p.ProduceScopedUnits, stats: p.ScopedStats})
		}
		if p.Router != nil {
			routers = append(routers, p.Router)
		}
		if p.ScopedStats != nil && plan.ScopedStats == nil {
			plan.ScopedStats = &ScopedUncertaintyStats{}
		}
	}
	if !hasAny {
		return nil, nil
	}
	plan.ProduceScopedUnits = combineScopedProducers(producers, plan.ScopedStats)
	if len(routers) == 1 {
		plan.Router = routers[0]
	} else if len(routers) > 1 {
		plan.Router = multiFindingRouter(routers)
	}
	return &plan, nil
}

func addScopedStats(dst, src *ScopedUncertaintyStats) {
	dst.AttemptedUnits += src.AttemptedUnits
	dst.EvaluatedUnits += src.EvaluatedUnits
	dst.FailedUnits += src.FailedUnits
	dst.IncompleteParseUnits += src.IncompleteParseUnits
	dst.IncompleteTypeUnits += src.IncompleteTypeUnits
	dst.IncompleteRefUnits += src.IncompleteRefUnits
}

func (m *multiPlatformHook) IsExternalPath(filePath string) bool {
	for _, h := range m.hooks {
		if h.IsExternalPath(filePath) {
			return true
		}
	}
	return false
}

type multiFindingRouter []FindingRouter

func (r multiFindingRouter) Route(
	ctx context.Context,
	ruleConfigs map[string]config.IacRuleConfig,
	vulns []model.Vulnerability,
) []model.Vulnerability {
	for _, router := range r {
		vulns = router.Route(ctx, ruleConfigs, vulns)
	}
	return vulns
}
