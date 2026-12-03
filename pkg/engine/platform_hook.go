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
	Occurrences(documentID string) []*model.ResourceOccurrence
}

// PlatformEvalRequest carries the generic scan inputs needed by a PlatformHook
// during pre-eval preparation.
type PlatformEvalRequest struct {
	Files         model.FileMetadatas
	Platforms     []string
	Queries       []model.QueryMetadata
	RepoPath      string
	FS            vfs.FS
	NumWorkers    int
	Inventory     InventorySink
	Occurrences   DocumentOccurrenceIndex
	RuleLibraries func(platform string) []string
}

// PlatformEvalPlan holds the pre-eval outputs and post-eval finding router
// produced by a PlatformHook for a single Inspect call.
type PlatformEvalPlan struct {
	ExtraDocs      []model.Document
	SyntheticFiles []*model.FileMetadata
	Router         FindingRouter
}

// PlatformHook decouples platform-specific pre-eval document expansion,
// base-store enrichment, external-path classification, and post-eval finding
// routing from the generic Rego evaluation engine.
type PlatformHook interface {
	PrepareEval(ctx context.Context, req *PlatformEvalRequest) (*PlatformEvalPlan, error)
	IsExternalPath(filePath string) bool
}

// occurrenceOnlyRouter serves document occurrences when no PlatformHook
// provides a FindingRouter (e.g. non-Terraform scans with inventory enabled).
type occurrenceOnlyRouter struct {
	occurrences DocumentOccurrenceIndex
}

func (r occurrenceOnlyRouter) Route(
	_ context.Context, _ map[string]config.IacRuleConfig, vulns []model.Vulnerability,
) []model.Vulnerability {
	return vulns
}

func (r occurrenceOnlyRouter) Occurrences(documentID string) []*model.ResourceOccurrence {
	return r.occurrences[documentID]
}
