/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package tfengine

import (
	"context"

	"github.com/DataDog/datadog-iac-scanner/pkg/config"
	"github.com/DataDog/datadog-iac-scanner/pkg/engine"
	"github.com/DataDog/datadog-iac-scanner/pkg/logger"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/tfeval"
	"github.com/DataDog/datadog-iac-scanner/pkg/scope"
	tffindings "github.com/DataDog/datadog-iac-scanner/pkg/terraform/findings"
)

// findingRouting turns the findings a rule raises on scanned Terraform
// documents into the findings of the scan: the callers a deduplicated module
// document stands for, the calls reaching an external module file, and the
// caller files whose filters apply to module findings.
type findingRouting struct {
	extras      map[string][]extraCallerInfo
	moduleFiles map[string]*moduleFileCalls
	callers     map[string]*model.FileMetadata
	occurrences engine.DocumentOccurrenceIndex
	// resources holds the global ignore-resources and only-resources entries.
	resources *resourceFilter
	// external includes both fetched paths and files outside the repository.
	// Every routing instance has this predicate, including scans without a cache.
	external func(string) bool
	// scope is the scan's global path filters: a module finding at a caller it excludes is dropped.
	scope *scope.Scope
}

// newFindingRouting indexes the caller files once for the whole scan. The
// rules route concurrently, so the index is built before any of them run.
func newFindingRouting(
	extras map[string][]extraCallerInfo, moduleFiles map[string]*moduleFileCalls,
	files model.FileMetadatas, repoPath string, external func(string) bool,
) *findingRouting {
	outside := externalModuleFiles(repoPath, external)
	callers := make(map[string]*model.FileMetadata)
	for _, f := range files {
		if f == nil || f.ModuleCallChain != "" || outside(f.FilePath) {
			continue
		}
		key, local := repositoryFileName(f.FilePath, repoPath)
		if !local {
			continue
		}
		if _, ok := callers[key]; !ok {
			callers[key] = f
		}
	}
	return &findingRouting{extras: extras, moduleFiles: moduleFiles, callers: callers, external: outside}
}

// ModuleCallRouter implements engine.TerraformRoots: the findings of the
// results rules on an instance a module call declares get the call chain and
// attribution the legacy documents of that instance carry, and the routing of
// the legacy findings.
func (o *Orchestrator) ModuleCallRouter(files model.FileMetadatas, repoPath string) engine.ModuleCallRouter {
	routing := newFindingRouting(nil, nil, files, repoPath, o.IsExternalPath)
	routing.scope = o.scope
	routing.resources = o.resources
	return &moduleCallRouter{
		routing:  routing,
		repoPath: repoPath,
		lookup:   o.buildModuleProvenanceLookup(),
	}
}

var _ engine.TerraformRoots = (*Orchestrator)(nil)

type moduleCallRouter struct {
	routing  *findingRouting
	repoPath string
	lookup   moduleProvenanceLookup
}

// Route implements engine.ModuleCallRouter. Its attribution cache is the
// unit's: the HCL nodes it is keyed by are those of one root.
func (m *moduleCallRouter) Route(
	ctx context.Context, ruleConfigs map[string]config.IacRuleConfig, vulns []model.Vulnerability,
	resources []*tfeval.ResolvedResource,
) []model.Vulnerability {
	var attributions *moduleAttributionCache
	for i := range vulns {
		r := resources[i]
		if r == nil || len(r.CallChain) == 0 {
			continue
		}
		if attributions == nil {
			attributions = newModuleAttributionCache()
		}
		v := &vulns[i]
		v.ModuleCallChain = callChainKey(r, m.repoPath)
		v.TerraformBlock = moduleAttributionKey(blockKind(r), tfeval.ResourceBaseName(r.Name))
		v.ModuleAttribution = tffindings.ModuleAttributionForResource(
			map[model.TerraformBlock]*model.ModuleAttribution{v.TerraformBlock: attributions.attribution(r, m.repoPath, m.lookup)}, v)
	}
	return m.routing.Route(ctx, ruleConfigs, vulns)
}

// Route turns one rule's decoded findings into the findings the scan reports
// for them. It runs per rule rather than over the whole scan so the copies it
// makes are a rule's findings rather than every finding of the scan.
func (r *findingRouting) Route(
	ctx context.Context, ruleConfigs map[string]config.IacRuleConfig, vulns []model.Vulnerability,
) []model.Vulnerability {
	if r == nil {
		return vulns
	}
	vulns = expandModuleFindings(vulns, r.extras, r.occurrences)
	vulns = attributeModuleFileFindings(vulns, r.moduleFiles)
	kept := vulns[:0]
	for i := range vulns {
		v := &vulns[i]
		caller, reportable := r.resolveLocation(v)
		if !reportable {
			continue
		}
		if caller != nil {
			if rc, found := engine.LookupRuleConfig(ruleConfigs, v.QueryID, v.LegacyQueryID, v.LegacyQueryIDs); found &&
				engine.RulePathExcluded(caller.FilePath, rc.IgnorePaths, rc.OnlyPaths) {
				contextLogger := logger.FromContext(ctx)
				contextLogger.Debug().Msgf("Dropping module finding called from %s for rule %s (rule path filter)",
					caller.FilePath, v.QueryID)
				continue
			}
			if r.scope.Excludes(caller.FilePath) {
				contextLogger := logger.FromContext(ctx)
				contextLogger.Debug().Msgf("Dropping module finding called from %s for rule %s (global path filter)",
					caller.FilePath, v.QueryID)
				continue
			}
		}
		// After routing, each copy stands for its own caller's resources, and before
		// identity reduction, so a dropped copy is never merged into a kept one.
		if r.resources.dropped(ctx, ruleConfigs, v, caller, r.occurrences) {
			continue
		}
		if caller != nil {
			suppressAtCallSite(v, v.ModuleAttribution, caller)
		}
		kept = append(kept, *v)
	}
	return kept
}

// suppressAtCallSite honors the caller file's disable command and ignore
// comments on the reported line or on the module block's first line.
func suppressAtCallSite(v *model.Vulnerability, attr *model.ModuleAttribution, caller *model.FileMetadata) {
	if engine.ShouldSkipVulnerability(caller.Commands, v.QueryID, v.LegacyQueryID, v.LegacyQueryIDs) {
		engine.MarkSuppressed(v, model.SuppressionJustificationDisableInFile)
	}
	if engine.CheckComment(attr.CallSite.LineStart, caller.LinesIgnore) ||
		(len(attr.ModulePath) > 0 && engine.CheckComment(attr.ModulePath[0].CodeLocation.LineStart, caller.LinesIgnore)) {
		engine.MarkSuppressed(v, model.SuppressionJustificationIgnoreComment)
	}
}

// resolveLocation is the reporting policy for Terraform module findings. It
// runs after caller expansion, before filters, identity reduction or reports.
// A module finding must name an actual scanned repository caller. Attribution
// alone is not proof of reachability: an evaluated external root can also have
// a call chain. Files no repository call reaches have no reportable location.
//
// FileName and the detected ranges remain the module body, for fingerprints,
// provenance and fixes. ReportLocation is the resolved user-facing location;
// report writers must not derive it again or fall back to the module body.
//
// A plan finding mapped into a module has no attribution: the plan, not module
// evaluation, tells which instance it is on. It is reported where it was mapped
// to, in a repository file. A finding with no module attribution keeps the
// location its platform gave it, a Kustomize root entry say.
func (r *findingRouting) resolveLocation(v *model.Vulnerability) (*model.FileMetadata, bool) {
	attr := v.ModuleAttribution
	if attr == nil {
		mapped := v.TerraformSource == model.TerraformSourceTFPlan
		return nil, (v.ModuleCallChain == "" || mapped) && !r.external(v.FileName)
	}
	location := attr.CallSite
	caller := r.callers[location.Filename]
	if caller == nil {
		return nil, false
	}
	location.LineStart = max(location.LineStart, 1)
	location.LineEnd = max(location.LineEnd, location.LineStart)
	location.ColumnStart = max(location.ColumnStart, 1)
	location.ColumnEnd = max(location.ColumnEnd, 1)
	if location.LineEnd == location.LineStart && location.ColumnEnd <= location.ColumnStart {
		location.ColumnEnd = location.ColumnStart + 1
	}
	v.ReportLocation = &location
	return caller, true
}

// expandModuleFindings clones findings from deduplicated OPA docs back to each
// extra caller, so every call-site gets its own fingerprint/file attribution.
func expandModuleFindings(
	vulns []model.Vulnerability, extras map[string][]extraCallerInfo, occurrences engine.DocumentOccurrenceIndex,
) []model.Vulnerability {
	if len(extras) == 0 {
		return vulns
	}
	expanded := make([]model.Vulnerability, 0, len(vulns))
	for i := range vulns {
		expanded = append(expanded, vulns[i])
		for _, ex := range extras[vulns[i].FileID] {
			vCopy := vulns[i]
			vCopy.ModuleCallChain = ex.callChain
			vCopy.FileID = ex.docID
			vCopy.ModuleAttribution = tffindings.ModuleAttributionForResource(ex.attributions, &vCopy)
			if occurrences != nil {
				vCopy.ResourceOccurrences = engine.CallerOccurrences(vulns[i].ResourceOccurrences, occurrences[ex.docID])
			}
			expanded = append(expanded, vCopy)
		}
	}
	return expanded
}
