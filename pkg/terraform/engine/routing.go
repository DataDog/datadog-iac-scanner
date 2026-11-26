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
	"github.com/DataDog/datadog-iac-scanner/pkg/engine/provider"
	"github.com/DataDog/datadog-iac-scanner/pkg/logger"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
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
	// units holds the Terragrunt units by file ID.
	units       map[string]*model.FileMetadata
	repoPath    string
	occurrences engine.DocumentOccurrenceIndex
	// external includes both fetched paths and files outside the repository.
	// Every routing instance has this predicate, including scans without a cache.
	external func(string) bool
}

// newFindingRouting indexes the caller files once for the whole scan. The
// rules route concurrently, so the index is built before any of them run.
func newFindingRouting(
	extras map[string][]extraCallerInfo, moduleFiles map[string]*moduleFileCalls,
	files model.FileMetadatas, repoPath string, external func(string) bool, filter provider.FileFilter,
) *findingRouting {
	outside := externalModuleFiles(repoPath, external)
	callers := make(map[string]*model.FileMetadata)
	units := make(map[string]*model.FileMetadata)
	for _, f := range files {
		if f != nil && f.TerragruntTranslation != nil {
			units[f.ID] = f
		}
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
	addIncludedCallers(callers, files, repoPath, filter)
	return &findingRouting{
		extras: extras, moduleFiles: moduleFiles, callers: callers, units: units, repoPath: repoPath, external: outside,
	}
}

// addIncludedCallers makes the files a Terragrunt unit reads (such as its
// terraform.tfvars) callers too, so findings anchored there are kept and
// their comments and commands apply. A file a whole-file ignore opens is no
// caller, so findings anchored there are dropped as for a regular ignored file;
// nor is a file the scan's global path filters exclude, which Terraform still reads.
func addIncludedCallers(
	callers map[string]*model.FileMetadata, files model.FileMetadatas, repoPath string, filter provider.FileFilter,
) {
	for _, f := range files {
		if f == nil || f.TerragruntTranslation == nil {
			continue
		}
		for name, inc := range f.TerragruntTranslation.Included {
			if _, ignored := inc.Commands["ignore"]; ignored {
				continue
			}
			if filter != nil && filter.ExcludesAny(name) {
				continue
			}
			key := repoRelativeFile(name, repoPath)
			if _, ok := callers[key]; !ok {
				callers[key] = &model.FileMetadata{FilePath: name, LinesIgnore: inc.LinesIgnore, Commands: inc.Commands}
			}
		}
	}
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
			if ruleExcludes(ctx, ruleConfigs, v, caller.FilePath) {
				continue
			}
			r.suppressAtCallSite(v, v.ModuleAttribution, caller)
		} else if !r.routeUnitFinding(ctx, ruleConfigs, v) {
			continue
		}
		kept = append(kept, *v)
	}
	return kept
}

// ruleExcludes reports that the rule's path filters drop a finding reported on path.
func ruleExcludes(ctx context.Context, ruleConfigs map[string]config.IacRuleConfig, v *model.Vulnerability, path string) bool {
	rc, found := engine.LookupRuleConfig(ruleConfigs, v.QueryID, v.LegacyQueryID, v.LegacyQueryIDs)
	if !found || !engine.RulePathExcluded(path, rc.IgnorePaths, rc.OnlyPaths) {
		return false
	}
	contextLogger := logger.FromContext(ctx)
	contextLogger.Debug().Msgf("Dropping finding reported on %s for rule %s (rule path filter)", path, v.QueryID)
	return true
}

// routeUnitFinding gives a finding a Terragrunt unit reports on a file it reads
// (such as its terraform.tfvars) that file's filters and comments in place of
// the unit's. It reports whether the finding is kept.
func (r *findingRouting) routeUnitFinding(
	ctx context.Context, ruleConfigs map[string]config.IacRuleConfig, v *model.Vulnerability,
) bool {
	unit := r.units[v.FileID]
	if unit == nil || v.FileName == "" || v.FileName == unit.FilePath {
		return true
	}
	if _, read := unit.TerragruntTranslation.Included[v.FileName]; !read {
		return true
	}
	// Not a caller: a whole-file ignore opens it or the global filters exclude it.
	file := r.callers[repoRelativeFile(v.FileName, r.repoPath)]
	if file == nil || ruleExcludes(ctx, ruleConfigs, v, file.FilePath) {
		return false
	}
	// The inspector applied the unit's comments at a line of another file.
	v.IsSuppressed, v.SuppressionKind, v.SuppressionJustification = false, "", ""
	if engine.ShouldSkipVulnerability(file.Commands, v.QueryID, v.LegacyQueryID, v.LegacyQueryIDs) {
		engine.MarkSuppressed(v, model.SuppressionJustificationDisableInFile)
	}
	if engine.CheckComment(v.Line, file.LinesIgnore) {
		engine.MarkSuppressed(v, model.SuppressionJustificationIgnoreComment)
	}
	return v.IsSuppressed || v.Line != engine.UndetectedVulnerabilityLine
}

// suppressAtCallSite honors the caller file's disable command and ignore
// comments on the reported line or on the module block's first line.
func (r *findingRouting) suppressAtCallSite(v *model.Vulnerability, attr *model.ModuleAttribution, caller *model.FileMetadata) {
	if engine.ShouldSkipVulnerability(caller.Commands, v.QueryID, v.LegacyQueryID, v.LegacyQueryIDs) {
		engine.MarkSuppressed(v, model.SuppressionJustificationDisableInFile)
	}
	if engine.CheckComment(attr.CallSite.LineStart, caller.LinesIgnore) || r.ignoredAtModuleBlock(attr, caller) {
		engine.MarkSuppressed(v, model.SuppressionJustificationIgnoreComment)
	}
}

// ignoredAtModuleBlock reads the ignore comments of the module block's first
// line in its own file, which differs from caller for a Terragrunt input.
func (r *findingRouting) ignoredAtModuleBlock(attr *model.ModuleAttribution, caller *model.FileMetadata) bool {
	if len(attr.ModulePath) == 0 {
		return false
	}
	block := attr.ModulePath[0].CodeLocation
	if block.Filename != "" && block.Filename != attr.CallSite.Filename {
		if caller = r.callers[block.Filename]; caller == nil {
			return false
		}
	}
	return engine.CheckComment(block.LineStart, caller.LinesIgnore)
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
func (r *findingRouting) resolveLocation(v *model.Vulnerability) (*model.FileMetadata, bool) {
	v.ReportLocation = nil
	attr := v.ModuleAttribution
	if attr == nil {
		return nil, v.ModuleCallChain == "" && !r.external(v.FileName)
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
