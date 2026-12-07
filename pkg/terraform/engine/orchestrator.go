/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package tfengine

import (
	"context"
	"maps"
	"path/filepath"
	"strings"

	"github.com/DataDog/datadog-iac-scanner/internal/memwatch"
	"github.com/DataDog/datadog-iac-scanner/pkg/engine"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	tfmodules "github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/modules"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/tfeval"
	"github.com/DataDog/datadog-iac-scanner/pkg/tfpath"
	"github.com/zclconf/go-cty/cty"
)

// Orchestrator implements engine.PlatformHook for Terraform, encapsulating
// module resolution, argument binding, override merging, instance expansion,
// inventory reporting, and post-eval finding routing/attribution.
type Orchestrator struct {
	remoteModules     map[string]RemoteModuleProvenance
	externalPathRoots map[string]bool
	mergeAllow        map[string]struct{}
	rootVars          map[string]cty.Value
}

// NewOrchestrator creates a Terraform PlatformHook ready to be configured and
// attached to an engine.Inspector via SetPlatformHook.
func NewOrchestrator() *Orchestrator {
	return &Orchestrator{}
}

// SetRemoteModules configures resolved remote module directories and provenance
// indexed by RemoteModuleKey / RemoteModuleCallKey.
func (o *Orchestrator) SetRemoteModules(modules map[string]RemoteModuleProvenance) {
	o.remoteModules = modules
}

func (o *Orchestrator) SetExternalModulePaths(paths []string) {
	if len(paths) == 0 {
		o.externalPathRoots = nil
		return
	}
	roots := make(map[string]bool, len(paths))
	for _, p := range paths {
		roots[filepath.Clean(p)] = true
	}
	o.externalPathRoots = roots
}

// SetMergeAllow restricts OpenTofu twin-shadowing to inventory paths.
func (o *Orchestrator) SetMergeAllow(paths []string) {
	o.mergeAllow = tfpath.AllowSet(paths)
}

// SetTerraformRootVars supplies the scan's explicitly selected Terraform inputs.
func (o *Orchestrator) SetTerraformRootVars(vars map[string]cty.Value) {
	o.rootVars = maps.Clone(vars)
}

// IsExternalPath reports whether filePath lies inside a configured external
// module path root.
func (o *Orchestrator) IsExternalPath(filePath string) bool {
	if len(o.externalPathRoots) == 0 {
		return false
	}
	for path := filepath.Clean(filePath); ; {
		if o.externalPathRoots[path] {
			return true
		}
		parent := filepath.Dir(path)
		if parent == path {
			return false
		}
		path = parent
	}
}

func (o *Orchestrator) buildModuleProvenanceLookup() moduleProvenanceLookup {
	return func(callerRoot, source, version, moduleName string) (RemoteModuleProvenance, bool) {
		if len(o.remoteModules) == 0 {
			return RemoteModuleProvenance{}, false
		}
		prov, ok := lookupRemoteModule(o.remoteModules, callerRoot, source, version, moduleName)
		if !ok {
			return RemoteModuleProvenance{}, false
		}
		if prov.Source == "" {
			prov.Source = source
		}
		if prov.SourceType == "" {
			prov.SourceType, _ = tfmodules.DetectModuleSourceType(prov.Source)
		}
		return prov, true
	}
}

func (o *Orchestrator) buildRemoteResolver(repoPath string) tfeval.RemoteResolver {
	if len(o.remoteModules) == 0 {
		return nil
	}
	modules := o.remoteModules
	return func(source, version, callerFile, moduleName string) (string, string, bool) {
		root := remoteModuleRoot(callerFile, repoPath)
		resolved, ok := lookupRemoteModule(modules, root, source, version, moduleName)
		return resolved.ModuleRoot, resolved.PackageRoot, ok
	}
}

const platformTerraform = "terraform"

func filterTerraformQueries(queries []model.QueryMetadata) []model.QueryMetadata {
	var out []model.QueryMetadata
	for i := range queries {
		plat := strings.ToLower(strings.TrimSpace(queries[i].Platform))
		if plat != "" && plat != platformTerraform && plat != "common" {
			continue
		}
		out = append(out, queries[i])
	}
	return out
}

// PrepareEval implements engine.PlatformHook.
func (o *Orchestrator) PrepareEval(ctx context.Context, req *engine.PlatformEvalRequest) (*engine.PlatformEvalPlan, error) {
	var moduleDocs []model.Document
	var moduleExtras map[string][]extraCallerInfo
	var moduleFiles map[string]*moduleFileCalls
	var syntheticFiles []*model.FileMetadata

	var libs []string
	if req.RuleLibraries != nil {
		libs = req.RuleLibraries(platformTerraform)
	}
	legacyQueries := req.LegacyQueries
	if legacyQueries == nil && req.NeedsLegacy && !req.NeedsScoped {
		legacyQueries = req.Queries
	}
	legacyTargets := engine.RuleTargetedResourceTypes(filterTerraformQueries(legacyQueries), libs...)

	hasHCL := shouldInstantiateLocalModules(req.Platforms, req.Files)
	var scopedOccurrences map[string]map[string]*model.ResourceOccurrence
	if hasHCL && (req.NeedsLegacy || (!req.NeedsScoped && req.Inventory != nil)) {
		if req.NeedsLegacy && req.NeedsScoped && req.Inventory != nil {
			moduleDocs, syntheticFiles, moduleExtras, moduleFiles, scopedOccurrences = o.instantiateLocalModulesWithOccurrences(
				ctx, req.Files, req.RepoPath, req.FS, req.Inventory, legacyTargets, req.Occurrences, true,
			)
		} else {
			moduleDocs, syntheticFiles, moduleExtras, moduleFiles = o.instantiateLocalModules(
				ctx, req.Files, req.RepoPath, req.FS, req.Inventory, legacyTargets, req.Occurrences,
			)
		}
		// A canceled scan must not scan the modules that were evaluated only in
		// part; instantiateLocalModules mutates nothing in that case.
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		memwatch.Sample(ctx, memwatch.PhaseModuleEval)
	}

	var stats *engine.ScopedUncertaintyStats
	var produceScoped engine.ScopedUnitProducer
	if req.NeedsScoped {
		stats = &engine.ScopedUncertaintyStats{}
		produceScoped = o.newScopedUnitProducer(req, hasHCL, stats, scopedOccurrences)
	}

	routing := newFindingRouting(moduleExtras, moduleFiles, req.Files, req.RepoPath, o.IsExternalPath)
	routing.occurrences = req.Occurrences

	return &engine.PlatformEvalPlan{
		ExtraDocs:          moduleDocs,
		SyntheticFiles:     syntheticFiles,
		ProduceScopedUnits: produceScoped,
		ScopedStats:        stats,
		Router:             routing,
	}, nil
}

func (o *Orchestrator) newScopedUnitProducer(
	req *engine.PlatformEvalRequest,
	hasHCL bool,
	stats *engine.ScopedUncertaintyStats,
	existingOccurrences map[string]map[string]*model.ResourceOccurrence,
) engine.ScopedUnitProducer {
	return func(ctx context.Context, emit func(*engine.ScopedUnit) error) error {
		if hasHCL {
			if err := o.streamHCLScopedUnits(ctx, req, stats, existingOccurrences, emit); err != nil {
				return err
			}
		}
		return streamPlanScopedUnits(ctx, req.Files, req.RepoPath, stats, emit)
	}
}

func shouldInstantiateLocalModules(platforms []string, files model.FileMetadatas) bool {
	for _, platform := range platforms {
		if strings.EqualFold(platform, "Terraform") {
			for _, file := range files {
				if file != nil && tfpath.IsConfig(file.FilePath) {
					return true
				}
			}
		}
	}
	return false
}
