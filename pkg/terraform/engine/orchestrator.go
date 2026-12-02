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
	"github.com/DataDog/datadog-iac-scanner/pkg/engine/source"
	"github.com/DataDog/datadog-iac-scanner/pkg/logger"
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
	remoteModuleDirs       map[string]RemoteModuleDirectory
	remoteModuleProvenance map[string]RemoteModuleProvenance
	externalPathRoots      map[string]bool
	mergeAllow             map[string]struct{}
	rootVars               map[string]cty.Value
}

// NewOrchestrator creates a Terraform PlatformHook ready to be configured and
// attached to an engine.Inspector via SetPlatformHook.
func NewOrchestrator() *Orchestrator {
	return &Orchestrator{}
}

func (o *Orchestrator) SetRemoteModuleDirectories(sourceToDir map[string]RemoteModuleDirectory) {
	o.remoteModuleDirs = sourceToDir
}

func (o *Orchestrator) SetRemoteModuleProvenance(sourceToProvenance map[string]RemoteModuleProvenance) {
	o.remoteModuleProvenance = sourceToProvenance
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
		if o.remoteModuleProvenance != nil {
			for _, key := range []string{
				RemoteModuleCallKey(callerRoot, source, version, moduleName),
				RemoteModuleCallKey(callerRoot, source, "", moduleName),
				RemoteModuleKey(callerRoot, source, version),
				RemoteModuleKey(callerRoot, source, ""),
			} {
				if prov, ok := o.remoteModuleProvenance[key]; ok {
					return prov, true
				}
			}
		}
		if o.remoteModuleDirs != nil {
			if directory, ok := lookupRemoteDir(o.remoteModuleDirs, callerRoot, source, version, moduleName); ok {
				sourceType, _ := tfmodules.DetectModuleSourceType(source)
				return RemoteModuleProvenance{
					Source:      source,
					SourceType:  sourceType,
					ModuleRoot:  directory.Path,
					PackageRoot: directory.PackageRoot,
				}, true
			}
		}
		return RemoteModuleProvenance{}, false
	}
}

func (o *Orchestrator) buildRemoteResolver(repoPath string) tfeval.RemoteResolver {
	if len(o.remoteModuleDirs) == 0 {
		return nil
	}
	dirs := o.remoteModuleDirs
	return func(source, version, callerFile, moduleName string) (string, string, bool) {
		root := remoteModuleRoot(callerFile, repoPath)
		resolved, ok := lookupRemoteDir(dirs, root, source, version, moduleName)
		return resolved.Path, resolved.PackageRoot, ok
	}
}

func (o *Orchestrator) buildModuleMetadataResolver(repoPath string) tfmodules.RemoteResolver {
	if len(o.remoteModuleDirs) == 0 {
		return nil
	}
	return moduleMetadataResolver{dirs: o.remoteModuleDirs, repoPath: repoPath}
}

// PrepareEval implements engine.PlatformHook.
func (o *Orchestrator) PrepareEval(ctx context.Context, req *engine.PlatformEvalRequest) (*engine.PlatformEvalPlan, error) {
	contextLogger := logger.FromContext(ctx)

	var moduleDocs []model.Document
	var moduleExtras map[string][]extraCallerInfo
	var moduleFiles map[string]*moduleFileCalls
	var syntheticFiles []*model.FileMetadata
	if shouldInstantiateLocalModules(req.Platforms, req.Files) {
		var libs []string
		if req.RuleLibraries != nil {
			libs = req.RuleLibraries("terraform")
		}
		targets := engine.RuleTargetedResourceTypes(req.Queries, libs...)
		moduleDocs, syntheticFiles, moduleExtras, moduleFiles = o.instantiateLocalModules(
			ctx, req.Files, req.RepoPath, req.FS, req.Inventory, targets, req.Occurrences,
		)
		// A canceled scan must not scan the modules that were evaluated only in
		// part; instantiateLocalModules mutates nothing in that case.
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		memwatch.Sample(ctx, memwatch.PhaseModuleEval)
	}

	// Step 1: Parse Terraform modules. A genuine per-file HCL parse failure is
	// non-fatal (logged, scan continues), but a context cancellation must abort
	// the scan rather than proceed with partial module data.
	parsedModules, err := tfmodules.ParseTerraformModules(ctx, req.FS, req.Files, req.NumWorkers)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		contextLogger.Warn().Err(err).Msg("Failed to parse Terraform modules")
	}
	contextLogger.Info().Msgf("Found %d modules", len(parsedModules))

	// Step 2: Enrich modules with parsed variables. As with Step 1, a context
	// cancellation must abort the scan rather than proceed with partial module
	// data; per-module parse failures are non-fatal and handled internally.
	enrichedModules, err := tfmodules.ParseAllModuleVariables(
		ctx, req.FS, parsedModules, req.RepoPath, o.buildModuleMetadataResolver(req.RepoPath), o.mergeAllow)
	if err != nil {
		return nil, err
	}

	routing := newFindingRouting(moduleExtras, moduleFiles, req.Files, req.RepoPath, o.IsExternalPath)
	routing.occurrences = req.Occurrences

	var mergeBaseData engine.BaseDataMerger
	if enrichedModules != nil {
		mergeBaseData = func(platform, inputData string) (string, error) {
			if !strings.EqualFold(platform, "Terraform") {
				return inputData, nil
			}
			return source.MergeModulesData(enrichedModules, inputData)
		}
	}

	return &engine.PlatformEvalPlan{
		ExtraDocs:      moduleDocs,
		SyntheticFiles: syntheticFiles,
		MergeBaseData:  mergeBaseData,
		Router:         routing,
	}, nil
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
