/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package engine

import (
	"context"
	"maps"
	"path/filepath"
	"strings"

	"github.com/DataDog/datadog-iac-scanner/internal/memwatch"
	"github.com/DataDog/datadog-iac-scanner/pkg/config"
	"github.com/DataDog/datadog-iac-scanner/pkg/logger"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	tfmodules "github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/modules"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/tfeval"
	"github.com/DataDog/datadog-iac-scanner/pkg/tfpath"
	"github.com/zclconf/go-cty/cty"
)

// findingRouter transforms a rule's decoded findings into reportable scan
// findings (e.g. expanding deduplicated module findings to extra callers,
// attributing external module file findings, resolving call-site locations,
// and applying caller-level path filters and suppressions).
type findingRouter interface {
	Route(ctx context.Context, ruleConfigs map[string]config.IacRuleConfig, vulns []model.Vulnerability) []model.Vulnerability
	Occurrences(documentID string) []*model.ResourceOccurrence
}

// platformEvalPlan holds the pre-eval outputs and post-eval finding router
// produced by platform-specific orchestration for a single Inspect call.
type platformEvalPlan struct {
	extraDocs       []model.Document
	syntheticFiles  []*model.FileMetadata
	enrichedModules []tfmodules.ParsedModule
	router          findingRouter
}

// terraformOrchestrator encapsulates Terraform-specific configuration and
// pre-/post-eval module orchestration so Inspector.Inspect remains focused on
// generic Rego evaluation.
type terraformOrchestrator struct {
	remoteModuleDirs       map[string]RemoteModuleDirectory
	remoteModuleProvenance map[string]RemoteModuleProvenance
	externalPathRoots      map[string]bool
	mergeAllow             map[string]struct{}
	rootVars               map[string]cty.Value
}

func (o *terraformOrchestrator) setRemoteModuleDirectories(sourceToDir map[string]RemoteModuleDirectory) {
	o.remoteModuleDirs = sourceToDir
}

func (o *terraformOrchestrator) setRemoteModuleProvenance(sourceToProvenance map[string]RemoteModuleProvenance) {
	o.remoteModuleProvenance = sourceToProvenance
}

func (o *terraformOrchestrator) setExternalModulePaths(paths []string) {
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

func (o *terraformOrchestrator) setMergeAllow(paths []string) {
	o.mergeAllow = tfpath.AllowSet(paths)
}

func (o *terraformOrchestrator) setRootVars(vars map[string]cty.Value) {
	o.rootVars = maps.Clone(vars)
}

func (o *terraformOrchestrator) isExternalModulePath(filePath string) bool {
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

func (o *terraformOrchestrator) buildModuleProvenanceLookup() moduleProvenanceLookup {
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

func (o *terraformOrchestrator) buildRemoteResolver(repoPath string) tfeval.RemoteResolver {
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

func (o *terraformOrchestrator) buildModuleMetadataResolver(repoPath string) tfmodules.RemoteResolver {
	if len(o.remoteModuleDirs) == 0 {
		return nil
	}
	return moduleMetadataResolver{dirs: o.remoteModuleDirs, repoPath: repoPath}
}

// prepareEval runs Terraform-specific pre-eval steps (local/remote module
// instantiation, HCL module metadata parsing, variable enrichment) and builds
// the post-eval finding router for one Inspect call.
func (o *terraformOrchestrator) prepareEval(
	ctx context.Context,
	c *Inspector,
	files model.FileMetadatas,
	platforms []string,
	queries []model.QueryMetadata,
	occurrences documentOccurrenceIndex,
) (*platformEvalPlan, error) {
	contextLogger := logger.FromContext(ctx)

	var moduleDocs []model.Document
	var moduleExtras map[string][]extraCallerInfo
	var moduleFiles map[string]*moduleFileCalls
	var syntheticFiles []*model.FileMetadata
	if shouldInstantiateLocalModules(platforms, files) {
		targets := ruleTargetedResourceTypes(queries, c.terraformRuleLibraries()...)
		moduleDocs, syntheticFiles, moduleExtras, moduleFiles = c.instantiateLocalModules(ctx, files, targets, occurrences)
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
	parsedModules, err := tfmodules.ParseTerraformModules(ctx, c.fsys, files, c.numWorkers)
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
		ctx, c.fsys, parsedModules, c.repoPath, o.buildModuleMetadataResolver(c.repoPath), o.mergeAllow)
	if err != nil {
		return nil, err
	}

	routing := newFindingRouting(moduleExtras, moduleFiles, files, c.repoPath, o.isExternalModulePath)
	routing.occurrences = occurrences

	return &platformEvalPlan{
		extraDocs:       moduleDocs,
		syntheticFiles:  syntheticFiles,
		enrichedModules: enrichedModules,
		router:          routing,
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
