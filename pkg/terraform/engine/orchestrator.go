/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package tfengine

import (
	"context"
	"encoding/json"
	"maps"
	"path/filepath"
	"strings"
	"sync"

	"github.com/DataDog/datadog-iac-scanner/internal/memwatch"
	"github.com/DataDog/datadog-iac-scanner/pkg/engine"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	tfmodules "github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/modules"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/registry"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/tfeval"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/planmap"
	"github.com/DataDog/datadog-iac-scanner/pkg/tfpath"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
	tfjson "github.com/hashicorp/terraform-json"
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
	// addressRegistry holds the HCL blocks the scan parsed, which plan findings are mapped to; nil
	// when they are not. mapper maps them, built once for the scan.
	addressRegistry *registry.AddressRegistry
	mapperOnce      sync.Once
	mapper          *planmap.Mapper
	// hclRoots holds the edges of the HCL roots the scan's plans build on.
	hclRoots planHCLRoots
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

// SetAddressRegistry makes the findings raised on Terraform plans map to the HCL blocks reg holds,
// which the scan's Terraform parser registers.
func (o *Orchestrator) SetAddressRegistry(reg *registry.AddressRegistry) {
	o.addressRegistry = reg
}

// selectedConfigFiles returns the configuration files of dir the evaluation reads through fsys,
// OpenTofu precedence over the scan's inventory included; ok is false when dir cannot be listed.
func (o *Orchestrator) selectedConfigFiles(fsys vfs.FS, dir string) (files []string, ok bool) {
	files, err := tfmodules.SelectedConfigPaths(fsys, dir, o.mergeAllow)
	return files, err == nil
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

	var produceScoped engine.ScopedUnitProducer
	if req.NeedsScoped {
		produceScoped = o.newScopedUnitProducer(req, hasHCL, scopedOccurrences)
	}

	routing := newFindingRouting(moduleExtras, moduleFiles, req.Files, req.RepoPath, o.IsExternalPath)
	routing.occurrences = req.Occurrences

	plan := &engine.PlatformEvalPlan{
		ExtraDocs:          moduleDocs,
		SyntheticFiles:     syntheticFiles,
		ProduceScopedUnits: produceScoped,
		Router:             routing,
	}
	if mapper := o.planMapper(req.FS); mapper != nil {
		// Assigned only when set: a nil *Mapper would make a non-nil Locator.
		plan.Locator = mapper
	}
	return plan, nil
}

func (o *Orchestrator) newScopedUnitProducer(
	req *engine.PlatformEvalRequest,
	hasHCL bool,
	existingOccurrences map[string]map[string]*model.ResourceOccurrence,
) engine.ScopedUnitProducer {
	return func(ctx context.Context, emitUnit func(*engine.ScopedUnit) error) error {
		emit := func(u *engine.ScopedUnit) error {
			attachUnitFacts(u)
			return emitUnit(u)
		}
		if hasHCL {
			if err := o.streamHCLScopedUnits(ctx, req, existingOccurrences, o.registersPlanRoots(req.Files), emit); err != nil {
				return err
			}
		}
		hclEdges := func(
			ctx context.Context, f *model.FileMetadata, rootModule json.RawMessage, vars map[string]*tfjson.PlanVariable,
		) *hclRootEdges {
			return o.planHCLRootEdges(ctx, req, f, rootModule, vars)
		}
		return streamPlanScopedUnits(ctx, req.Files, req.RepoPath, hclEdges, emit)
	}
}

func shouldInstantiateLocalModules(platforms []string, files model.FileMetadatas) bool {
	for _, platform := range platforms {
		if strings.EqualFold(platform, "Terraform") {
			for _, file := range files {
				if file != nil && (tfpath.IsConfig(file.FilePath) || isStandaloneTerraformJSON(file)) {
					return true
				}
			}
		}
	}
	return false
}

// planMapper returns the scan's plan finding mapper, reading the HCL files through fsys, nil
// without an address registry. It is built at the first evaluation: the scan parses every file,
// registering its blocks, before it evaluates any.
func (o *Orchestrator) planMapper(fsys vfs.FS) *planmap.Mapper {
	if o.addressRegistry == nil {
		return nil
	}
	o.mapperOnce.Do(func() {
		o.mapper = planmap.New(o.addressRegistry, o.planmapOptions(fsys))
	})
	return o.mapper
}

// planmapOptions are the options of a plan mapper reading the HCL files through fsys as the
// evaluation reads them.
func (o *Orchestrator) planmapOptions(fsys vfs.FS) planmap.Options {
	// Locating an argument an override file sets reads the directory as the evaluation merges it.
	evaluator := tfeval.NewWithFS(fsys)
	evaluator.SetMergeAllow(o.mergeAllow)
	opts := planmap.Options{
		FS:          fsys,
		IsExternal:  o.IsExternalPath,
		ConfigFiles: func(dir string) ([]string, bool) { return o.selectedConfigFiles(fsys, filepath.FromSlash(dir)) },
		Overrides:   evaluator.Overrides,
	}
	if len(o.remoteModules) > 0 {
		modules := o.remoteModules
		opts.RemoteModule = func(callerDir, source, version, name string) (string, bool) {
			module, ok := lookupRemoteModule(modules, callerDir, source, version, name)
			return module.ModuleRoot, ok
		}
	}
	return opts
}
