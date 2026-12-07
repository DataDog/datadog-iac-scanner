/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package tfengine

import (
	"context"
	"path/filepath"
	"strings"

	"github.com/DataDog/datadog-iac-scanner/pkg/detector"
	"github.com/DataDog/datadog-iac-scanner/pkg/engine"
	"github.com/DataDog/datadog-iac-scanner/pkg/logger"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/tfeval"
	"github.com/DataDog/datadog-iac-scanner/pkg/platforms"
	tffindings "github.com/DataDog/datadog-iac-scanner/pkg/terraform/findings"
)

func discoverScopedCalledDirs(
	ctx context.Context,
	evaluator *tfeval.Evaluator,
	dirsWithTf map[string]bool,
) map[string]bool {
	called := make(map[string]bool)
	for dir := range dirsWithTf {
		if ctx.Err() != nil {
			break
		}
		for _, target := range evaluator.CalledModuleDirs(dir) {
			called[target] = true
		}
		// Evict each directory's discovery parse immediately so scanning many
		// roots does not retain all ASTs in memory before the first unit emits.
		evaluator.ForgetRootParse(dir)
	}
	return called
}

func indexFilesByID(files model.FileMetadatas) map[string]*model.FileMetadata {
	out := make(map[string]*model.FileMetadata, len(files))
	for _, f := range files {
		if f != nil {
			out[f.ID] = f
		}
	}
	return out
}

func recordScopedUnitStats(stats *engine.ScopedUncertaintyStats, inc engine.ScopedIncomplete) {
	if stats == nil {
		return
	}
	stats.EvaluatedUnits++
	if inc.Parse {
		stats.IncompleteParseUnits++
	}
	if len(inc.Types) > 0 {
		stats.IncompleteTypeUnits++
	}
	if len(inc.Refs) > 0 {
		stats.IncompleteRefUnits++
	}
}

// streamHCLScopedUnits evaluates and emits one Terraform HCL root ScopedUnit
// at a time after legacy evaluation has released its input.document payload,
// keeping Peak RSS bounded by a single root.
func (o *Orchestrator) streamHCLScopedUnits(
	ctx context.Context,
	req *engine.PlatformEvalRequest,
	stats *engine.ScopedUncertaintyStats,
	existingOccurrences map[string]map[string]*model.ResourceOccurrence,
	emit func(*engine.ScopedUnit) error,
) error {
	resolver := o.buildRemoteResolver(req.RepoPath)
	externalModuleFile := externalModuleFiles(req.RepoPath, o.IsExternalPath)
	base, err := terraformEvaluationBase(req.RepoPath, req.FS)
	if err != nil {
		log := logger.FromContext(ctx)
		log.Warn().Err(err).Msg("tfeval: failed to resolve evaluation base for scoped units")
		return nil
	}
	byAbsPath, filesByDir, dirsWithTf := indexTerraformFiles(ctx, req.Files, base)
	if len(dirsWithTf) == 0 {
		return nil
	}

	lookup := o.buildModuleProvenanceLookup()
	var inv *terraformInventory
	if !req.NeedsLegacy && req.Inventory != nil {
		inv = o.newTerraformInventory(req.Inventory, base, lookup, externalModuleFile, req.Occurrences)
		inv.files = byAbsPath
		inv.external = externalModuleFile
	}

	// Never pass a legacy target filter to scoped evaluation: full-root
	// evaluation is required for complete reference tracing.
	evaluator := newModuleEvaluator(req.FS, o.mergeAllow, o.rootVars, inv, nil, false, resolver)
	defer evaluator.ReleaseEvalCache()

	staticCalledDirs := discoverScopedCalledDirs(ctx, evaluator, dirsWithTf)
	roots := terraformRootDirs(dirsWithTf, staticCalledDirs, externalModuleFile)
	filesByID := indexFilesByID(req.Files)

	for _, dir := range roots {
		if err := ctx.Err(); err != nil {
			return err
		}
		if stats != nil {
			stats.AttemptedUnits++
		}
		unit, ok := o.evaluateOneHCLScopedRoot(
			ctx, evaluator, dir, base, req.Files, byAbsPath, filesByDir, filesByID, lookup, inv, existingOccurrences[dir], stats,
		)
		evaluator.ForgetRootParse(dir)
		evaluator.ReleaseEvalCache()
		if !ok || unit == nil {
			continue
		}
		if err := emit(unit); err != nil {
			return err
		}
	}
	return nil
}

func (o *Orchestrator) evaluateOneHCLScopedRoot(
	ctx context.Context,
	evaluator *tfeval.Evaluator,
	dir string,
	repoPath string,
	files model.FileMetadatas,
	byAbsPath map[string]*model.FileMetadata,
	filesByDir map[string][]*model.FileMetadata,
	filesByID map[string]*model.FileMetadata,
	lookup moduleProvenanceLookup,
	inv *terraformInventory,
	existingRootOccurrences map[string]*model.ResourceOccurrence,
	stats *engine.ScopedUncertaintyStats,
) (*engine.ScopedUnit, bool) {
	resources, _, _, err := evaluator.EvaluateModule(ctx, dir, evaluator.LoadRootVarsWithContext(ctx, dir))
	if err != nil {
		if stats != nil {
			stats.FailedUnits++
		}
		if !isContextError(err) {
			log := logger.FromContext(ctx)
			log.Warn().Err(err).Msgf("tfeval: failed to evaluate scoped root module %s", dir)
		}
		return nil, false
	}

	decls := evaluator.ResourceDeclarations(ctx, dir)
	rootDeclarationsUnique := uniqueRootDeclarations(decls)
	parseIncomplete := !evaluator.ScopeComplete() || !rootDeclarationsUnique

	// Scope override preparation strictly to directories participating in this
	// unit so unevaluated roots are never reparsed into dirCache.
	unitFilesByDir := map[string][]*model.FileMetadata{dir: filesByDir[dir]}
	for i := range resources {
		if resources[i].DefinedIn != "" {
			rDir := filepath.Dir(resources[i].DefinedIn)
			if _, ok := unitFilesByDir[rDir]; !ok {
				unitFilesByDir[rDir] = filesByDir[rDir]
			}
		}
	}
	if overrides := scanTerraformOverrides(ctx, evaluator, byAbsPath, unitFilesByDir, repoPath); overrides != nil {
		overrides.record(ctx, evaluator, resources)
		overrides.prepare(ctx, evaluator, &moduleResolutionResult{successfulRoots: map[string]bool{dir: true}}, nil)
		overrides.apply(files, nil, nil)
	}

	var occurrences map[*tfeval.ResolvedResource]*model.ResourceOccurrence
	switch {
	case inv != nil:
		occurrences = inv.addRoot(dir, resources, true, nil)
	case len(existingRootOccurrences) > 0:
		occurrences = reuseScopedOccurrences(resources, existingRootOccurrences)
	}

	attributions := newModuleAttributionCache()
	unit := buildTerraformScopedUnit(
		ctx, dir, repoPath, parseIncomplete, !rootDeclarationsUnique, resources,
		byAbsPath, filesByID, lookup, attributions, occurrences, o.IsExternalPath,
	)
	if unit == nil {
		recordScopedUnitStats(stats, engine.ScopedIncomplete{Parse: parseIncomplete})
		return nil, false
	}
	recordScopedUnitStats(stats, unit.Incomplete)
	return unit, true
}

// reuseScopedOccurrences maps freshly evaluated scoped resources back to the
// exact *model.ResourceOccurrence pointers emitted during legacy evaluation so
// pointer-based inventory linking stays intact in mixed-rule scans.
func reuseScopedOccurrences(
	resources []tfeval.ResolvedResource,
	byAddr map[string]*model.ResourceOccurrence,
) map[*tfeval.ResolvedResource]*model.ResourceOccurrence {
	out := make(map[*tfeval.ResolvedResource]*model.ResourceOccurrence, len(resources))
	for i := range resources {
		_, addr, _ := resources[i].PartialAddress()
		if occ := byAddr[addr]; occ != nil {
			out[&resources[i]] = occ
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// buildTerraformScopedUnit turns one evaluated Terraform root (including all
// child modules instantiated under it) into a canonical engine.ScopedUnit.
func buildTerraformScopedUnit(
	ctx context.Context,
	rootDir string,
	repoPath string,
	parseIncomplete bool,
	hasDuplicateDecls bool,
	resources []tfeval.ResolvedResource,
	byAbsPath map[string]*model.FileMetadata,
	filesByID map[string]*model.FileMetadata,
	lookup moduleProvenanceLookup,
	attributions *moduleAttributionCache,
	occurrences map[*tfeval.ResolvedResource]*model.ResourceOccurrence,
	isExternal func(string) bool,
) *engine.ScopedUnit {
	rootID := scopedRootID(rootDir, repoPath)
	resIDs, hasDupIDs := tfeval.AssignScopedIDs(resources)
	hasDups := hasDuplicateDecls || hasDupIDs
	graph := tfeval.ResolveScopedRefsWithIDs(ctx, resIDs, hasDupIDs, resources)
	if parseIncomplete {
		graph.Incomplete.Parse = true
	}

	unit := &engine.ScopedUnit{
		ID:       rootID,
		Platform: platforms.Terraform,
		Incomplete: engine.ScopedIncomplete{
			Parse: graph.Incomplete.Parse,
			Types: graph.Incomplete.Types,
			Refs:  graph.Incomplete.Refs,
		},
		Resources: make(map[string][]*engine.ScopedResource),
		ByID:      make(map[string]*engine.ScopedResource, len(resources)),
	}

	for i := range resources {
		r := &resources[i]
		resType := tfeval.ScopedResourceType(r)
		blockKindName := terraformResourceBlock
		if r.Data {
			blockKindName = dataRoot
		}
		fm := byAbsPath[absPath(r.DefinedIn, repoPath)]
		if fm == nil {
			unit.Incomplete.Parse = true
			continue
		}

		data := tfeval.ScopedAttributes(ctx, r)
		resID := resIDs[i]
		base := tfeval.ResourceBaseName(r.Name)

		var cck string
		var attr *model.ModuleAttribution
		if r.ModuleAddress != "" {
			cck = callChainKey(r, repoPath)
			attr = attributions.attribution(r, repoPath, lookup)
		}

		block := model.TerraformBlock{
			Kind: blockKindName,
			Type: r.Type,
			Name: base,
		}
		res := &engine.ScopedResource{
			ID:                   resID,
			Attrs:                data.Attrs,
			Computed:             data.Computed,
			Refs:                 graph.RefsByIndex[i],
			InferredRefs:         graph.InferredRefsByIndex[i],
			ReferencedBy:         graph.ReferencedByIndex[i],
			InferredReferencedBy: graph.InferredReferencedByIndex[i],
			Unknowns:             data.Unknowns,
			ComputedUnknowns:     data.ComputedUnknowns,
			OpenBlocks:           data.OpenBlocks,
			Conditional:          data.Conditional,
			Type:                 resType,
			Name:                 base,
			FileID:               fm.ID,
			ModuleCallChain:      cck,
			ModuleAttribution:    attr,
			TerraformBlock:       block,
			Occurrence:           occurrences[r],
			Locate:               newTerraformScopedLocator(fm, filesByID, block, r.DefLine),
			RenderFix:            newTerraformScopedFixRenderer(r, fm, &data, hasDups, isExternal),
		}
		unit.Resources[resType] = append(unit.Resources[resType], res)
		unit.ByID[resID] = res
	}

	if len(unit.ByID) == 0 {
		return nil
	}
	return unit
}

func scopedRootID(rootDir, repoPath string) string {
	if rel, err := filepath.Rel(repoPath, rootDir); err == nil && rel != "" && !strings.HasPrefix(rel, "..") {
		return filepath.ToSlash(rel)
	}
	return filepath.ToSlash(filepath.Clean(rootDir))
}

func newTerraformScopedLocator(
	file *model.FileMetadata,
	filesByID map[string]*model.FileMetadata,
	block model.TerraformBlock,
	defLine int,
) engine.ScopedLocator {
	return func(
		ctx context.Context,
		path []any,
		d *detector.DetectLine,
	) (model.VulnerabilityLines, *model.FileMetadata, *model.TerraformOverrideFinding) {
		sourcePath := engine.ScopedPathToSourcePath(block, path)
		searchKey := protectDottedPathSegments(sourcePath)
		override, _ := tffindings.TerraformFindingSource(file, sourcePath, searchKey)
		targetFile := file
		if override != nil && override.SourceFileID != "" {
			if written := filesByID[override.SourceFileID]; written != nil {
				targetFile = written
			}
		}
		if d != nil && searchKey != "" {
			var lines model.VulnerabilityLines
			_ = targetFile.UseLineInfoDocument(ctx, func(_ map[string]interface{}) error {
				lines = d.DetectLine(ctx, targetFile, searchKey)
				return nil
			})
			if lines.Line <= 0 {
				lines = d.DetectLine(ctx, targetFile.WithoutLineInfoView(), searchKey)
			}
			if lines.Line > 0 {
				return lines, targetFile, override
			}
		}
		// Never pair an override file with the base declaration's line number:
		// fall back to defLine only when the target file is the base file.
		fallbackLine := 1
		if targetFile == file && defLine >= 1 {
			fallbackLine = defLine
		}
		loc := model.ResourceLocation{
			Start: model.ResourceLine{Line: fallbackLine, Col: 1},
			End:   model.ResourceLine{Line: fallbackLine, Col: 1},
		}
		return model.VulnerabilityLines{
			Line:                   fallbackLine,
			BlockLocation:          loc,
			VulnerablilityLocation: loc,
		}, targetFile, override
	}
}

func protectDottedPathSegments(sp model.SourcePath) string {
	key := tffindings.TerraformLegacyPath(sp)
	if len(sp) <= 3 {
		return key
	}
	needsQuote := false
	for _, seg := range sp[3:] {
		if !seg.IsIndex && strings.ContainsAny(seg.Key, ".[]") {
			needsQuote = true
			break
		}
	}
	if !needsQuote {
		return key
	}
	quoted := make(model.SourcePath, len(sp))
	copy(quoted, sp)
	for i := 3; i < len(quoted); i++ {
		if !quoted[i].IsIndex && strings.ContainsAny(quoted[i].Key, ".[]") {
			quoted[i].Key = "{{" + quoted[i].Key + "}}"
		}
	}
	return tffindings.TerraformLegacyPath(quoted)
}
