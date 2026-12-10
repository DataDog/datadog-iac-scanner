/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package scan

import (
	"context"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/DataDog/datadog-iac-scanner/pkg/analyzer"
	"github.com/DataDog/datadog-iac-scanner/pkg/engine/provider"
	"github.com/DataDog/datadog-iac-scanner/pkg/logger"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
)

func (c *Client) prepareAndAnalyzePaths(ctx context.Context) (provider.ExtractedPath, map[string]string, error) {
	contextLogger := logger.FromContext(ctx)
	if err := c.preparePaths(ctx); err != nil {
		return provider.ExtractedPath{}, nil, err
	}

	allPaths := provider.ExtractedPath{
		Path:          slices.Clone(c.ScanParams.Path),
		ExtractionMap: make(map[string]model.ExtractedPathObject),
	}
	if len(allPaths.Path) == 0 {
		return provider.ExtractedPath{}, nil, nil
	}
	platforms := c.ScanParams.GetEffectivePlatforms()
	if len(platforms) == 0 {
		return provider.ExtractedPath{}, nil, nil
	}

	a := &analyzer.Analyzer{
		RepoPath:          c.ScanParams.RepoPath,
		Paths:             allPaths.Path,
		Types:             platforms,
		Exc:               c.ScanParams.Config.IgnorePaths,
		Only:              c.ScanParams.Config.OnlyPaths,
		GitIgnoreFileName: ".gitignore",
		ExcludeGitIgnore:  c.ScanParams.ExcludeGitIgnore,
		MaxFileSize:       c.ScanParams.MaxFileSizeFlag,
		PlanDir:           model.PlanDirFromContext(ctx),
		NumWorkers:        c.ScanParams.ParallelScanFlag,
		Terragrunt:        c.ScanParams.ShouldScanTerragrunt,
		// Payload export would write rendered content to disk.
		CollectKustomizeRoots: c.collectKustomize(),
	}

	var pathTypes model.AnalyzedPaths
	var errAnalyze error
	if c.analyzerOverride != nil {
		pathTypes, errAnalyze = c.analyzerOverride(ctx)
	} else {
		pathTypes, errAnalyze = analyzePaths(ctx, a)
	}
	if errAnalyze != nil {
		return provider.ExtractedPath{}, nil, errAnalyze
	}
	if c.analyzerOverride == nil {
		planPaths, err := c.analyzePlanDir(ctx, a, allPaths.Path)
		if err != nil {
			return provider.ExtractedPath{}, nil, err
		}
		mergePlanDirPaths(&pathTypes, &planPaths)
		c.planDirFiles = planPaths.Inventory
	}

	// A repository whose Kubernetes objects exist only rendered (generators,
	// overlays without manifests) discovers no Kubernetes platform of its
	// own: prepare the Kubernetes parsers anyway when Kubernetes is scanned
	// and Kustomize roots were found, so the rendered documents are scanned.
	if c.collectKustomize() && len(pathTypes.KustomizeRoots) > 0 && !slices.Contains(pathTypes.Types, "kubernetes") {
		pathTypes.Types = append(pathTypes.Types, "kubernetes")
	}
	if len(pathTypes.Types) == 0 {
		return provider.ExtractedPath{}, nil, nil
	}

	contextLogger.Info().Msgf("Total files in the project: %d", pathTypes.TotalFiles)

	chartFilter, err := provider.ExpandPathFilter(c.ScanParams.Config.IgnorePaths, c.ScanParams.Config.OnlyPaths)
	if err != nil {
		return provider.ExtractedPath{}, nil, err
	}

	c.ScanParams.Platform = pathTypes.Types
	c.inventory.noteTooLarge(pathTypes.TooLarge)
	c.ScanParams.PreAnalysisExcludePaths = c.ScanParams.Config.IgnorePaths
	c.ScanParams.Config.IgnorePaths = pathTypes.Exc
	c.walkInventory = pathTypes.Inventory
	c.walkScopeExcludes = pathTypes.ScopeExcludes
	c.chartRoots = pathTypes.ChartRoots
	c.kustomizeRoots = pathTypes.KustomizeRoots
	c.kustomizeFileTargets = pathTypes.KustomizeFileTargets
	c.chartFilter = chartFilter
	c.reportFilter = chartFilter.WithIgnored(pathTypes.Ignored)
	if pathTypes.GitIgnored != nil {
		c.reportFilter = c.reportFilter.WithIgnoredFunc(pathTypes.GitIgnored)
	}
	c.contentCache = pathTypes.ContentCache

	return allPaths, pathTypes.FilePlatform, nil
}

// analyzePlanDir analyzes the files under --plan-dir as main does, without its path filters
// or .gitignore: they are always scanned. The scan's own output files are still left out.
func (c *Client) analyzePlanDir(ctx context.Context, main *analyzer.Analyzer, paths []string) (model.AnalyzedPaths, error) {
	roots := main.PlanDir.WalkRoots(paths)
	if len(roots) == 0 {
		return model.AnalyzedPaths{}, nil
	}
	return analyzer.Analyze(ctx, &analyzer.Analyzer{
		RepoPath:         main.RepoPath,
		Paths:            roots,
		Types:            main.Types,
		Exc:              c.outputPaths(),
		ExcludeGitIgnore: true,
		MaxFileSize:      main.MaxFileSize,
		PlanDir:          main.PlanDir,
		NumWorkers:       main.NumWorkers,
		Terragrunt:       main.Terragrunt,
	})
}

// mergePlanDirPaths adds the plan directory's analysis to the main one.
func mergePlanDirPaths(main, plan *model.AnalyzedPaths) {
	for _, t := range plan.Types {
		if !slices.Contains(main.Types, t) {
			main.Types = append(main.Types, t)
		}
	}
	listed := make(map[string]struct{}, len(main.Inventory))
	for _, p := range main.Inventory {
		listed[p] = struct{}{}
	}
	for _, p := range plan.Inventory {
		if _, ok := listed[p]; !ok {
			main.Inventory = append(main.Inventory, p)
		}
	}
	main.FilePlatform = mergeMap(main.FilePlatform, plan.FilePlatform)
	main.ContentCache = mergeMap(main.ContentCache, plan.ContentCache)
	main.TooLarge = mergeMap(main.TooLarge, plan.TooLarge)
}

func mergeMap[V any](dst, src map[string]V) map[string]V {
	if len(src) == 0 {
		return dst
	}
	if dst == nil {
		dst = make(map[string]V, len(src))
	}
	maps.Copy(dst, src)
	return dst
}

func (c *Client) preparePaths(ctx context.Context) error {
	return c.GetQueryPath(ctx)
}

// GetQueryPath resolves the queries paths.
func (c *Client) GetQueryPath(ctx context.Context) error {
	contextLogger := logger.FromContext(ctx)
	if !c.ScanParams.ChangedDefaultQueryPath {
		contextLogger.Debug().Msgf("Looking for queries in executable path and in current work directory")
		c.ScanParams.QueriesPath = []string{defaultQueryPath(c.ScanParams.QueriesPath[0])}
	}
	contextLogger.Info().Msgf("%v\n", c.ScanParams.QueriesPath)
	return nil
}

// analyzePaths will analyze the paths to scan to determine which type of queries to load
// and which files should be ignored, it then updates the types and exclude flags variables
// with the results found
func analyzePaths(ctx context.Context, a *analyzer.Analyzer) (model.AnalyzedPaths, error) {
	contextLogger := logger.FromContext(ctx)
	var err error
	var pathsFlag model.AnalyzedPaths
	excluded := make([]string, 0)

	pathsFlag, err = analyzer.Analyze(ctx, a)
	if err != nil {
		contextLogger.Err(err).Msgf("failed analyze %v", err)
		return model.AnalyzedPaths{}, err
	}

	logLoadingQueriesType(ctx, pathsFlag.Types)

	excluded = append(excluded, a.Exc...)
	excluded = append(excluded, pathsFlag.Exc...)
	pathsFlag.Exc = excluded
	return pathsFlag, nil
}

func logLoadingQueriesType(ctx context.Context, types []string) {
	contextLogger := logger.FromContext(ctx)
	if len(types) == 0 {
		contextLogger.Info().Msg("No queries were loaded")
		return
	}

	contextLogger.Info().Msgf("Loading queries of type: %s", strings.Join(types, ", "))
}

func defaultQueryPath(queriesPath string) string {
	execPath, err := os.Executable()
	if err != nil {
		return queriesPath
	}
	return filepath.Join(filepath.Dir(execPath), queriesPath)
}
