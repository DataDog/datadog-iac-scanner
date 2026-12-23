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
	"github.com/DataDog/datadog-iac-scanner/pkg/platforms"
	"github.com/DataDog/datadog-iac-scanner/pkg/scope"
	"github.com/DataDog/datadog-iac-scanner/pkg/utils"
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
	scanPlatforms := c.ScanParams.GetEffectivePlatforms()
	if len(scanPlatforms) == 0 {
		return provider.ExtractedPath{}, nil, nil
	}

	a := &analyzer.Analyzer{
		RepoPath:          c.ScanParams.RepoPath,
		Paths:             allPaths.Path,
		Types:             scanPlatforms,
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
		planPaths, exempt, err := c.analyzePlanDir(ctx, a, allPaths.Path, &pathTypes)
		if err != nil {
			return provider.ExtractedPath{}, nil, err
		}
		mergePlanDirPaths(&pathTypes, &planPaths)
		c.planDirFiles = exempt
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

	// The configuration's path filters apply to findings: every file is parsed for context.
	pathFilter, err := provider.ExpandPathFilter(c.ScanParams.Config.IgnorePaths, c.ScanParams.Config.OnlyPaths)
	if err != nil {
		return provider.ExtractedPath{}, nil, err
	}
	ignoreFilter, err := provider.ExpandPathFilter(c.ScanParams.Config.IgnorePaths, nil)
	if err != nil {
		return provider.ExtractedPath{}, nil, err
	}
	skipped := pathFilter.WithIgnored(pathTypes.Ignored)
	if pathTypes.GitIgnored != nil {
		skipped = skipped.WithIgnoredFunc(pathTypes.GitIgnored)
	}
	c.scope = scope.New(pathFilter, ignoreFilter, skipped, model.PlanDirFromContext(ctx), c.ScanParams.RepoPath)
	c.scope.SetRenderFilter(pathFilter)

	c.ScanParams.Platform = pathTypes.Types
	c.ScanParams.PreAnalysisExcludePaths = c.ScanParams.Config.IgnorePaths
	c.ScanParams.Config.IgnorePaths = pathTypes.Exc
	c.walkInventory = pathTypes.Inventory
	c.walkScopeExcludes = pathTypes.ScopeExcludes
	c.chartRoots = pathTypes.ChartRoots
	c.kustomizeRoots = pathTypes.KustomizeRoots
	c.kustomizeFileTargets = pathTypes.KustomizeFileTargets
	c.inventory.noteTooLarge(inScope(pathTypes.TooLarge, c.scope))
	c.contentCache = pathTypes.ContentCache

	return allPaths, pathTypes.FilePlatform, nil
}

// planExtension is the extension of the Terraform plans the plan pass looks for.
const planExtension = ".json"

// analyzePlanDir analyzes the Terraform plans, and the CDK assembly templates when the scan reads
// them, under --plan-dir that main left out: no path
// filter or .gitignore drops them. Files main lists and the scan's own outputs are skipped.
// exempt also holds the plans main lists there, which the file provider may still match by
// another spelling.
func (c *Client) analyzePlanDir(
	ctx context.Context, main *analyzer.Analyzer, paths []string, mainPaths *model.AnalyzedPaths,
) (plans model.AnalyzedPaths, exempt []string, err error) {
	roots := main.PlanDir.WalkRoots(paths)
	if len(roots) == 0 {
		return model.AnalyzedPaths{}, nil, nil
	}
	outputs := sameFileSet(c.outputPaths())
	isPlan := planDirFile(model.CloudFormationJSONFromContext(ctx).Assemblies)
	rootSet := make(map[string]struct{}, len(roots))
	for _, r := range roots {
		rootSet[model.PathKey(r)] = struct{}{}
	}
	known := make(map[string]struct{}, len(mainPaths.Inventory))
	for _, p := range mainPaths.Inventory {
		known[p] = struct{}{}
		if isPlan(p, mainPaths.FilePlatform[p]) && withinAny(rootSet, p) && !outputs(p) {
			exempt = append(exempt, p)
		}
	}
	plan, err := analyzer.Analyze(ctx, &analyzer.Analyzer{
		RepoPath:         main.RepoPath,
		Paths:            roots,
		Types:            main.Types,
		ExcludeGitIgnore: true,
		MaxFileSize:      main.MaxFileSize,
		PlanDir:          main.PlanDir,
		NumWorkers:       main.NumWorkers,
		Skip: func(path string) bool {
			if _, ok := known[filepath.ToSlash(path)]; ok || utils.ExtensionFromPath(path) != planExtension {
				return true
			}
			return outputs(path)
		},
	})
	if err != nil {
		return model.AnalyzedPaths{}, nil, err
	}
	plans = model.AnalyzedPaths{FilePlatform: map[string]string{}, ContentCache: map[string][]byte{}}
	for _, p := range plan.Inventory {
		if !isPlan(p, plan.FilePlatform[p]) {
			continue
		}
		platform := plan.FilePlatform[p]
		plans.Inventory = append(plans.Inventory, p)
		plans.FilePlatform[p] = platform
		if content, ok := plan.ContentCache[p]; ok {
			plans.ContentCache[p] = content
		}
		if !slices.Contains(plans.Types, platform) {
			plans.Types = append(plans.Types, platform)
		}
	}
	return plans, append(exempt, plans.Inventory...), nil
}

// planDirFile reports whether a file of the plan directory is scanned: a Terraform plan, or with
// assemblies read, the CloudFormation template of a CDK assembly staged there.
func planDirFile(assemblies bool) func(path, platform string) bool {
	return func(path, platform string) bool {
		return utils.ExtensionFromPath(path) == planExtension &&
			(platform == platforms.Terraform || assemblies && platform == platforms.CloudFormation)
	}
}

// withinAny reports whether the slash path p is one of roots, keyed by model.PathKey, or lies below one.
func withinAny(roots map[string]struct{}, p string) bool {
	for dir := filepath.FromSlash(p); ; {
		if _, ok := roots[model.PathKey(dir)]; ok {
			return true
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return false
		}
		dir = parent
	}
}

// sameFileSet reports whether a path names the same file as one of paths, by any spelling.
func sameFileSet(paths []string) func(string) bool {
	var infos []os.FileInfo
	for _, p := range paths {
		if info, err := os.Stat(p); err == nil {
			infos = append(infos, info)
		}
	}
	return func(path string) bool {
		if len(infos) == 0 {
			return false
		}
		info, err := os.Stat(path)
		return err == nil && slices.ContainsFunc(infos, func(o os.FileInfo) bool { return os.SameFile(o, info) })
	}
}

// mergePlanDirPaths adds the plan directory's Terraform plans to the main analysis.
func mergePlanDirPaths(main, plan *model.AnalyzedPaths) {
	if len(plan.Inventory) == 0 {
		return
	}
	for _, platform := range plan.Types {
		if !slices.Contains(main.Types, platform) {
			main.Types = append(main.Types, platform)
		}
	}
	main.Inventory = append(main.Inventory, plan.Inventory...)
	main.FilePlatform = mergeMap(main.FilePlatform, plan.FilePlatform)
	main.ContentCache = mergeMap(main.ContentCache, plan.ContentCache)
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

// analyzePaths runs the analyzer and adds the configured excludes to the paths it excluded.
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

// inScope returns the entries of files whose path s keeps; files when it is nil.
func inScope(files map[string]string, s *scope.Scope) map[string]string {
	if s == nil {
		return files
	}
	kept := make(map[string]string, len(files))
	for path, v := range files {
		if !s.Excludes(path) {
			kept[path] = v
		}
	}
	return kept
}
