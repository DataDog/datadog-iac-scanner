/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package scan

import (
	"cmp"
	"context"
	"maps"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/rs/zerolog"

	"github.com/DataDog/datadog-iac-scanner/pkg/engine/provider"
	"github.com/DataDog/datadog-iac-scanner/pkg/logger"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	terraformParser "github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform"
	tfmodules "github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/modules"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/modules/modulegraph"
	tfresolver "github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/modules/resolver"
	tfengine "github.com/DataDog/datadog-iac-scanner/pkg/terraform/engine"
)

const (
	moduleSourceTypeGit     = "git"
	moduleSourceTypeUnknown = "unknown"

	DefaultModuleResolutionTimeout = 15 * time.Minute
)

type terraformModuleSetup struct {
	cleanup       func()
	scanPaths     []string
	remoteModules map[string]tfengine.RemoteModuleProvenance
	packageRoots  []string
}

func (c *Client) withTerraformContext(ctx context.Context) context.Context {
	ctx = tfmodules.WithLinkPlaceholderRoot(ctx, c.ScanParams.RepoPath)
	ctx = tfmodules.WithMaxConfigFileBytes(ctx, tfmodules.MaxConfigFileBytesForScan(c.ScanParams.MaxFileSizeFlag))
	return ctx
}

func (c *Client) withTerraformPackageContext(ctx context.Context, packageRoots []string) context.Context {
	return tfmodules.WithLinkPlaceholderPackages(ctx, packageRoots)
}

func (c *Client) buildTerraformHook(ctx context.Context, setup terraformModuleSetup) *tfengine.Orchestrator {
	tfHook := tfengine.NewOrchestrator()
	if len(setup.remoteModules) > 0 {
		tfHook.SetRemoteModules(setup.remoteModules)
	}
	tfHook.SetExternalModulePaths(setup.scanPaths)
	tfHook.SetAddressRegistry(c.addressRegistry)
	tfHook.SetScope(c.scope)
	tfHook.SetResourceSettings(c.ScanParams.Config.IgnoreResources.Terraform, c.ScanParams.Config.OnlyResources.Terraform)
	tfHook.SetTerraformRootVars(terraformParser.ReadExplicitVariables(ctx, c.fsys, c.ScanParams.TerraformVarsPath))
	if c.inMemory {
		tfHook.SetMergeAllow(append(append([]string{}, c.inMemoryPaths...), setup.scanPaths...))
	} else {
		tfHook.SetMergeAllow(append(append([]string{}, c.walkInventory...), setup.scanPaths...))
	}
	return tfHook
}

func (c *Client) resolveTerraformModulesForScan(
	ctx context.Context,
	paramsPlatforms []string,
	extractedPaths *provider.ExtractedPath,
	baselinePaths []string,
) (terraformModuleSetup, error) {
	if !platformsIncludeTerraform(paramsPlatforms) || !c.shouldPreScanTerraformModules(extractedPaths.Path) {
		return terraformModuleSetup{}, nil
	}

	contextLogger := logger.FromContext(ctx)
	filteredFilesSource, err := c.getFileSystemSourceProvider(ctx, extractedPaths.Path)
	if err != nil {
		return terraformModuleSetup{}, err
	}
	moduleDiscoveryPaths, err := filteredFilesSource.TerraformFiles(ctx)
	if err != nil {
		return terraformModuleSetup{}, err
	}
	moduleDiscoveryPaths = c.inScopeFolders(moduleDiscoveryPaths)
	if len(moduleDiscoveryPaths) == 0 {
		// Empty discovery paths would mean every folder.
		return terraformModuleSetup{}, nil
	}
	resolveCtx, cancel := c.moduleResolutionContext(ctx)
	defer cancel()

	chain, err := c.buildModuleResolverChain(resolveCtx, moduleDiscoveryPaths)
	if err != nil {
		return terraformModuleSetup{}, err
	}

	if c.ScanParams.TerraformModules == TerraformModulesOn {
		contextLogger.Info().Msg("Resolving remote Terraform modules...")
	}

	result := c.resolveTerraformModuleGraph(resolveCtx, extractedPaths.Path, moduleDiscoveryPaths, baselinePaths, chain)
	if result.TimedOut {
		contextLogger.Warn().Dur("timeout", c.ScanParams.ModuleResolutionTimeout).
			Msg("Terraform module resolution timed out; scanning modules resolved before the deadline")
	}
	for _, event := range result.BudgetEvents {
		contextLogger.Warn().
			Str("module_source", event.Source).
			Str("gate", event.Gate).
			Str("limit_name", event.Limit).
			Int64("limit", event.Maximum).
			Int64("measured", event.Measured).
			Int("shedding_rank", event.SheddingRank).
			Msg("Terraform module excluded by resource budget")
	}
	logModuleResolutionFailures(&contextLogger, result.Failures)
	c.inventory.noteModuleFailures(result.Failures)
	if len(result.ScanPaths) > 0 {
		contextLogger.Info().Msgf("Adding %d remote module file(s) to scan", len(result.ScanPaths))
	}
	for localPath, canonicalSource := range result.SourceMappings {
		extractedPaths.ExtractionMap[localPath] = model.ExtractedPathObject{
			Path: canonicalSource,
		}
	}
	setModuleDocumentSources(extractedPaths.ExtractionMap, result.Modules, c.ScanParams.RepoPath)
	remoteModules := make(map[string]tfengine.RemoteModuleProvenance, len(result.Modules)*3)
	packageRoots := make([]string, 0, len(result.Modules))
	for i := range result.Modules {
		module := &result.Modules[i]
		sourceType := resolvedModuleSourceType(module)
		provenance := tfengine.RemoteModuleProvenance{
			Source:          module.Source,
			ResolvedVersion: module.ResolvedVersion,
			ResolvedRef:     module.ResolvedRef,
			CanonicalSource: module.CanonicalSource,
			SourceType:      sourceType,
			ModuleRoot:      module.LocalPath,
			PackageRoot:     module.PackageRoot,
		}
		packageRoots = append(packageRoots, module.PackageRoot)
		for _, key := range []string{
			tfengine.RemoteModuleKey(module.CallerRoot, module.Source, module.Version),
			tfengine.RemoteModuleCallKey(module.CallerRoot, module.Source, module.Version, module.Name),
			tfengine.RemoteModuleCallKey(module.CallerRoot, module.Source, "", module.Name),
		} {
			remoteModules[key] = provenance
		}
	}
	return terraformModuleSetup{
		cleanup:       result.Cleanup,
		scanPaths:     result.ScanPaths,
		remoteModules: remoteModules,
		packageRoots:  packageRoots,
	}, nil
}

func setModuleDocumentSources(paths map[string]model.ExtractedPathObject, modules []modulegraph.ResolvedModule, repoRoot string) {
	type selectedModule struct {
		pkg  model.ModuleDocumentPackage
		root string
	}
	selected := make(map[string]selectedModule, len(modules))
	for i := range modules {
		module := &modules[i]
		if _, ok := paths[module.LocalPath]; !ok {
			continue
		}
		pkg := model.ModuleDocumentPackage{
			Address: model.RedactURLCredentials(module.CanonicalSource), Version: module.Version,
			Ref: module.ResolvedRef, ManifestPath: module.ManifestPath,
		}
		// Several callers can share one selected directory. For equal source
		// coordinates, use the innermost package containing that directory.
		current, ok := selected[module.LocalPath]
		order := pkg.Compare(current.pkg)
		if !ok || order < 0 || (order == 0 && len(module.PackageRoot) > len(current.root)) {
			selected[module.LocalPath] = selectedModule{pkg: pkg, root: module.PackageRoot}
		}
	}

	// Separate installations of the same source need a logical call path.
	counts := make(map[model.ModuleDocumentPackage]int, len(selected))
	hasCollision := false
	for _, module := range selected {
		counts[module.pkg]++
		hasCollision = hasCollision || counts[module.pkg] > 1
	}
	var callPaths map[string]model.ModuleDocumentCallPath
	if hasCollision {
		callPaths = modulePackageCallPaths(modules, repoRoot)
	}
	for dir, module := range selected {
		var installation model.ModuleDocumentCallPath
		if counts[module.pkg] > 1 {
			installation = callPaths[module.root]
		}
		var selectedDirectory string
		if module.root != "" {
			selectedDirectory = model.LexicalDocumentPath(dir, module.root)
		}
		paths[dir] = paths[dir].WithDocumentLocation(module.pkg, module.root, selectedDirectory, installation)
	}
}

// modulePackageCallPaths names each acquisition by the first call chain in
// lexical order among those with the fewest remote hops. Each call is relative
// to the checkout or its declaring package.
func modulePackageCallPaths(modules []modulegraph.ResolvedModule, repoRoot string) map[string]model.ModuleDocumentCallPath {
	byParent := make(map[string][]*modulegraph.ResolvedModule)
	for i := range modules {
		module := &modules[i]
		byParent[module.ParentPackageRoot] = append(byParent[module.ParentPackageRoot], module)
	}
	callPaths := map[string]model.ModuleDocumentCallPath{"": {}}
	frontier := map[string]model.ModuleDocumentCallPath{"": {}}
	for len(frontier) > 0 {
		next := make(map[string]model.ModuleDocumentCallPath)
		for parent, prefix := range frontier {
			for _, module := range byParent[parent] {
				if _, visited := callPaths[module.PackageRoot]; visited {
					continue
				}
				file := model.LexicalDocumentPath(module.CallerFile, cmp.Or(parent, repoRoot))
				callPath := prefix.WithCall(file, module.Name)
				if previous, ok := next[module.PackageRoot]; !ok || callPath.Compare(previous) < 0 {
					next[module.PackageRoot] = callPath
				}
			}
		}
		maps.Copy(callPaths, next)
		frontier = next
	}
	return callPaths
}

// maxLoggedFailureSources caps the sources listed on one aggregated failure warning.
const maxLoggedFailureSources = 5

type moduleFailureGroup struct {
	reason  string
	code    string
	detail  string
	sources []string
	seen    map[string]bool
	calls   int
}

// logModuleResolutionFailures warns once per distinct code and reason, since a
// single unreachable host or repository fails every call site that uses it.
// Each warning carries the detail of the first failure in its group. Per-call
// details stay available at debug level.
func logModuleResolutionFailures(contextLogger *zerolog.Logger, failures []modulegraph.ResolutionFailure) {
	groups := make(map[string]*moduleFailureGroup)
	for i := range failures {
		failure := &failures[i]
		contextLogger.Debug().
			Str("module_source", failure.Source).
			Str("module_name", failure.Name).
			Str("caller_file", failure.CallerFile).
			Str("reason", failure.Reason).
			Str("code", failure.Code).
			Str("detail", failure.Detail).
			Msg("Terraform module call unresolved")
		key := failure.Code + "\x00" + failure.Reason
		group, ok := groups[key]
		if !ok {
			group = &moduleFailureGroup{
				reason: failure.Reason,
				code:   failure.Code,
				detail: failure.Detail,
				seen:   make(map[string]bool),
			}
			groups[key] = group
		}
		group.calls++
		if !group.seen[failure.Source] {
			group.seen[failure.Source] = true
			group.sources = append(group.sources, failure.Source)
		}
	}
	ordered := make([]*moduleFailureGroup, 0, len(groups))
	for _, group := range groups {
		sort.Strings(group.sources)
		ordered = append(ordered, group)
	}
	sort.Slice(ordered, func(i, j int) bool {
		if ordered[i].calls != ordered[j].calls {
			return ordered[i].calls > ordered[j].calls
		}
		if ordered[i].reason != ordered[j].reason {
			return ordered[i].reason < ordered[j].reason
		}
		return ordered[i].code < ordered[j].code
	})
	for _, group := range ordered {
		sources := group.sources
		if len(sources) > maxLoggedFailureSources {
			sources = sources[:maxLoggedFailureSources]
		}
		contextLogger.Warn().
			Str("reason", group.reason).
			Str("code", group.code).
			Str("detail", group.detail).
			Strs("module_sources", sources).
			Int("module_source_count", len(group.sources)).
			Int("module_calls", group.calls).
			Msg("Terraform module resolution failed")
	}
}

func (c *Client) resolveTerraformModuleGraph(
	ctx context.Context,
	rootPaths, discoveryPaths, baselinePaths []string,
	moduleResolver tfresolver.Resolver,
) modulegraph.Result {
	packageBytes := c.ScanParams.MaxModulePackageBytes
	if packageBytes == 0 {
		packageBytes = DefaultRemoteModuleMaxPackageBytes
	}
	fileBytes := c.ScanParams.MaxModuleFileBytes
	if fileBytes == 0 {
		fileBytes = DefaultRemoteModuleMaxFileBytes
	}
	packageFiles := c.ScanParams.MaxModulePackageFiles
	if packageFiles == 0 {
		packageFiles = DefaultRemoteModuleMaxPackageFiles
	}
	return modulegraph.Resolve(ctx, &modulegraph.Request{
		RootPaths:      rootPaths,
		DiscoveryPaths: discoveryPaths,
		Resolver:       moduleResolver,
		MaxDepth:       c.ScanParams.ModuleMaxDepth,
		ResourceLimits: tfresolver.ResourceLimits{
			MaxPackageBytes: packageBytes,
			MaxFileBytes:    fileBytes,
			MaxPackageFiles: packageFiles,
			MaxTotalBytes:   c.ScanParams.MaxModuleBytesTotal,
		},
		BaselinePaths:      baselinePaths,
		TotalParseBytes:    c.ScanParams.MaxModuleParseBytes,
		MaxConfigFileBytes: tfmodules.MaxConfigFileBytesForScan(c.ScanParams.MaxFileSizeFlag),
		FS:                 c.fsys,
	})
}

// resolvedModuleSourceType keeps the type detected from the declared source. A resolved Git ref only
// classifies otherwise unknown sources, since registry downloads may be Git-backed and must stay
// registry modules so their semver, not the commit SHA, is reported.
func resolvedModuleSourceType(module *modulegraph.ResolvedModule) string {
	sourceType, _ := tfmodules.DetectModuleSourceType(module.Source)
	if sourceType == moduleSourceTypeUnknown && module.ResolvedRef != "" {
		return moduleSourceTypeGit
	}
	return sourceType
}

func (c *Client) moduleResolutionContext(ctx context.Context) (context.Context, context.CancelFunc) {
	if timeout := c.ScanParams.ModuleResolutionTimeout; timeout > 0 {
		return context.WithTimeout(ctx, timeout)
	}
	return ctx, func() {}
}

func (c *Client) shouldPreScanTerraformModules(_ []string) bool {
	return c.ScanParams.TerraformModules == TerraformModulesOn
}

func (c *Client) buildModuleResolverChain(
	ctx context.Context, moduleDiscoveryPaths []string,
) (*tfresolver.ChainResolver, error) {
	var manifest *tfresolver.Manifest
	if c.ScanParams.RemoteModulesManifestPath != "" {
		var err error
		manifest, err = tfresolver.LoadManifest(ctx, c.ScanParams.RemoteModulesManifestPath)
		if err != nil {
			return nil, err
		}
	}

	cacheBytes := c.ScanParams.MaxModuleCacheBytes
	if cacheBytes == 0 {
		cacheBytes = DefaultRemoteModuleMaxCacheBytes
	}
	return tfresolver.NewDefaultChain(ctx, &tfresolver.DefaultChainConfig{
		DiscoveryPaths: moduleDiscoveryPaths,
		Manifest:       manifest,
		FetchRemote: c.ScanParams.TerraformModules == TerraformModulesOn &&
			!c.ScanParams.NetworkIsolation,
		FetchTimeout:  c.ScanParams.ModuleFetchTimeout,
		HostAllowlist: c.ScanParams.RemoteModulesHostAllowlist,
		CacheRoot:     c.ScanParams.RemoteModulesCacheDir,
		MaxCacheBytes: cacheBytes,
	})
}

func platformsIncludeTerraform(platforms []string) bool {
	for _, p := range platforms {
		if strings.EqualFold(p, "terraform") {
			return true
		}
	}
	return false
}

// inScopeFolders keeps the files of the folders holding a file the global path filters keep: a
// folder of excluded files is not evaluated, so its module calls are not resolved.
func (c *Client) inScopeFolders(files []string) []string {
	if c.scope == nil {
		return files
	}
	live := make(map[string]bool)
	for _, f := range files {
		if !c.scope.Excludes(f) {
			live[filepath.Dir(f)] = true
		}
	}
	return slices.DeleteFunc(files, func(f string) bool { return !live[filepath.Dir(f)] })
}
