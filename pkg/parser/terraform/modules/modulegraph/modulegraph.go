/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package modulegraph

import (
	"context"
	"errors"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/DataDog/datadog-iac-scanner/internal/pathutil"
	"github.com/DataDog/datadog-iac-scanner/pkg/logger"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	tfmodules "github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/modules"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/modules/resolver"
	"github.com/DataDog/datadog-iac-scanner/pkg/tfpath"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
	"golang.org/x/sync/errgroup"
	"golang.org/x/sync/singleflight"
)

const (
	seedGroupConcurrencyFactor = 4
	sourceTypeRegistry         = "registry"
)

type Request struct {
	RootPaths       []string
	DiscoveryPaths  []string
	Resolver        resolver.Resolver
	MaxDepth        int
	ResourceLimits  resolver.ResourceLimits
	BaselinePaths   []string
	TotalParseBytes int64
	// MaxConfigFileBytes skips module calls in configuration files the scan will
	// not parse (see tfmodules.MaxConfigFileBytesForScan). Zero or negative
	// reads every file.
	MaxConfigFileBytes int64
	// FS owns repository inputs. Resolver-acquired packages are explicitly disk-backed.
	FS vfs.FS
	// ExtraCalls are remote module calls declared outside Terraform files, such
	// as Terragrunt units. Each is resolved as a call its FileName makes at depth 0.
	ExtraCalls []tfmodules.ParsedModule
}

type ResolvedModule struct {
	CallerRoot        string
	CallerFile        string
	CallerLine        int
	CallerEndLine     int
	Source            string
	Version           string
	ResolvedVersion   string
	ResolvedRef       string
	ManifestPath      string
	Name              string
	LocalPath         string
	PackageRoot       string
	ParentPackageRoot string
	Depth             int
	CanonicalSource   string

	RegistryGitDirectory resolver.ModuleDirectoryIdentity
}

type Result struct {
	ScanPaths            []string
	Modules              []ResolvedModule
	Stats                []ModuleStat
	Failures             []ResolutionFailure
	SourceMappings       map[string]string
	BudgetEvents         []BudgetEvent
	BaselineParseBytes   int64
	ModuleAdmissionBytes int64
	TimedOut             bool
	Cleanup              func()
}

type BudgetEvent struct {
	Source       string
	Gate         string
	Limit        string
	Maximum      int64
	Measured     int64
	SheddingRank int
}

type ResolutionFailure struct {
	CallerRoot        string
	CallerFile        string
	CallerPackageRoot string
	CallerLine        int
	CallerEndLine     int
	Source            string
	Version           string
	Name              string
	Reason            string
	// Code classifies the failure (resolver.ClassifyFailure). Detail holds what
	// Reason leaves out, bounded and redacted.
	Code   string
	Detail string
}

// Terminal outcomes for ModuleStat. One sample is recorded per unique module
// identity: a module declared by several callers, or reached again in a deeper
// frontier, is counted exactly once (K9CODESEC-5303).
const (
	ModuleOutcomeResolved   = "resolved"
	ModuleOutcomeUnresolved = "unresolved"
	ModuleOutcomeUnfetched  = "unfetched"
)

// ModuleStat is one terminal telemetry sample for a unique remote module
// identity. Source carries the resolver origin (registry, git, git_http,
// git_local, prefetched, ...) and never the raw module source; FailureCode
// carries the bounded resolver.ClassifyFailure taxonomy, never error text.
type ModuleStat struct {
	Source      string `json:"source_type"`
	Outcome     string `json:"outcome"`
	Cache       string `json:"cache,omitempty"`
	DurationMS  int64  `json:"duration_ms"`
	FailureCode string `json:"failure_code,omitempty"`
}

// moduleStatFor builds the terminal sample for one module identity from the
// outcome of its single resolution attempt. The detected source type is the
// fallback attribution; a resolver-provided origin wins because it names the
// concrete transport that produced the package.
func moduleStatFor(mod *tfmodules.ParsedModule, resolution *resolver.Resolution, err error, duration time.Duration) ModuleStat {
	stat := ModuleStat{DurationMS: duration.Milliseconds()}
	if st, _ := tfmodules.DetectModuleSourceType(mod.Source); st != "" {
		stat.Source = st
	}
	if resolution.Origin != "" {
		stat.Source = resolution.Origin
	}
	stat.Cache = resolution.Cache
	if err == nil {
		stat.Outcome = ModuleOutcomeResolved
		return stat
	}
	stat.Outcome = ModuleOutcomeUnresolved
	stat.FailureCode = resolver.ClassifyFailure(err)
	return stat
}

// moduleStatShed builds the sample for a module identity that was never
// fetched because the acquisition budget was already exhausted.
func moduleStatShed(mod *tfmodules.ParsedModule) ModuleStat {
	stat := ModuleStat{
		Outcome:     ModuleOutcomeUnfetched,
		FailureCode: resolver.FailureBudgetExceeded,
	}
	if st, _ := tfmodules.DetectModuleSourceType(mod.Source); st != "" {
		stat.Source = st
	}
	return stat
}

// moduleStatAborted builds the sample for a module identity whose acquisition
// never started because the resolution context expired mid-frontier.
func moduleStatAborted(mod *tfmodules.ParsedModule, err error) ModuleStat {
	stat := ModuleStat{
		Outcome:     ModuleOutcomeUnresolved,
		FailureCode: resolver.ClassifyFailure(err),
	}
	if st, _ := tfmodules.DetectModuleSourceType(mod.Source); st != "" {
		stat.Source = st
	}
	return stat
}

type resolvedEntry struct {
	res resolver.Resolution
	err error
}

type remoteModuleGroup struct {
	representative *tfmodules.ParsedModule
	callers        []*tfmodules.ParsedModule
	callerDepths   []int
	// depth is the shallowest caller depth; the resolved package is walked from it.
	depth             int
	parentPackageRoot string
}

type walkerSnapshot struct {
	paths          []string
	modules        []ResolvedModule
	sourceMappings map[string]string
	cleanups       []func()
	budgetEvents   []BudgetEvent
	failures       []ResolutionFailure
	stats          []ModuleStat
}

type visitedSet struct {
	mu    sync.Mutex
	paths map[string]moduleDirectoryOwner
}

type moduleDirectoryOwner struct {
	source           string
	requestedVersion string
	resolvedVersion  string
	identity         resolver.ModuleDirectoryIdentity
	local            bool
	depth            int
}

type moduleCallSite struct {
	file, name, packageRoot string
	line                    int
}

// resolutionCache memoises each graph resolution identity across frontiers,
// including selection failures, so repeated calls reuse the selected module
// and its accounting. The resolver's scan package table owns versioned HTTP
// acquisitions. The graph accounts for other packages and collects cleanup
// callbacks when those resolvers return them.
type resolutionCache struct {
	mu      sync.RWMutex
	entries map[string]resolvedEntry
}

type resultCollector struct {
	mu             sync.RWMutex
	paths          []string
	modules        []ResolvedModule
	moduleIndices  map[moduleCallSite]int
	sourceMappings map[string]string
	cleanups       []func()
	budgetEvents   []BudgetEvent
	failures       []ResolutionFailure
	seenFailures   map[ResolutionFailure]struct{}
	stats          []ModuleStat
}

type moduleParseCache struct {
	mu      sync.RWMutex
	entries map[string]map[string]tfmodules.ParsedModule
}

type traversalPackage struct {
	root             string
	identity         string
	requestedVersion string
	resolvedVersion  string
}

type pendingTraversal struct {
	seed            string
	repoAllowedDirs map[string]map[string]bool
	depth           int
	pkg             traversalPackage
}

type pendingTraversalCollector struct {
	mu      sync.Mutex
	entries map[string]pendingTraversal
}

type walker struct {
	visited          visitedSet
	resolutions      resolutionCache
	results          resultCollector
	parseCache       moduleParseCache
	pending          pendingTraversalCollector
	parseSem         chan struct{}
	sf               singleflight.Group
	measureSF        singleflight.Group
	resolver         resolver.Resolver
	budget           *resolver.ResourceBudget
	measurePackages  bool
	deferExpansion   bool
	admissionBytes   int64
	acquisitionBytes int64
	acquisitionBase  int64
	maxDepth         int
	fsys             vfs.FS
}

func Resolve(ctx context.Context, request *Request) Result {
	result := Result{
		SourceMappings: make(map[string]string),
		Cleanup:        func() {},
	}
	if request == nil || request.MaxDepth <= 0 || request.Resolver == nil {
		return result
	}
	ctx = pathutil.WithResolvedPathCache(ctx)
	ctx = tfmodules.WithMaxConfigFileBytes(ctx, request.MaxConfigFileBytes)
	budget := resolver.NewResourceBudget(request.ResourceLimits)
	ctx = resolver.WithResourceBudget(ctx, budget)
	ctx, cleanupPackages := resolver.WithScanPackages(ctx)
	moduleMaximum, baselineBytes, enforceAdmission := moduleAdmissionLimit(request)

	fsys := request.FS
	if fsys == nil {
		fsys = vfs.DiskFS{}
	}
	w := &walker{
		visited: visitedSet{
			paths: make(map[string]moduleDirectoryOwner),
		},
		resolutions: resolutionCache{
			entries: make(map[string]resolvedEntry),
		},
		results: resultCollector{
			sourceMappings: make(map[string]string),
		},
		parseCache: moduleParseCache{
			entries: make(map[string]map[string]tfmodules.ParsedModule),
		},
		pending: pendingTraversalCollector{
			entries: make(map[string]pendingTraversal),
		},
		parseSem:         make(chan struct{}, max(1, runtime.GOMAXPROCS(0))),
		resolver:         request.Resolver,
		budget:           budget,
		measurePackages:  request.ResourceLimits.Enabled() || request.TotalParseBytes > 0,
		deferExpansion:   enforceAdmission,
		admissionBytes:   moduleMaximum,
		acquisitionBytes: acquisitionAllowance(moduleMaximum),
		maxDepth:         request.MaxDepth,
		fsys:             fsys,
	}
	if enforceAdmission {
		w.acquisitionBase = budget.TotalUsage().Bytes
	}
	seedGroups, repositoryGroups := w.seedGroups(ctx, request.RootPaths, request.DiscoveryPaths)

	g, gCtx := errgroup.WithContext(ctx)
	g.SetLimit(max(1, runtime.GOMAXPROCS(0)*seedGroupConcurrencyFactor))
	for seedDir, allowedFiles := range seedGroups {
		g.Go(func() error {
			w.traverse(gCtx, seedDir, allowedFiles, repositoryGroups, 0, traversalPackage{})
			return nil
		})
	}
	if extra := extraRemoteCalls(request.ExtraCalls); len(extra) > 0 {
		g.Go(func() error {
			w.traverseRemoteModules(gCtx, extra, repositoryGroups, "")
			return nil
		})
	}
	_ = g.Wait()
	if enforceAdmission {
		w.expandAdmittedPackages(ctx, moduleMaximum)
	}

	snapshot := w.results.snapshot()
	shedToTotalLimit(&snapshot, budget, moduleMaximum, enforceAdmission)
	mapPackageDirectories(&snapshot)
	result.ScanPaths = snapshot.paths
	result.Modules = snapshot.modules
	result.Stats = snapshot.stats
	result.Failures = snapshot.failures
	result.SourceMappings = snapshot.sourceMappings
	result.BudgetEvents = snapshot.budgetEvents
	result.BaselineParseBytes = baselineBytes
	result.ModuleAdmissionBytes = moduleMaximum
	result.TimedOut = errors.Is(ctx.Err(), context.DeadlineExceeded)

	sortResult(&result)
	var once sync.Once
	result.Cleanup = func() {
		once.Do(func() {
			for _, cleanup := range snapshot.cleanups {
				cleanup()
			}
			cleanupPackages()
		})
	}
	return result
}

// sortResult imposes the deterministic ordering Resolve guarantees: paths,
// then each per-module collection, under a fixed comparison key so concurrent
// walkers always produce byte-identical results (K9CODESEC-5292).
func sortResult(result *Result) {
	sort.Strings(result.ScanPaths)
	sort.Slice(result.Modules, func(i, j int) bool {
		left, right := result.Modules[i], result.Modules[j]
		return strings.Join([]string{left.CallerRoot, left.Source, left.Version, left.Name}, "\x00") <
			strings.Join([]string{right.CallerRoot, right.Source, right.Version, right.Name}, "\x00")
	})
	sort.Slice(result.Failures, func(i, j int) bool {
		left, right := result.Failures[i], result.Failures[j]
		if left.CallerFile != right.CallerFile {
			return left.CallerFile < right.CallerFile
		}
		if left.CallerLine != right.CallerLine {
			return left.CallerLine < right.CallerLine
		}
		if left.Source != right.Source {
			return left.Source < right.Source
		}
		return left.Name < right.Name
	})
	sort.Slice(result.Stats, func(i, j int) bool {
		left, right := result.Stats[i], result.Stats[j]
		if left.Source != right.Source {
			return left.Source < right.Source
		}
		if left.Outcome != right.Outcome {
			return left.Outcome < right.Outcome
		}
		if left.FailureCode != right.FailureCode {
			return left.FailureCode < right.FailureCode
		}
		if left.Cache != right.Cache {
			return left.Cache < right.Cache
		}
		return left.DurationMS < right.DurationMS
	})
	sort.Slice(result.BudgetEvents, func(i, j int) bool {
		left, right := result.BudgetEvents[i], result.BudgetEvents[j]
		if left.SheddingRank != right.SheddingRank {
			return left.SheddingRank < right.SheddingRank
		}
		return strings.Join([]string{left.Source, left.Gate, left.Limit}, "\x00") <
			strings.Join([]string{right.Source, right.Gate, right.Limit}, "\x00")
	})
}

func (w *walker) expandAdmittedPackages(ctx context.Context, maximum int64) {
	var deferred []pendingTraversal
	for {
		for _, traversal := range deferred {
			w.pending.add(&traversal)
		}
		pending := w.pending.drain()
		if len(pending) == 0 {
			return
		}

		snapshot := w.results.snapshot()
		shedToTotalLimit(&snapshot, w.budget, maximum, true)
		accepted := make(map[string]bool, len(snapshot.modules))
		for i := range snapshot.modules {
			accepted[filepath.Clean(snapshot.modules[i].PackageRoot)] = true
		}
		admitted, rejected := partitionPendingTraversals(pending, accepted)
		if len(admitted) == 0 {
			return
		}
		deferred = rejected

		g, gCtx := errgroup.WithContext(ctx)
		g.SetLimit(max(1, resolver.FetchConcurrency))
		for _, traversal := range admitted {
			g.Go(func() error {
				w.traverse(
					gCtx,
					traversal.seed,
					nil,
					traversal.repoAllowedDirs,
					traversal.depth,
					traversal.pkg,
				)
				return nil
			})
		}
		_ = g.Wait()
	}
}

func partitionPendingTraversals(
	pending []pendingTraversal, accepted map[string]bool,
) (admitted, rejected []pendingTraversal) {
	admitted = make([]pendingTraversal, 0, len(pending))
	rejected = make([]pendingTraversal, 0, len(pending))
	for _, traversal := range pending {
		if accepted[filepath.Clean(traversal.pkg.root)] {
			admitted = append(admitted, traversal)
		} else {
			rejected = append(rejected, traversal)
		}
	}
	sort.Slice(admitted, func(i, j int) bool {
		left, right := admitted[i], admitted[j]
		if left.depth != right.depth {
			return left.depth < right.depth
		}
		if left.pkg.root != right.pkg.root {
			return left.pkg.root < right.pkg.root
		}
		return left.seed < right.seed
	})
	return admitted, rejected
}

func (w *walker) parseModulesInDir(
	ctx context.Context, dir string, allowedFiles map[string]bool, packageRoot string,
) map[string]tfmodules.ParsedModule {
	ctx = tfmodules.WithLinkPlaceholderRoot(ctx, packageRoot)
	key := filepath.Clean(dir) + "\x00" + filepath.Clean(packageRoot) + "\x00" + allowedFilesCacheKey(allowedFiles)

	if mods, ok := w.parseCache.get(key); ok {
		return mods
	}
	if err := ctx.Err(); err != nil {
		return nil
	}

	fsys := w.fsys
	if packageRoot != "" {
		// Acquired packages are materialized by the disk resolver.
		fsys = vfs.DiskFS{}
	}
	files, err := tfmodules.LoadTFFilesFromDir(ctx, fsys, dir, tfmodules.LoadOptions{
		PackageRoot: packageRoot, ModuleCallFiles: allowedFiles, MaxBytes: tfmodules.MaxConfigFileBytesFromContext(ctx),
	})
	if err != nil {
		return nil
	}
	if len(files) == 0 {
		empty := map[string]tfmodules.ParsedModule{}
		w.parseCache.set(key, empty)
		return empty
	}

	var parsed map[string]tfmodules.ParsedModule
	parseErr := w.withParseSlot(ctx, func() error {
		var slotErr error
		parsed, slotErr = tfmodules.ParseTerraformModulesFromFiles(ctx, fsys, files, allowedFiles)
		return slotErr
	})
	if parseErr != nil || ctx.Err() != nil {
		return nil
	}
	if parsed == nil {
		parsed = map[string]tfmodules.ParsedModule{}
	}
	w.parseCache.set(key, parsed)
	return parsed
}

func allowedFilesCacheKey(allowed map[string]bool) string {
	if allowed == nil {
		return "all"
	}
	paths := make([]string, 0, len(allowed))
	for path := range allowed {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	return strings.Join(paths, "\x00")
}

func visitKey(localPath, packageRoot string) string {
	return filepath.Clean(localPath) + "\x00" + filepath.Clean(packageRoot)
}

func (s *visitedSet) tryAdd(localPath, packageRoot string, owner *moduleDirectoryOwner, depth int) (moduleDirectoryOwner, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := visitKey(localPath, packageRoot)
	if previous, ok := s.paths[key]; ok {
		return previous, false
	}
	visit := *owner
	visit.depth = depth
	s.paths[key] = visit
	return moduleDirectoryOwner{}, true
}

func (s *visitedSet) visitLocal(localPath, packageRoot string, owner *moduleDirectoryOwner, depth int) (first, expand bool) {
	previous, added := s.tryAdd(localPath, packageRoot, owner, depth)
	if added {
		return true, true
	}
	return false, previous.identity.Package == owner.identity.Package && s.revisit(localPath, packageRoot, depth)
}

// revisit allows a shallower path to expand an already owned directory.
func (s *visitedSet) revisit(localPath, packageRoot string, depth int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := visitKey(localPath, packageRoot)
	owner := s.paths[key]
	if owner.depth <= depth {
		return false
	}
	owner.depth = depth
	s.paths[key] = owner
	return true
}

func (c *resultCollector) addPaths(paths ...string) {
	if len(paths) == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.paths = append(c.paths, paths...)
}

func (c *resultCollector) addResolvedModule(
	mod *tfmodules.ParsedModule, resolution *resolver.Resolution, parentPackageRoot string, depth int,
) {
	c.mu.Lock()
	defer c.mu.Unlock()
	key := moduleCallSite{file: mod.FileName, name: mod.Name, packageRoot: parentPackageRoot, line: mod.DefLine}
	if index, exists := c.moduleIndices[key]; exists {
		c.modules[index].Depth = min(c.modules[index].Depth, depth)
		return
	}
	if c.moduleIndices == nil {
		c.moduleIndices = make(map[moduleCallSite]int)
	}
	c.moduleIndices[key] = len(c.modules)
	c.modules = append(c.modules, ResolvedModule{
		CallerRoot:        moduleCallRoot(mod),
		CallerFile:        mod.FileName,
		CallerLine:        mod.DefLine,
		CallerEndLine:     mod.DefEndLine,
		Source:            mod.Source,
		Version:           mod.Version,
		ResolvedVersion:   resolution.ResolvedVersion,
		ResolvedRef:       resolution.ResolvedRef,
		ManifestPath:      resolution.ManifestPath,
		Name:              mod.Name,
		LocalPath:         resolution.LocalPath,
		PackageRoot:       resolution.PackageRoot,
		ParentPackageRoot: parentPackageRoot,
		Depth:             depth,
		CanonicalSource:   canonicalModuleURL(mod.Source, resolution.ResolvedVersion),

		RegistryGitDirectory: resolution.RegistryGitDirectory,
	})
}

func (c *resultCollector) addSourceMapping(localPath, source string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if previous, ok := c.sourceMappings[localPath]; !ok || source < previous {
		c.sourceMappings[localPath] = source
	}
}

func (c *resultCollector) addCleanup(cleanup func()) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.cleanups = append(c.cleanups, cleanup)
}

func (c *resultCollector) addBudgetEvent(source string, budgetErr *resolver.BudgetExceededError) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.budgetEvents = append(c.budgetEvents, BudgetEvent{
		Source:   source,
		Gate:     budgetErr.Gate,
		Limit:    budgetErr.Limit,
		Maximum:  budgetErr.Maximum,
		Measured: budgetErr.Measured,
	})
}

func (c *resultCollector) addModuleStat(stat ModuleStat) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.stats = append(c.stats, stat)
}

func (c *resultCollector) addResolutionFailure(
	mod *tfmodules.ParsedModule, callerPackageRoot string, err error,
) {
	if mod == nil || err == nil {
		return
	}
	reason := err.Error()
	if unresolved, ok := err.(*tfmodules.UnresolvedError); ok { //nolint:errorlint
		reason = unresolved.Reason
	}
	var detail string
	var unresolved *tfmodules.UnresolvedError
	if errors.As(err, &unresolved) {
		detail = unresolved.Detail
	}
	failure := ResolutionFailure{
		CallerRoot:        moduleCallRoot(mod),
		CallerFile:        mod.FileName,
		CallerPackageRoot: callerPackageRoot,
		CallerLine:        mod.DefLine,
		CallerEndLine:     mod.DefEndLine,
		Source:            model.RedactURLCredentials(mod.Source),
		Version:           mod.Version,
		Name:              mod.Name,
		Reason:            model.RedactURLCredentials(reason),
		Code:              resolver.ClassifyFailure(err),
		Detail:            tfmodules.FailureDetail(detail),
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, seen := c.seenFailures[failure]; seen {
		return
	}
	if c.seenFailures == nil {
		c.seenFailures = make(map[ResolutionFailure]struct{})
	}
	c.seenFailures[failure] = struct{}{}
	c.failures = append(c.failures, failure)
}

func (c *resultCollector) snapshot() walkerSnapshot {
	c.mu.RLock()
	defer c.mu.RUnlock()
	sourceMappings := make(map[string]string, len(c.sourceMappings))
	for localPath, source := range c.sourceMappings {
		sourceMappings[localPath] = source
	}
	return walkerSnapshot{
		paths:          append([]string(nil), c.paths...),
		modules:        append([]ResolvedModule(nil), c.modules...),
		sourceMappings: sourceMappings,
		cleanups:       append([]func(){}, c.cleanups...),
		budgetEvents:   append([]BudgetEvent(nil), c.budgetEvents...),
		failures:       append([]ResolutionFailure(nil), c.failures...),
		stats:          append([]ModuleStat(nil), c.stats...),
	}
}

func (c *resolutionCache) get(resolveID string) (resolvedEntry, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	entry, ok := c.entries[resolveID]
	return entry, ok
}

func (c *resolutionCache) set(resolveID string, entry *resolvedEntry) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries[resolveID] = *entry
}

// setIfAbsent stores entry unless resolveID already has one, and reports
// whether it did, so concurrent frontiers record an identity only once.
func (c *resolutionCache) setIfAbsent(resolveID string, entry *resolvedEntry) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.entries[resolveID]; ok {
		return false
	}
	c.entries[resolveID] = *entry
	return true
}

func (c *moduleParseCache) get(key string) (map[string]tfmodules.ParsedModule, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	mods, ok := c.entries[key]
	return mods, ok
}

func (c *moduleParseCache) set(key string, mods map[string]tfmodules.ParsedModule) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries[key] = mods
}

func (c *pendingTraversalCollector) add(traversal *pendingTraversal) {
	c.mu.Lock()
	defer c.mu.Unlock()
	key := visitKey(traversal.seed, traversal.pkg.root)
	if previous, exists := c.entries[key]; !exists || traversal.depth < previous.depth {
		c.entries[key] = *traversal
	}
}

func (c *pendingTraversalCollector) drain() []pendingTraversal {
	c.mu.Lock()
	defer c.mu.Unlock()
	entries := make([]pendingTraversal, 0, len(c.entries))
	for _, traversal := range c.entries {
		entries = append(entries, traversal)
	}
	clear(c.entries)
	return entries
}

func (w *walker) resolveRemote(
	ctx context.Context, mod *tfmodules.ParsedModule,
) (resolver.Resolution, bool, error) {
	resolveID := remoteResolveIdentity(mod)

	if entry, ok := w.resolutions.get(resolveID); ok {
		return entry.res, true, entry.err
	}

	value, err, shared := w.sf.Do(resolveID, func() (interface{}, error) {
		if entry, ok := w.resolutions.get(resolveID); ok {
			return entry.res, entry.err
		}

		started := time.Now()
		resolution, resolveErr := w.resolver.Resolve(ctx, mod)
		resolveDuration := time.Since(started)
		if resolveErr == nil && resolution.PackageRoot == "" && resolution.LocalPath != "" {
			resolution.PackageRoot = resolution.LocalPath
		}
		if resolveErr != nil {
			var budgetErr *resolver.BudgetExceededError
			if errors.As(resolveErr, &budgetErr) {
				w.results.addBudgetEvent(mod.Source, budgetErr)
			}
		}
		if resolveErr == nil {
			resolveErr = w.accountPackage(ctx, mod.Source, &resolution)
		}
		w.results.addModuleStat(moduleStatFor(mod, &resolution, resolveErr, resolveDuration))
		// Cache unconditionally, including under an expired context: the entry
		// carries its error, and skipping the cache would let a later frontier
		// re-resolve the same identity and emit a duplicate telemetry sample.
		w.resolutions.set(resolveID, &resolvedEntry{res: resolution, err: resolveErr})
		return resolution, resolveErr
	})
	if err != nil {
		return resolver.Resolution{}, shared, err
	}
	return value.(resolver.Resolution), shared, nil
}

func (w *walker) accountPackage(
	ctx context.Context, source string, resolution *resolver.Resolution,
) error {
	if resolution.PackageRoot == "" || !w.measurePackages || resolution.ChargedTo(w.budget) {
		return nil
	}
	if err := w.measurePackage(ctx, resolution); err != nil {
		if resolution.Cleanup != nil {
			resolution.Cleanup()
		}
		var budgetErr *resolver.BudgetExceededError
		if errors.As(err, &budgetErr) {
			w.results.addBudgetEvent(source, budgetErr)
		}
		return &tfmodules.UnresolvedError{Reason: "module package rejected: " + err.Error(), Cause: err}
	}
	return nil
}

// measurePackage charges a package root to the budget, using the usage the
// resolver already knows when it has one and otherwise collapsing the walks of
// modules that share a root. The flight is forgotten as soon as it starts, so
// only callers whose content was already on disk when the walk began reuse its
// result; later callers, whose extraction may still have been running, measure
// the root again.
func (w *walker) measurePackage(ctx context.Context, resolution *resolver.Resolution) error {
	root := resolution.PackageRoot
	if resolution.Usage != nil {
		if err := resolver.CheckPackageUsage(*resolution.Usage, w.packageLimits(ctx)); err != nil {
			return err
		}
		return w.budget.AdmitPackage(root, *resolution.Usage)
	}
	key := filepath.Clean(root)
	_, err, _ := w.measureSF.Do(key, func() (interface{}, error) {
		w.measureSF.Forget(key)
		usage, measureErr := resolver.MeasurePackage(ctx, root, w.packageLimits(ctx))
		if measureErr != nil {
			return nil, measureErr
		}
		return nil, w.budget.AdmitPackage(root, usage)
	})
	return err
}

func (w *walker) packageLimits(ctx context.Context) resolver.ResourceLimits {
	if scoped := resolver.ResourceBudgetFromContext(ctx); scoped != nil {
		return scoped.Limits()
	}
	return w.budget.Limits()
}

func (w *walker) withParseSlot(ctx context.Context, fn func() error) error {
	select {
	case w.parseSem <- struct{}{}:
		defer func() { <-w.parseSem }()
		return fn()
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (w *walker) seedGroups(
	ctx context.Context, paths, discoveryPaths []string,
) (seedGroups, repositoryGroups map[string]map[string]bool) {
	fsys := w.fsys
	allowedByDir := discoveryFilesByDirectory(fsys, discoveryPaths)

	groups := make(map[string]map[string]bool)
	for _, path := range paths {
		path, err := fsys.Abs(path)
		if err != nil {
			continue
		}
		info, err := fsys.Stat(path)
		isDir := err == nil && info.IsDir()
		if err != nil {
			// Some input filesystems synthesize directories through ReadDir.
			if _, err := fsys.ReadDir(path); err != nil {
				continue
			}
			isDir = true
		}
		if !isDir {
			if !tfpath.IsConfig(path) {
				continue
			}
			dir := filepath.Dir(path)
			if groups[dir] == nil {
				groups[dir] = make(map[string]bool)
			}
			groups[dir][path] = true
			continue
		}
		if len(discoveryPaths) == 0 {
			groups[path] = nil
			continue
		}
		for dir, allowedFiles := range allowedByDir {
			if pathContainsDir(path, dir) {
				groups[dir] = allowedFiles
			}
		}
	}
	seeds := make(map[string]map[string]bool, len(groups))
	for dir, allowedFiles := range groups {
		seeds[dir] = allowedFiles
	}
	for child := range w.localModuleChildDirs(ctx, groups) {
		delete(seeds, child)
	}
	return seeds, groups
}

// discoveryFilesByDirectory keeps repository input paths in their owning filesystem namespace.
func discoveryFilesByDirectory(fsys vfs.FS, discoveryPaths []string) map[string]map[string]bool {
	allowedByDir := make(map[string]map[string]bool)
	for _, path := range discoveryPaths {
		if !tfpath.IsConfig(path) {
			continue
		}
		var err error
		path, err = fsys.Abs(path)
		if err != nil {
			continue
		}
		path = filepath.Clean(path)
		dir := filepath.Dir(path)
		if allowedByDir[dir] == nil {
			allowedByDir[dir] = make(map[string]bool)
		}
		allowedByDir[dir][path] = true
	}

	return allowedByDir
}

func pathContainsDir(root, dir string) bool {
	rel, err := filepath.Rel(filepath.Clean(root), filepath.Clean(dir))
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))
}

func (w *walker) localModuleChildDirs(
	ctx context.Context, groups map[string]map[string]bool,
) map[string]bool {
	children := make(map[string]bool)
	for dir, allowedFiles := range groups {
		mods := w.parseModulesInDir(ctx, dir, allowedFiles, "")
		for key := range mods {
			mod := mods[key]
			if mod.IsLocal && groups[filepath.Clean(mod.AbsSource)] != nil {
				children[filepath.Clean(mod.AbsSource)] = true
			}
		}
	}
	return children
}

// extraRemoteCalls keeps the remote calls among calls, as calls a root makes.
func extraRemoteCalls(calls []tfmodules.ParsedModule) []remoteModuleCall {
	var out []remoteModuleCall
	for i := range calls {
		if calls[i].IsLocal || tfmodules.LooksLikeLocalModuleSource(calls[i].Source) || tfmodules.ValidateModuleSource(calls[i].Source) != nil {
			continue
		}
		out = append(out, remoteModuleCall{mod: calls[i]})
	}
	return out
}

// remoteModuleCall is a remote module call found while walking local modules,
// with the depth of the module that declared it.
type remoteModuleCall struct {
	mod   tfmodules.ParsedModule
	depth int
}

// traverse walks seed's local module subtree first and then acquires every
// remote call it found as one frontier, so remote calls spread across sibling
// local modules are fetched concurrently rather than one directory at a time.
func (w *walker) traverse(
	ctx context.Context,
	seed string,
	allowedFiles map[string]bool,
	repoAllowedDirs map[string]map[string]bool,
	depth int,
	pkg traversalPackage,
) {
	var remote []remoteModuleCall
	w.collectLocalModules(ctx, seed, allowedFiles, repoAllowedDirs, depth, pkg, &remote)
	w.traverseRemoteModules(ctx, remote, repoAllowedDirs, pkg.root)
}

func (w *walker) collectLocalModules(
	ctx context.Context,
	seed string,
	allowedFiles map[string]bool,
	repoAllowedDirs map[string]map[string]bool,
	depth int,
	pkg traversalPackage,
	remote *[]remoteModuleCall,
) {
	if depth >= w.maxDepth {
		return
	}
	packageRoot := pkg.root
	mods := w.parseModulesInDir(ctx, seed, allowedFiles, packageRoot)
	if mods == nil {
		return
	}

	for key := range mods {
		mod := mods[key]
		if err := tfmodules.ValidateModuleSource(mod.Source); err != nil {
			w.results.addResolutionFailure(&mod, packageRoot, err)
			if w.resolutions.setIfAbsent(remoteResolveIdentity(&mod), &resolvedEntry{err: err}) {
				w.results.addModuleStat(moduleStatFor(&mod, &resolver.Resolution{}, err, 0))
			}
			continue
		}
		if !mod.IsLocal {
			*remote = append(*remote, remoteModuleCall{mod: mod, depth: depth})
			continue
		}
		if mod.AbsSource == "" {
			continue
		}
		localDir := mod.AbsSource
		childAllowedFiles := map[string]bool(nil)
		if packageRoot == "" {
			var ok bool
			childAllowedFiles, ok = repoAllowedDirs[filepath.Clean(localDir)]
			if !ok {
				continue
			}
		} else {
			var err error
			localDir, err = resolver.ResolvePathWithinRoot(ctx, packageRoot, localDir)
			if err != nil {
				contextLogger := logger.FromContext(ctx)
				contextLogger.Debug().
					Err(err).
					Msgf("skipping local module %q from %q", mod.Source, mod.FileName)
				continue
			}
		}
		owner := moduleDirectoryOwner{
			source:           mod.Source,
			requestedVersion: pkg.requestedVersion,
			resolvedVersion:  pkg.resolvedVersion,
			identity:         resolver.ModuleDirectoryIdentity{Package: pkg.identity},
			local:            true,
		}
		childDepth := depth + 1
		first, expand := w.visited.visitLocal(localDir, packageRoot, &owner, childDepth)
		if first && packageRoot != "" {
			w.results.addPaths(flatTerraformFilePaths(ctx, localDir, packageRoot)...)
		}
		if expand {
			w.collectLocalModules(ctx, localDir, childAllowedFiles, repoAllowedDirs, childDepth, pkg, remote)
		}
	}
}

func (w *walker) traverseRemoteModules(
	ctx context.Context,
	calls []remoteModuleCall,
	repoAllowedDirs map[string]map[string]bool,
	parentPackageRoot string,
) {
	groups := make(map[string]*remoteModuleGroup)
	for i := range calls {
		mod, depth := &calls[i].mod, calls[i].depth
		id := remoteResolveIdentity(mod)

		cached, hit := w.resolutions.get(id)
		if hit {
			if cached.err == nil && cached.res.LocalPath != "" {
				w.results.addResolvedModule(mod, &cached.res, parentPackageRoot, depth+1)
				w.visitRemoteModule(ctx, &cached.res, mod, depth+1, repoAllowedDirs)
			} else if cached.err != nil && ctx.Err() == nil {
				w.results.addResolutionFailure(mod, parentPackageRoot, cached.err)
			}
			continue
		}

		if group, ok := groups[id]; ok {
			group.callers = append(group.callers, mod)
			group.callerDepths = append(group.callerDepths, depth)
			group.depth = min(group.depth, depth)
		} else {
			groups[id] = &remoteModuleGroup{
				representative:    mod,
				callers:           []*tfmodules.ParsedModule{mod},
				callerDepths:      []int{depth},
				depth:             depth,
				parentPackageRoot: parentPackageRoot,
			}
		}
	}
	for id, group := range groups {
		if w.screenOut(ctx, id, group) {
			delete(groups, id)
		}
	}
	if len(groups) == 0 {
		return
	}
	w.acquireRemoteModuleGroups(ctx, groups, repoAllowedDirs)
}

// screenOut hands a group to the first caller some resolver might resolve, and
// otherwise records the failure of every caller, such as calls to a host
// outside the allowlist, without spending a fetch slot or lease on them.
// Resolvers such as DotTerraformResolver answer per declaring file, so one
// caller being ruled out says nothing about the others. It reports whether
// the group was screened out.
func (w *walker) screenOut(ctx context.Context, id string, group *remoteModuleGroup) bool {
	screener, ok := w.resolver.(resolver.Screener)
	if !ok || ctx.Err() != nil {
		return false
	}
	errs := make([]error, len(group.callers))
	for i, mod := range group.callers {
		if errs[i] = screener.Screen(ctx, mod); errs[i] == nil {
			group.representative = mod
			return false
		}
	}
	if w.resolutions.setIfAbsent(id, &resolvedEntry{err: errs[0]}) {
		w.results.addModuleStat(moduleStatFor(group.representative, &resolver.Resolution{}, errs[0], 0))
	}
	for i, mod := range group.callers {
		w.results.addResolutionFailure(mod, group.parentPackageRoot, errs[i])
	}
	return true
}

// acquisitionOvershootFactor bounds how far one frontier may fetch past the
// aggregate admission limit. Package sizes are only known once the package is on
// disk, so a frontier has to be oversampled for shedding to have anything to
// choose between; capping the overshoot keeps a module that declares thousands
// of remote children from materializing all of them before admission runs.
const acquisitionOvershootFactor = 2

func acquisitionAllowance(maximum int64) int64 {
	if maximum > math.MaxInt64/acquisitionOvershootFactor {
		return math.MaxInt64
	}
	return maximum * acquisitionOvershootFactor
}

// orderedGroupIDs gives the frontier a stable order so that when acquisition
// stops early, which modules were fetched does not depend on map iteration.
func orderedGroupIDs(groups map[string]*remoteModuleGroup) []string {
	ids := make([]string, 0, len(groups))
	for id := range groups {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool {
		left := groups[ids[i]].representative
		right := groups[ids[j]].representative
		if left.Source != right.Source {
			return left.Source < right.Source
		}
		return ids[i] < ids[j]
	})
	return ids
}

func (w *walker) recordUnacquiredGroup(group *remoteModuleGroup) {
	w.results.addModuleStat(moduleStatShed(group.representative))
	budgetErr := &resolver.BudgetExceededError{
		Gate:     "acquisition",
		Limit:    "module_bytes_total",
		Maximum:  w.admissionBytes,
		Measured: w.budget.TotalUsage().Bytes,
	}
	w.results.addBudgetEvent(group.representative.Source, budgetErr)
	for _, mod := range group.callers {
		w.results.addResolutionFailure(mod, group.parentPackageRoot, &tfmodules.UnresolvedError{
			Reason: "module package rejected: " + budgetErr.Error(),
			Cause:  budgetErr,
		})
	}
}

// traverseRemoteModuleGroup resolves one frontier group. A package may hold no
// more than its lease: full leases carry the configured package limit, and the
// budget only grants a smaller remainder once no other lease is outstanding, so
// the limit a module is fetched under never depends on fetch timing.
func (w *walker) traverseRemoteModuleGroup(
	ctx context.Context,
	group *remoteModuleGroup,
	repoAllowedDirs map[string]map[string]bool,
	lease *resolver.AcquisitionLease,
) {
	if lease != nil {
		limits := w.budget.Limits()
		if limits.MaxPackageBytes <= 0 || lease.Bytes() < limits.MaxPackageBytes {
			limits.MaxPackageBytes = lease.Bytes()
		}
		ctx = resolver.WithResourceBudget(ctx, resolver.NewResourceBudget(limits))
	}
	contextLogger := logger.FromContext(ctx)
	representative := group.representative
	contextLogger.Debug().Msgf("Fetching remote Terraform module %q", representative.Source)
	resolution, shared, err := w.resolveRemote(ctx, representative)
	if err != nil {
		for _, mod := range group.callers {
			w.results.addResolutionFailure(mod, group.parentPackageRoot, err)
		}
		if !shared {
			contextLogger.Debug().Err(err).
				Msgf("Failed to resolve remote Terraform module %q", representative.Source)
		}
		return
	}
	if resolution.LocalPath == "" {
		if !shared {
			contextLogger.Debug().
				Msgf("Resolved remote Terraform module %q without a local path", representative.Source)
		}
		return
	}
	if !shared {
		contextLogger.Debug().Msgf("Fetched remote Terraform module %q", representative.Source)
	}

	for i, mod := range group.callers {
		w.results.addResolvedModule(mod, &resolution, group.parentPackageRoot, group.callerDepths[i]+1)
	}
	if resolution.Cleanup != nil {
		w.results.addCleanup(resolution.Cleanup)
	}
	w.visitRemoteModule(ctx, &resolution, representative, group.depth+1, repoAllowedDirs)
}

func (w *walker) visitRemoteModule(
	ctx context.Context, resolution *resolver.Resolution, mod *tfmodules.ParsedModule, depth int,
	repoAllowedDirs map[string]map[string]bool,
) {
	// A local call may already have collected these files without a source.
	w.results.addSourceMapping(resolution.LocalPath, canonicalModuleURL(mod.Source, resolution.ResolvedVersion))
	owner := moduleDirectoryOwner{
		source:           mod.Source,
		requestedVersion: mod.Version,
		resolvedVersion:  resolution.ResolvedVersion,
		identity:         resolver.RequestedModuleDirectory(mod, resolution),
	}
	if !w.addResolvedModulePaths(ctx, &owner, resolution, depth) || depth >= w.maxDepth {
		return
	}
	pkg := traversalPackage{
		root:             resolution.PackageRoot,
		identity:         owner.identity.Package,
		requestedVersion: owner.requestedVersion,
		resolvedVersion:  owner.resolvedVersion,
	}
	if !w.deferExpansion {
		w.traverse(ctx, resolution.LocalPath, nil, repoAllowedDirs, depth, pkg)
		return
	}
	w.pending.add(&pendingTraversal{
		seed:            resolution.LocalPath,
		repoAllowedDirs: repoAllowedDirs,
		depth:           depth,
		pkg:             pkg,
	})
}

func (w *walker) addResolvedModulePaths(ctx context.Context, owner *moduleDirectoryOwner, res *resolver.Resolution, depth int) bool {
	contextLogger := logger.FromContext(ctx)
	if previous, added := w.visited.tryAdd(res.LocalPath, res.PackageRoot, owner, depth); !added {
		if sameModuleDirectory(ctx, &previous, owner, res) {
			return w.visited.revisit(res.LocalPath, res.PackageRoot, depth)
		}
		contextLogger.Warn().
			Str("source", model.RedactURLCredentials(owner.source)).
			Str("requested_version", owner.requestedVersion).
			Str("resolved_version", owner.resolvedVersion).
			Str("previous_source", model.RedactURLCredentials(previous.source)).
			Str("previous_requested_version", previous.requestedVersion).
			Str("previous_resolved_version", previous.resolvedVersion).
			Str("path", res.LocalPath).
			Msg("Skipping resolved Terraform module because another module already claimed its directory")
		return false
	}
	files := flatTerraformFilePaths(ctx, res.LocalPath, res.PackageRoot)
	if len(files) == 0 && ctx.Err() == nil && len(flatConfigFilePaths(ctx, res.LocalPath, res.PackageRoot, tfpath.IsJSONConfig)) == 0 {
		contextLogger.Warn().
			Str("source", model.RedactURLCredentials(owner.source)).
			Str("path", res.LocalPath).
			Msg("Resolved Terraform module directory yielded no Terraform files")
	}
	w.results.addPaths(files...)
	return true
}

func sameModuleDirectory(ctx context.Context, previous, current *moduleDirectoryOwner, res *resolver.Resolution) bool {
	if previous.identity.Package != current.identity.Package {
		return false
	}
	if !previous.local {
		return previous.identity.Subdir == current.identity.Subdir
	}
	// A local call selects a path within the enclosing package. Compare the
	// remote selection to the directory the local call visited.
	expected := filepath.Join(res.PackageRoot, filepath.FromSlash(current.identity.Subdir))
	if expected == filepath.Clean(res.LocalPath) {
		return true
	}
	confined, err := resolver.ResolvePathWithinRoot(ctx, res.PackageRoot, expected)
	return err == nil && confined == filepath.Clean(res.LocalPath)
}

func moduleCallRoot(mod *tfmodules.ParsedModule) string {
	if mod.FileName == "" {
		return "."
	}
	return filepath.Clean(filepath.Dir(mod.FileName))
}

// terraformWorkspaceRoot finds the nearest ancestor directory containing
// .terraform/modules/modules.json, matching DotTerraformResolver lookup scope.
func terraformWorkspaceRoot(fileName string) string {
	if fileName == "" {
		return "."
	}
	clean := filepath.Clean(filepath.Dir(fileName))
	fallback := clean
	for {
		if _, err := os.Stat(filepath.Join(clean, ".terraform", "modules", "modules.json")); err == nil {
			return clean
		}
		parent := filepath.Dir(clean)
		if parent == clean {
			return fallback
		}
		clean = parent
	}
}

func remoteResolveIdentity(mod *tfmodules.ParsedModule) string {
	sourceType, _ := tfmodules.DetectModuleSourceType(mod.Source)
	if sourceType == sourceTypeRegistry {
		identity := terraformWorkspaceRoot(mod.FileName) + "\x00" + strings.TrimSpace(mod.Source) + "\x00" +
			strings.TrimSpace(mod.Version)
		if strings.TrimSpace(mod.Version) == "" {
			identity += "\x00" + strings.TrimSpace(mod.Name)
		}
		return identity
	}
	if key, ok := resolver.GitModuleResolveKey(mod.Source, mod.Version); ok {
		return key
	}
	return canonicalGitModuleSource(mod.Source) + "\x00" + strings.TrimSpace(mod.Version)
}

func flatTerraformFilePaths(ctx context.Context, dir, packageRoot string) []string {
	return flatConfigFilePaths(ctx, dir, packageRoot, tfpath.IsHCLConfig)
}

func flatConfigFilePaths(ctx context.Context, dir, packageRoot string, match func(string) bool) []string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var paths []string
	for _, entry := range tfmodules.ConfigEntries(entries, match) {
		if path, ok := tfmodules.ConfinedFilePath(ctx, entry, dir, packageRoot); ok {
			paths = append(paths, path)
		}
	}
	return paths
}

func canonicalGitModuleSource(moduleSource string) string {
	source := strings.TrimSpace(moduleSource)
	source = strings.ReplaceAll(source, "///", "//")
	switch {
	case strings.Contains(source, ".git//"):
		return strings.Replace(source, ".git//", "//", 1)
	case strings.Contains(source, ".git?"):
		return strings.Replace(source, ".git?", "?", 1)
	case strings.HasSuffix(source, ".git"):
		return strings.TrimSuffix(source, ".git")
	}
	return source
}

func canonicalModuleURL(moduleSource, resolvedVersion string) string {
	source := strings.TrimSpace(moduleSource)
	if addr, err := tfmodules.ParseRegistryModuleSource(source); err == nil {
		canonical := addr.String()
		if version := concreteRegistryVersion(resolvedVersion); version != "" {
			canonical += "@" + version
		}
		return canonical
	}
	source = canonicalGitModuleSource(source)
	if index := strings.Index(source, "@"); index != -1 {
		if schemeEnd := strings.Index(source, "://"); schemeEnd != -1 && schemeEnd < index {
			source = source[:schemeEnd+3] + source[index+1:]
		}
	}
	return source
}

func concreteRegistryVersion(version string) string {
	version = strings.TrimSpace(version)
	if version == "" || strings.ContainsAny(version, " \t") {
		return ""
	}
	for _, c := range version {
		if c != '.' && c != '-' && c != '+' && (c < '0' || c > '9') && (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') {
			return ""
		}
	}
	return version
}
