/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package engine

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"maps"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"runtime/debug"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/DataDog/datadog-iac-scanner/internal/pathutil"
	"github.com/DataDog/datadog-iac-scanner/pkg/config"
	"github.com/DataDog/datadog-iac-scanner/pkg/detector"
	"github.com/DataDog/datadog-iac-scanner/pkg/detector/docker"
	"github.com/DataDog/datadog-iac-scanner/pkg/detector/helm"
	"github.com/DataDog/datadog-iac-scanner/pkg/detector/terraform"
	"github.com/DataDog/datadog-iac-scanner/pkg/engine/source"
	"github.com/DataDog/datadog-iac-scanner/pkg/featureflags"
	"github.com/DataDog/datadog-iac-scanner/pkg/hclexpr"
	"github.com/DataDog/datadog-iac-scanner/pkg/logger"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/scope"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/facts"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/schema"
	"github.com/DataDog/datadog-iac-scanner/pkg/utils"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
	"github.com/cespare/xxhash/v2"
	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/cover"
	"github.com/open-policy-agent/opa/v1/rego"
	"github.com/open-policy-agent/opa/v1/storage"
	"github.com/open-policy-agent/opa/v1/storage/inmem"
	"github.com/open-policy-agent/opa/v1/topdown"
	"github.com/pkg/errors"
	"golang.org/x/sync/singleflight"
)

// Default values for inspector
const (
	UndetectedVulnerabilityLine = -1
	DefaultQueryID              = utils.DefaultQueryID
	DefaultQueryName            = utils.DefaultQueryName
	DefaultExperimental         = utils.DefaultExperimental
	DefaultQueryDescription     = utils.DefaultQueryDescription
	DefaultQueryDescriptionID   = utils.DefaultQueryDescriptionID
	DefaultQueryURI             = utils.DefaultQueryURI
	unresolvedPlaceholder       = utils.UnresolvedPlaceholder

	regoQuery      = utils.RegoQuery
	moduleCallRoot = "module"
)

// slowQueryWarnThreshold is how long a single query (rego eval + result decode)
// may take before it is logged as slow. We surface slow rules so they can be optimized later.
const slowQueryWarnThreshold = 60 * time.Second

// ErrNoResult - error representing when a query didn't return a result
var ErrNoResult = errors.New("query: not result")

// ErrInvalidResult - error representing invalid result
var ErrInvalidResult = errors.New("query: invalid result format")

// QueryLoader is responsible for loading the queries for the inspector
type QueryLoader struct {
	commonLibrary     source.RegoLibraries
	platformLibraries map[string]source.RegoLibraries
	querySum          int
	QueriesMetadata   []model.QueryMetadata
	// parsedCommon is the Common library module parsed once at startup.
	// Passed via rego.ParsedModule() to skip re-parsing 40 KB of Rego text on
	// every PrepareForEval call; each call still compiles its own fresh module
	// set so there is no shared mutable compiler state across goroutines.
	parsedCommon *ast.Module
	// parsedGeneric holds the per-platform Generic library module, also parsed once.
	parsedGeneric map[string]*ast.Module
	// platformKeyBases holds, per platform, a precomputed hash of the common and
	// platform library code + input data. It is the library-dependent part of a
	// compiled-query cache key, hashed once at load time instead of hashing
	// ~82 KB of library text on every LoadQuery call. See preparedCacheKey.
	platformKeyBases map[string]uint64
	// commonReadsInput / genericReadsInput record whether the pre-parsed Rego
	// libraries reference `input` directly (checked once at load time so
	// single-document rule subsetting remains provably sound).
	commonReadsInput    bool
	genericReadsInput   map[string]bool
	genericSubtreeFuncs map[string]map[string]map[string]bool
}

// preparedQueryCache caches compiled *rego.PreparedEvalQuery values across scans
// and across the whole process, keyed by preparedCacheKey. A compiled query is
// safe to share: PrepareForEval/Eval open only read-only transactions on the
// store, the *PreparedEvalQuery is immutable after construction, and Eval is
// safe for concurrent use.
var preparedQueryCache sync.Map // map[uint64]*rego.PreparedEvalQuery

// sharedPreparedQueryCache retains one co-compiled ruleset. A single-entry
// cache is sufficient for the long-lived server's normal workload (the latest
// backend rules and libraries) and bounds retained memory when rules, library
// data, or Terraform module data changes between requests.
var sharedPreparedQueryCache struct {
	sync.Mutex
	key     uint64
	queries map[int]*rego.PreparedEvalQuery
	flight  singleflight.Group
}

type sharedQueryCacheResult struct {
	queries  map[int]*rego.PreparedEvalQuery
	cacheHit bool
}

// ResetCompiledQueryCachesForTest clears process-global compiled-query caches.
func ResetCompiledQueryCachesForTest() {
	sharedPreparedQueryCache.Lock()
	sharedPreparedQueryCache.key = 0
	sharedPreparedQueryCache.queries = nil
	sharedPreparedQueryCache.Unlock()
	scopedRulesCache.Lock()
	scopedRulesCache.key, scopedRulesCache.set = 0, nil
	scopedRulesCache.Unlock()
	preparedQueryCache.Range(func(k, _ any) bool {
		preparedQueryCache.Delete(k)
		return true
	})
}

// hashFields computes a fast, non-cryptographic 64-bit hash of the given strings
// joined by a NUL separator. The NUL separator keeps the field boundaries
// unambiguous (so e.g. ("a","bc") and ("ab","c") hash differently).
func hashFields(fields ...string) uint64 {
	var h xxhash.Digest
	h.Reset()
	for i, f := range fields {
		if i > 0 {
			_, _ = h.WriteString("\x00")
		}
		_, _ = h.WriteString(f)
	}
	return h.Sum64()
}

// preparedCacheKey builds the cache key for a compiled query from everything its
// compiled form depends on: platform, query name, query content, the library
// hash base (library Rego *code*), and the base-store data hash (the merged
// library + module input *data* the store bakes in). Two queries that produce
// the same key compile to an interchangeable *PreparedEvalQuery.
//
// The two precomputed uint64 bases are mixed in as raw 8-byte words rather than
// formatted to strings, so this allocates nothing beyond the digest itself.
func preparedCacheKey(query *model.QueryMetadata, libBase, baseDataHash uint64) uint64 {
	var h xxhash.Digest
	h.Reset()
	_, _ = h.WriteString(query.Platform)
	_, _ = h.WriteString("\x00")
	_, _ = h.WriteString(query.Query)
	_, _ = h.WriteString("\x00")
	_, _ = h.WriteString(query.Content)
	var buf [16]byte
	binary.LittleEndian.PutUint64(buf[0:8], libBase)
	binary.LittleEndian.PutUint64(buf[8:16], baseDataHash)
	_, _ = h.Write(buf[:])
	return h.Sum64()
}

// sharedCacheKey hashes everything the co-compiled prepared queries depend on.
// Query order is significant because the shared compiler rewrites packages to
// data.datadog.q<index>. Library code/input and the merged base store are
// represented by the same precomputed hashes used by the isolated cache.
func sharedCacheKey(queries []model.QueryMetadata, libraryBases, baseDataHashes map[string]uint64) uint64 {
	var h xxhash.Digest
	h.Reset()
	var words [24]byte
	binary.LittleEndian.PutUint64(words[0:8], uint64(len(queries)))
	_, _ = h.Write(words[0:8])
	for i := range queries {
		query := &queries[i]
		_, _ = h.WriteString(query.Platform)
		_, _ = h.WriteString("\x00")
		_, _ = h.WriteString(query.Query)
		_, _ = h.WriteString("\x00")
		_, _ = h.WriteString(query.Content)
		_, _ = h.WriteString("\x00")
		_, _ = h.WriteString(query.InputData)
		binary.LittleEndian.PutUint64(words[0:8], uint64(i))
		binary.LittleEndian.PutUint64(words[8:16], libraryBases[query.Platform])
		binary.LittleEndian.PutUint64(words[16:24], baseDataHashes[query.Platform])
		_, _ = h.Write(words[:])
	}
	return h.Sum64()
}

// hashBaseInputData computes a fast hash of each platform's merged base
// input-data string, identifying the data baked into that platform's shared
// base store for compiled-query cache keying.
func hashBaseInputData(baseInputData map[string]string) map[string]uint64 {
	hashes := make(map[string]uint64, len(baseInputData))
	for platform, data := range baseInputData {
		hashes[platform] = hashFields(data)
	}
	return hashes
}

// VulnerabilityBuilder represents a function that will build a vulnerability
type VulnerabilityBuilder func(ctx context.Context, qCtx *QueryContext, tracker Tracker, v interface{},
	detector *detector.DetectLine, queryDuration time.Duration) (*model.Vulnerability, error)

// InspectorOptions configures an Inspector constructed by NewInspector.
// QueriesSource and Tracker are required.
type InspectorOptions struct {
	QueriesSource source.QueriesSource
	VulnBuilder   VulnerabilityBuilder
	Tracker       Tracker
	QueryParams   *source.QueryInspectorParameters
	RuleConfigs   map[string]config.IacRuleConfig
	RepoPath      string
	NeedsLog      bool
	NumWorkers    int
	FlagEvaluator featureflags.FlagEvaluator
	FS            vfs.FS
	UseRulesCache bool

	// PlatformHook registers a platform-specific pre-/post-eval hook (such as
	// the Terraform module orchestrator) on the inspector.
	PlatformHook PlatformHook
	// Inventory makes the inspector report every Terraform resource and data
	// source it evaluates to the sink. Reporting changes nothing in the scan.
	Inventory InventorySink
	// IndexResourceOccurrences resolves the Terraform resource instances each finding
	// stands for (Vulnerability.ResourceOccurrences) without an inventory.
	IndexResourceOccurrences bool
	// ReleaseDocumentsAfterPayload drops each file's Document map once the OPA
	// payload is built. Set unless the report later consumes Combine output
	// with lineInfo=false (JSON payload export without line info).
	ReleaseDocumentsAfterPayload bool
	// ReleasePostEvalData drops OriginalData and LinesOriginalData after the
	// eval+decode phases (see releasePostEvalFileData) and enables per-file
	// line-info tree discarding during decode. OriginalData stays live
	// through decode so discarded line-info trees can be rebuilt by reparse.
	ReleasePostEvalData bool
	// ScopedValidator, when set, checks each results rule and the library they
	// import before they are compiled.
	ScopedValidator ScopedValidator

	// CompactFindingsAtDecode keeps one finding per identity as each rule's
	// findings are decoded, so a module instantiated per count/for_each instance
	// does not have every duplicate instance of its findings held in memory until
	// storage reduces them at the end of the scan.
	//
	// Only a caller that, like storage, keeps the last finding of each identity
	// and drops the rest should enable this: it must stay off for a caller that
	// reads Inspect's return value directly, such as the test-rules rule
	// harness, because identity does not include the line for most platforms and
	// collapsing at decode would silently drop a second genuine violation of one
	// rule on one resource (e.g. two ingress blocks in one security group).
	CompactFindingsAtDecode bool
}

// PreparedQuery includes the opaQuery and its metadata
type PreparedQuery struct {
	OpaQuery rego.PreparedEvalQuery
	Metadata model.QueryMetadata
}

// Inspector represents a list of compiled queries, a builder for vulnerabilities, an information tracker
// a flag to enable coverage and the coverage report if it is enabled
type Inspector struct {
	QueryLoader   *QueryLoader
	vb            VulnerabilityBuilder
	tracker       Tracker
	failedQueries map[string]error
	// failedQueriesMu guards failedQueries. Inspect writes it from two places
	// concurrently: the collector goroutine (processResult, on a query error)
	// and every worker goroutine (getVulnerabilitiesFromQuery, on a
	// vulnerability-build error)
	failedQueriesMu sync.Mutex
	ruleConfigs     map[string]config.IacRuleConfig
	// scope is the scan's global path filters; nil keeps every finding.
	scope *scope.Scope
	// scanFiles are the files of every Inspect call of the scan, whose root
	// modules the plans of one call merge with (SetScanFiles); nil means the
	// files of the call.
	scanFiles model.FileMetadatas
	// scanSources are the contents of the configuration files of scanFiles
	// when they hold a plan: the call that inspects those files releases
	// them while the plan's merges with their root modules.
	scanSources map[*model.FileMetadata]string
	detector    *detector.DetectLine

	repoPath             string
	enableCoverageReport bool
	coverageReport       cover.Report
	numWorkers           int
	flagEvaluator        featureflags.FlagEvaluator
	useRulesCache        bool
	// fsys is the filesystem used by platform hooks. Defaults to the real disk;
	// the HTTP server injects an in-memory FS built from pushed content.
	fsys         vfs.FS
	platformHook PlatformHook
	inventory    InventorySink
	// indexOccurrences resolves the Terraform resources of findings without an inventory.
	indexOccurrences bool
	queriesSource    source.QueriesSource
	// releaseDocumentsAfterPayload drops each file's Document map once the OPA
	// payload is built; only a JSON payload export without line-info mode reads it
	// afterwards (see InspectorOptions.ReleaseDocumentsAfterPayload).
	releaseDocumentsAfterPayload bool
	// releasePostEvalData drops OriginalData and LinesOriginalData after eval,
	// once detectors and lazy line-info reparses no longer need them.
	releasePostEvalData bool
	// discardLineInfoAfterUse drops each file's line-info tree after line
	// detection when releasePostEvalData is enabled (OriginalData stays until
	// post-eval so the loader can rebuild).
	discardLineInfoAfterUse bool
	// evalGcRelief enables the eval-phase forced-GC ticker; the runner sets it
	// from its live-heap gate (see SetEvalGcRelief).
	evalGcRelief bool
	// compactFindingsAtDecode keeps one finding per identity as each rule's
	// findings are decoded (see findingSet) instead of returning every decoded
	// finding (see InspectorOptions.CompactFindingsAtDecode).
	compactFindingsAtDecode bool
	// scopedQueries are the results rules, out of QueryLoader, scopedRules
	// those that loaded, compiled once, and scopedBatches the batches that
	// evaluate them. They run on the scan's plans and root modules.
	scopedQueries []model.QueryMetadata
	scopedRules   []scopedRule
	scopedBatches []queryBatch
	// scopedFacts are the facts of the terraform_policy library, which the
	// root modules are decoded with (config.Decode).
	scopedFacts facts.Table
	// collectUnits, when set, receives each unit the inspection decodes in
	// place of evaluating the results rules on it (PrepareRule).
	collectUnits func(*scopedUnit)
	// unitFailed is set, under failedQueriesMu, when a unit could not be
	// inspected, so no results rule ran on all of the scan's units.
	unitFailed bool
	// scopedRan is set, under failedQueriesMu, when an Inspect call inspected
	// a plan or a root module, so that TrackScopedRules counts the results
	// rules of the scan.
	scopedRan bool
	// inventoried holds the key (see inventoryKey) of each Terraform resource
	// in the inventory: those of scoped units, by the plan file or root module
	// of the unit, and those the legacy evaluation lists through a recordingSink,
	// by their root module.
	inventoried sync.Map
}

// SetScope supplies the scan's global path filters, which apply to every finding.
func (c *Inspector) SetScope(s *scope.Scope) {
	c.scope = s
}

// SetScanFiles supplies the files of every Inspect call of the scan, before
// the first. The parsers of a scan inspect their files one call each, so the
// plans of a scan are inspected apart from the root modules they were made
// from, which they merge with.
// The sources are kept only when results rules run, which merge the plans.
func (c *Inspector) SetScanFiles(files model.FileMetadatas) {
	c.scanFiles, c.scanSources = files, nil
	if len(c.scopedQueries) == 0 ||
		!slices.ContainsFunc(files, func(f *model.FileMetadata) bool { return f.Kind == model.KindTerraformPlan }) {
		return
	}
	c.scanSources = map[*model.FileMetadata]string{}
	for _, f := range files {
		if f.Kind == model.KindTerraform {
			c.scanSources[f] = f.OriginalData
		}
	}
}

// planRoots are the root modules the plans of an Inspect call merge with:
// those of the scan (SetScanFiles), or roots, those of the call's files.
func (c *Inspector) planRoots(roots *scopedRoots) *scopedRoots {
	if c.scanFiles == nil {
		return roots
	}
	return c.newScopedRoots(c.scanFiles, c.scanSources)
}

// SetPlatformHook registers a platform-specific pre-/post-eval hook (such as
// the Terraform module orchestrator) on the inspector.
func (c *Inspector) SetPlatformHook(hook PlatformHook) {
	c.platformHook = hook
}

// SetEvalGcRelief enables the eval GC ticker; the runner sets it from the
// same live-heap measurement that gates the reduced GC percent.
func (c *Inspector) SetEvalGcRelief(relief bool) {
	c.evalGcRelief = relief
}

// QueryConcurrency bounds simultaneous query evaluation and finding decoding.
// Queries share the process-wide CPU budget, even with a larger worker pool.
func (c *Inspector) QueryConcurrency() int {
	return min(max(c.numWorkers, 1), utils.AvailableCPUs())
}

// QueryContext contains the context where the query is executed, which scan it belongs, basic information of query,
// the query compiled and its payload
type QueryContext struct {
	// sourceDetector belongs to this sequential decode context. It is created
	// only for structured findings, sharing kind handlers but not source caches.
	sourceDetector *detector.DetectLine

	Ctx           context.Context
	scanID        string
	Files         map[string]*model.FileMetadata
	Query         *PreparedQuery
	payload       *ast.Value
	FlagEvaluator featureflags.FlagEvaluator
	// discardLineInfoAfterUse drops each file's line-info tree after line
	// detection for a finding (loader kept for reuse) when post-eval release is on.
	discardLineInfoAfterUse bool
	// findings collects this rule's results. Nil when the context was not built
	// for a scan; DecodeQueryResults then keeps every decoded finding.
	findings    *findingSet
	occurrences DocumentOccurrenceIndex
	// cachedFrameworks caches the per-query framework slice extracted from
	// Query.Metadata.Metadata so decoding thousands of findings for one rule
	// does not rebuild it per finding.
	cachedFrameworks []model.Framework
	frameworksCached bool
	// locator, which may be nil, places the findings raised on a document that stands for
	// other source files in the source that declares them.
	locator FindingLocator
	// repoPath is the scanned repository root.
	repoPath string
	// timing is local to one query evaluation, including all of its render roots.
	timing *RuleEvaluation
}

var (
	unsafeRegoFunctions = map[string]struct{}{
		"http.send":          {},
		"opa.runtime":        {},
		"net.lookup_ip_addr": {},
		"json.match_schema":  {},
		"json.verify_schema": {},
	}
)

// UnsafeRegoBuiltins returns an independent copy of the disallowed builtins for
// host metadata, network access, and external JSON Schema references.
func UnsafeRegoBuiltins() map[string]struct{} {
	return maps.Clone(unsafeRegoFunctions)
}

// safeCapabilities returns the OPA capabilities for this version with the
// unsafeRegoFunctions removed from the allowed-builtins list, so a rule
// referencing one fails to compile (an "undefined function"). This is the
// non-deprecated replacement for Compiler.WithUnsafeBuiltins, which OPA derives
// the same way: the compiler's known-builtins set is built solely from
// capabilities.Builtins. Computed once — capabilities are immutable.
var safeCapabilities = sync.OnceValue(func() *ast.Capabilities {
	caps := ast.CapabilitiesForThisVersion()
	allowed := caps.Builtins[:0]
	for _, b := range caps.Builtins {
		if _, unsafe := unsafeRegoFunctions[b.Name]; unsafe {
			continue
		}
		allowed = append(allowed, b)
	}
	caps.Builtins = allowed
	return caps
})

// NewInspector initializes an inspector, compiling and loading queries for scan and its tracker.
func NewInspector(ctx context.Context, opts *InspectorOptions) (*Inspector, error) {
	contextLogger := logger.FromContext(ctx)
	contextLogger.Debug().Msg("engine.NewInspector()")

	repoPath := opts.RepoPath
	if repoPath != "" {
		absolute, err := filepath.Abs(repoPath)
		if err != nil {
			return nil, errors.Wrap(err, "failed to resolve repository root")
		}
		repoPath = absolute
	}

	fsys := opts.FS
	if fsys == nil {
		fsys = vfs.DiskFS{}
	}

	vb := opts.VulnBuilder
	if vb == nil {
		vb = DefaultVulnerabilityBuilder
	}

	queries, err := opts.QueriesSource.GetQueries(ctx, opts.QueryParams)
	if err != nil {
		return nil, errors.Wrap(err, "failed to get queries")
	}

	contextLogger.Info().Msgf("Queries loaded: %d", len(queries))

	failedQueries := make(map[string]error)
	// A rule that defines results declares the scoped contract; one that
	// defines DatadogPolicy is a legacy rule.
	queries, scoped, scopedMods := splitScopedQueries(queries)
	for i := range scoped {
		opts.Tracker.TrackQueryLoad(scoped[i].Aggregation)
	}
	var scopedRules []scopedRule
	var scopedBatches []queryBatch
	var scopedFacts facts.Table
	// Without results rules, a scan loads no scoped library.
	if len(scoped) > 0 {
		// The units of the rules and the schema paths of their validation
		// wait for the provider schemas, whose index a process builds once:
		// it is built while the rules are validated and compile and the files
		// parse.
		go schema.Preload()
		scopedRules, scopedBatches, scopedFacts = cachedScopedRules(
			ctx, opts.QueriesSource, scoped, scopedMods, opts.ScopedValidator, opts.FlagEvaluator,
			utils.AdjustNumWorkers(opts.NumWorkers), failedQueries, opts.UseRulesCache,
		)
		contextLogger.Info().Msgf("Results rules loaded: %d of %d", len(scopedRules), len(scoped))
	}

	commonLibrary, err := opts.QueriesSource.GetQueryLibrary(ctx, "common")
	if err != nil {
		return nil, errors.Wrap(err, "failed to get library")
	}
	platformLibraries := getPlatformLibraries(ctx, opts.QueriesSource, queries)

	queryLoader, err := prepareQueries(queries, commonLibrary, platformLibraries, opts.Tracker)
	if err != nil {
		return nil, errors.Wrap(err, "failed to prepare queries")
	}

	if opts.NeedsLog {
		contextLogger.Info().
			Msgf("Inspector initialized, number of queries=%d", queryLoader.querySum)
	}

	lineDetector := detector.NewDetectLine(opts.Tracker.GetOutputLines()).
		Add(helm.DetectKindLine{}, model.KindHELM).
		Add(docker.DetectKindLine{}, model.KindDOCKER).
		Add(&terraform.DetectKindLine{}, model.KindTerraform).
		Add(detector.DockerComposeDetectLine{}, model.KindYAML)

	c := &Inspector{
		QueryLoader:                  &queryLoader,
		queriesSource:                opts.QueriesSource,
		vb:                           vb,
		tracker:                      opts.Tracker,
		failedQueries:                failedQueries,
		ruleConfigs:                  opts.RuleConfigs,
		detector:                     lineDetector,
		repoPath:                     repoPath,
		numWorkers:                   utils.AdjustNumWorkers(opts.NumWorkers),
		flagEvaluator:                opts.FlagEvaluator,
		fsys:                         fsys,
		useRulesCache:                opts.UseRulesCache,
		platformHook:                 opts.PlatformHook,
		inventory:                    opts.Inventory,
		indexOccurrences:             opts.IndexResourceOccurrences,
		releaseDocumentsAfterPayload: opts.ReleaseDocumentsAfterPayload,
		releasePostEvalData:          opts.ReleasePostEvalData,
		discardLineInfoAfterUse:      opts.ReleasePostEvalData,
		compactFindingsAtDecode:      opts.CompactFindingsAtDecode,
		scopedQueries:                scoped,
		scopedRules:                  scopedRules,
		scopedBatches:                scopedBatches,
		scopedFacts:                  scopedFacts,
	}
	c.SetInventory(opts.Inventory)
	return c, nil
}

func getPlatformLibraries(ctx context.Context, queriesSource source.QueriesSource,
	queries []model.QueryMetadata) map[string]source.RegoLibraries {
	contextLogger := logger.FromContext(ctx)
	supportedPlatforms := make(map[string]string)
	for _, query := range queries {
		supportedPlatforms[query.Platform] = ""
	}
	platformLibraries := make(map[string]source.RegoLibraries)
	for platform := range supportedPlatforms {
		platformLibrary, errLoadingPlatformLib := queriesSource.GetQueryLibrary(ctx, platform)
		if errLoadingPlatformLib != nil {
			contextLogger.Err(errLoadingPlatformLib).Msgf("error loading platform library: %s", errLoadingPlatformLib)
			continue
		}
		platformLibraries[platform] = platformLibrary
	}
	return platformLibraries
}

type QueryResult struct {
	vulnerabilities []model.Vulnerability
	// moduleResultsRaised is how many ResourceType=="module" results the rule
	// raised before identity dedup at decode.
	moduleResultsRaised int
	moduleSeverity      model.Severity
	err                 error
	queryID             int
	timing              RuleEvaluation
}

// evalQuery loads and evaluates a single query, returning its result. Load and
// evaluation failures both carry their error so the serial aggregation records
// them in FailedQueries without terminating the rest of the scan.
func (c *Inspector) evalQuery(ctx context.Context, scanID string, filesMap map[string]*model.FileMetadata,
	payloads platformPayloads, queries []model.QueryMetadata, queryID int,
	baseStores map[string]storage.Store, baseDataHashes map[string]uint64,
	sharedQueries map[int]*rego.PreparedEvalQuery,
	routing FindingRouter,
	locator FindingLocator,
	occurrences DocumentOccurrenceIndex,
	plan *ruleExecPlan,
) QueryResult {
	contextLogger := logger.FromContext(ctx)

	if plan != nil && plan.skip {
		c.tracker.TrackQueryExecution(queries[queryID].Aggregation)
		return QueryResult{queryID: queryID, timing: RuleEvaluation{Prefiltered: true}}
	}

	loadStart := time.Now()
	// Prefer the shared-compiler query when one was prepared for this rule (rule
	// isolation disabled); otherwise compile/load it individually, using the
	// process-global compiled-query cache when enabled.
	queryOpa, ok := sharedQueries[queryID]
	var err error
	if !ok {
		queryOpa, err = c.QueryLoader.LoadQuery(ctx, &queries[queryID], baseStores, baseDataHashes, c.useRulesCache)
	}
	loadDur := time.Since(loadStart)
	if err != nil {
		contextLogger.Warn().Err(err).Msgf("failed to load query %s", queries[queryID].Query)
		return QueryResult{err: err, queryID: queryID}
	}

	query := &PreparedQuery{
		OpaQuery: *queryOpa,
		Metadata: queries[queryID],
	}

	// Evaluate each query only against documents of its own platform (or a
	// provably equivalent matching subset when static analysis narrowed it).
	// The payload is read-only, so sharing ast.Value across workers is safe.
	var payload ast.Value
	if plan != nil && plan.subsetPayload != nil {
		payload = plan.subsetPayload
	} else {
		payload = selectPlatformPayload(query.Metadata.Platform, payloads.byPlatform, payloads.full)
	}
	var timing RuleEvaluation
	queryContext := &QueryContext{
		Ctx:                     ctx,
		scanID:                  scanID,
		Files:                   filesMap,
		Query:                   query,
		payload:                 &payload,
		FlagEvaluator:           c.flagEvaluator,
		discardLineInfoAfterUse: c.discardLineInfoAfterUse,
		findings:                newFindingSet(c.compactFindingsAtDecode, routing),
		occurrences:             occurrences,
		locator:                 locator,
		repoPath:                c.repoPath,
		timing:                  &timing,
	}
	// An inventory links a kept finding to every resource it stands for.
	queryContext.findings.recordDuplicates = c.inventory != nil

	evalStart := time.Now()
	var vuls []model.Vulnerability
	var moduleRaised int
	var moduleSeverity model.Severity
	if scopes := payloads.kubernetesScopes; scopes != nil && canonicalPlatformKey(query.Metadata.Platform) == platformKubernetes {
		// Every Kubernetes rule runs once per render root, not only those
		// relating documents; each run sees a subset of the documents, so the
		// total cost stays close to one run over the whole payload. A rule's
		// prefiltered subset is drawn from the whole payload, so a scoped run
		// reads its scope's documents instead.
		for i := range scopes {
			queryContext.payload = &scopes[i]
			// Each scope decodes its own results: a finding set is single-use
			// (findings empties it), so reinitialize it per scope.
			queryContext.findings = newFindingSet(c.compactFindingsAtDecode, routing)
			queryContext.findings.recordDuplicates = c.inventory != nil
			v, raised, severity, runErr := c.doRun(ctx, queryContext)
			if runErr != nil {
				err = runErr
				break
			}
			vuls = append(vuls, v...)
			moduleRaised += raised
			if moduleSeverity == "" {
				moduleSeverity = severity
			}
		}
	} else {
		vuls, moduleRaised, moduleSeverity, err = c.doRun(ctx, queryContext)
	}
	evalDur := time.Since(evalStart)
	contextLogger.Debug().Msgf("query timing: load=%s eval=%s query=%s",
		loadDur.Round(time.Millisecond), evalDur.Round(time.Millisecond), queries[queryID].Query)
	if err == nil {
		c.tracker.TrackQueryExecution(query.Metadata.Aggregation)
	}
	return QueryResult{
		vulnerabilities: vuls, moduleResultsRaised: moduleRaised, moduleSeverity: moduleSeverity, err: err, queryID: queryID, timing: timing,
	}
}

func (c *Inspector) Inspect(
	ctx context.Context, scanID string, files model.FileMetadatas, platforms []string,
) ([]model.Vulnerability, error) {
	prepared, err := c.prepareInspection(ctx, scanID, files, platforms, true)
	if err != nil {
		return nil, err
	}
	if prepared.scopedOnly {
		return prepared.scoped, nil
	}
	vulnerabilities, err := c.executeQueriesWithPlans(ctx, scanID, prepared.files, prepared.payloads, prepared.queries,
		prepared.stores, prepared.hashes, prepared.shared, prepared.routing, prepared.locator, prepared.occurrences,
		prepared.plans, prepared.batches)
	if err != nil {
		return nil, err
	}
	c.releasePostEvalFileData(prepared.files)
	return append(vulnerabilities, prepared.scoped...), nil
}

// prepareInspection prepares the evaluation of the legacy rules of platforms
// on files and, with scoped, evaluates the results rules on the units of
// files, whose findings it holds in scoped. scopedOnly means no legacy rule
// reads the documents, which are released: nothing is left to evaluate.
func (c *Inspector) prepareInspection(
	ctx context.Context, scanID string, files model.FileMetadatas, platforms []string, scoped bool,
) (*preparedInspection, error) {
	contextLogger := logger.FromContext(ctx)
	contextLogger.Debug().Msg("engine.Inspect()")

	queries := c.getQueriesByPlat(platforms)
	occurrences := c.inventoryDocuments(ctx, files)
	var pre scopedPrelude
	if scoped {
		if pre = c.scopedBefore(ctx, scanID, files, queries); pre.done {
			return &preparedInspection{scoped: pre.vulns, scopedOnly: true}, nil
		}
	}

	evalPlan, err := c.prepareEval(ctx, files, platforms, queries, occurrences)
	if err != nil {
		return nil, err
	}
	pre.vulns = c.scopedAfter(ctx, scanID, pre)

	// Must run after platform hook mutations (e.g. suppressing module bodies in place).
	combinedFiles := files.Combine(ctx, false)

	var extraDocs []model.Document
	var routing FindingRouter
	var locator FindingLocator
	if evalPlan != nil {
		extraDocs = evalPlan.ExtraDocs
		routing = evalPlan.Router
		locator = evalPlan.Locator
		// Synthetic files stand in for module instantiations of a file that has
		// already been read; they are only joined once findings need to be
		// attributed back to a call site.
		files = append(files, evalPlan.SyntheticFiles...)
	}

	// Compute the file map once and share it (read-only) across all workers and
	// payload partitioning.
	filesMap := files.ToMap()

	payloads, err := c.buildPlatformPayloads(ctx, filesMap, combinedFiles.Documents, extraDocs, queries)
	if err != nil {
		return nil, err
	}

	// Collect the trees released during conversion and recompute the heap goal
	// from the smaller live set before eval.
	if c.releaseDocumentsAfterPayload {
		runtime.GC()
	}

	// The payload is a self-contained ast.Value copy; only the line-info release
	// flag still needs configuring.
	if c.releaseDocumentsAfterPayload {
		for _, f := range filesMap {
			// Never release OriginalData at line-info load time: when line-info
			// trees are discarded during decode they are rebuilt by reparsing
			// OriginalData, so it must stay live until releasePostEvalFileData.
			f.SetReleaseOriginalDataAfterLineInfo(false)
		}
	}

	// Pre-build one inmem.Store per platform so LoadQuery does not re-parse the
	// same payload for every PrepareForEval call. The per-platform data hash is
	// folded into each compiled-query cache key so a compiled query is only
	// reused by a later scan whose base data is byte-identical.
	baseInputData := c.QueryLoader.precomputeBaseInputData()
	baseStores := precomputeBaseStores(baseInputData)
	baseDataHashes := hashBaseInputData(baseInputData)

	// Plan static rule prefiltering and parse rules in parallel once so
	// loadSharedQueries can reuse the parsed ASTs and skip compiling rules
	// provably unmatchable against this scan's documents (when not caching
	// or recording coverage).
	var rulePlans []ruleExecPlan
	if !c.enableCoverageReport {
		rulePlans = c.QueryLoader.planQueries(ctx, queries, payloads.index, c.numWorkers)
	}

	// Co-compile all rules + libraries once per platform into a shared compiler
	// (rules rewritten to unique packages) so the library AST is retained a single
	// time. Rules missing from the returned map (parse/compile failures) fall back
	// to isolated LoadQuery in the worker, so correctness is preserved even if
	// shared compilation partially fails.
	var sharedQueries map[int]*rego.PreparedEvalQuery
	var batches []queryBatch
	if c.useRulesCache {
		var cacheHit bool
		sharedQueries, cacheHit, err = c.QueryLoader.loadSharedQueriesCached(
			ctx, queries, baseStores, baseDataHashes)
		if err != nil {
			return nil, err
		}
		contextLogger.Info().Msgf("Shared compiler cache hit: %t", cacheHit)
	} else {
		canBatch := func(i int) bool {
			// A batch shares one payload; scoped Kubernetes rules need one
			// per render root, which only evalQuery provides.
			scoped := payloads.kubernetesScopes != nil && canonicalPlatformKey(queries[i].Platform) == platformKubernetes
			return !scoped && !c.hasRuleArguments(ctx, &queries[i])
		}
		sharedQueries, batches = c.QueryLoader.loadSharedQueriesWithBatches(
			ctx, queries, baseStores, rulePlans, payloads, canBatch, c.QueryConcurrency())
	}
	batchedCount := 0
	for _, b := range batches {
		batchedCount += len(b.queryIDs)
	}
	contextLogger.Info().Msgf("%d/%d queries served from shared compiler",
		len(sharedQueries)+batchedCount, len(queries))

	return &preparedInspection{files: filesMap, payloads: payloads, queries: queries,
		stores: baseStores, hashes: baseDataHashes, shared: sharedQueries, routing: routing, locator: locator,
		occurrences: occurrences, plans: rulePlans, batches: batches, scoped: pre.vulns}, nil
}

// scopedPrelude is what the results rules give before the legacy evaluation.
type scopedPrelude struct {
	roots *scopedRoots
	vulns []model.Vulnerability
	plans int
	// done means the configurations were inspected too, and the documents
	// released, since no legacy rule reads them.
	done bool
}

// scopedBefore inspects the plan units of files before the legacy evaluation
// of queries, which may release what the plans hold, and the configuration
// units too when no legacy rule reads the documents.
func (c *Inspector) scopedBefore(
	ctx context.Context, scanID string, files model.FileMetadatas, queries []model.QueryMetadata,
) scopedPrelude {
	if len(c.scopedQueries) == 0 {
		return scopedPrelude{}
	}
	pre := scopedPrelude{roots: c.newScopedRoots(files, nil)}
	pre.vulns, pre.plans = c.inspectPlanUnits(ctx, scanID, files, c.planRoots(pre.roots))
	if !c.readsLegacyDocuments(len(queries) > 0) {
		// The documents are released before the configurations decode, and
		// the files' data, which they read, after.
		for _, f := range files {
			f.Document = nil
		}
		pre.vulns = c.inspectScopedConfigs(ctx, scanID, pre.roots, pre.vulns, pre.plans)
		c.releasePostEvalFileData(files.ToMap())
		pre.done = true
	}
	return pre
}

// scopedAfter adds to the findings of pre those of the configuration units,
// once the platform hook ran, when pre inspected the plans.
func (c *Inspector) scopedAfter(ctx context.Context, scanID string, pre scopedPrelude) []model.Vulnerability {
	if pre.roots == nil {
		return pre.vulns
	}
	return c.inspectScopedConfigs(ctx, scanID, pre.roots, pre.vulns, pre.plans)
}

// prepareEval runs the platform hook, when there is one, on files.
func (c *Inspector) prepareEval(
	ctx context.Context, files model.FileMetadatas, platforms []string, queries []model.QueryMetadata,
	occurrences DocumentOccurrenceIndex,
) (*PlatformEvalPlan, error) {
	if c.platformHook == nil {
		return nil, nil
	}
	return c.platformHook.PrepareEval(ctx, &PlatformEvalRequest{
		Files:         files,
		Platforms:     platforms,
		Queries:       queries,
		RepoPath:      c.repoPath,
		FS:            c.fsys,
		Inventory:     c.inventory,
		Occurrences:   occurrences,
		RuleLibraries: c.platformRuleLibraries,
	})
}

// readsLegacyDocuments reports whether something reads what the legacy evaluation
// makes of the parsed documents of an Inspect call, legacy being whether
// legacy rules evaluate them: the platform hook's expansion of the Terraform modules, the payload
// and the evaluation. Results rules read the units they decode instead, which
// read the modules through the same filesystem, so a content-push scan still
// escalates a missing one. With results rules loaded and no legacy rule, two
// consumers are left: the inventory, whose Terraform rows the legacy evaluation
// lists (a unit lists only those it has not), and the JSON payload export,
// which writes the documents the platform hook rewrote, so keeps them past
// the payload.
func (c *Inspector) readsLegacyDocuments(legacy bool) bool {
	return legacy || len(c.scopedQueries) == 0 || c.inventory != nil || !c.releaseDocumentsAfterPayload
}

// SkipsLegacyDocuments reports whether legacy document trees parsed for
// platforms will never be read by any rule or inventory sink
// (readsLegacyDocuments): the platforms are Terraform's, and no legacy rule
// of Terraform is loaded.
func (c *Inspector) SkipsLegacyDocuments(platforms []string) bool {
	if c == nil || len(platforms) == 0 || c.QueryLoader == nil {
		return false
	}
	for _, p := range platforms {
		if canonicalPlatformKey(p) != platformTerraform {
			return false
		}
	}
	legacy := false
	for i := range c.QueryLoader.QueriesMetadata {
		legacy = legacy || canonicalPlatformKey(c.QueryLoader.QueriesMetadata[i].Platform) == platformTerraform
	}
	return !c.readsLegacyDocuments(legacy)
}

// freeOSMemoryFileThreshold avoids running full STW GC + madvise on tiny
// platform services (e.g. a handful of Dockerfiles on a multi-platform repo).
const freeOSMemoryFileThreshold = 200

// releasePostEvalFileData drops OriginalData and LinesOriginalData after eval
// (detectors have run, line-info documents are lazily reparsed), reclaiming the
// raw input content before the report phase.
func (c *Inspector) releasePostEvalFileData(filesMap map[string]*model.FileMetadata) {
	if !c.releasePostEvalData {
		return
	}
	for _, f := range filesMap {
		f.ReleasePostEvalData()
	}
	if len(filesMap) >= freeOSMemoryFileThreshold {
		debug.FreeOSMemory()
	}
}

// ReleaseDetectorCaches drops per-scan parse caches held by line detectors once
// all services have finished evaluating.
func (c *Inspector) ReleaseDetectorCaches() {
	if c == nil || !c.releasePostEvalData {
		return
	}
	c.detector.ReleaseCaches()
}

// executeQueries runs all prepared queries concurrently and collects vulnerabilities.
func (c *Inspector) executeQueries( //nolint:unused // invoked directly by inspector_test.go
	ctx context.Context,
	scanID string,
	filesMap map[string]*model.FileMetadata,
	payloads platformPayloads,
	queries []model.QueryMetadata,
	baseStores map[string]storage.Store,
	baseDataHashes map[string]uint64,
	sharedQueries map[int]*rego.PreparedEvalQuery,
	routing FindingRouter,
	locator FindingLocator,
) ([]model.Vulnerability, error) {
	return c.executeQueriesWithPlans(ctx, scanID, filesMap, payloads, queries,
		baseStores, baseDataHashes, sharedQueries, routing, locator, nil, nil, nil)
}

type queryEvalUnit struct {
	batchIdx int // >= 0 for a batch, -1 for a single query
	queryID  int
}

func buildQueryEvalUnits(numQueries int, batches []queryBatch) []queryEvalUnit {
	inBatch := make([]bool, numQueries)
	for _, b := range batches {
		for _, qid := range b.queryIDs {
			inBatch[qid] = true
		}
	}
	units := make([]queryEvalUnit, 0, len(batches)+numQueries)
	for bi := range batches {
		units = append(units, queryEvalUnit{batchIdx: bi, queryID: -1})
	}
	for i := range numQueries {
		if !inBatch[i] {
			units = append(units, queryEvalUnit{batchIdx: -1, queryID: i})
		}
	}
	return units
}

func (c *Inspector) runQueryUnits(
	ctx context.Context,
	scanID string,
	filesMap map[string]*model.FileMetadata,
	payloads platformPayloads,
	queries []model.QueryMetadata,
	baseStores map[string]storage.Store,
	baseDataHashes map[string]uint64,
	sharedQueries map[int]*rego.PreparedEvalQuery,
	routing FindingRouter,
	locator FindingLocator,
	occurrences DocumentOccurrenceIndex,
	rulePlans []ruleExecPlan,
	batches []queryBatch,
	results []QueryResult,
) error {
	if len(batches) == 0 {
		return utils.ForEach(ctx, queries, utils.PoolOptions{Workers: c.numWorkers, CPUBound: true},
			func(ctx context.Context, _ model.QueryMetadata, i int) error {
				var plan *ruleExecPlan
				if i < len(rulePlans) {
					plan = &rulePlans[i]
				}
				results[i] = c.evalQuery(ctx, scanID, filesMap, payloads, queries, i,
					baseStores, baseDataHashes, sharedQueries, routing, locator, occurrences, plan)
				return nil
			})
	}
	units := buildQueryEvalUnits(len(queries), batches)
	return utils.ForEach(ctx, units, utils.PoolOptions{Workers: c.numWorkers, CPUBound: true},
		func(ctx context.Context, u queryEvalUnit, _ int) error {
			if u.batchIdx >= 0 {
				c.evalQueryBatch(ctx, scanID, filesMap, payloads, queries, batches[u.batchIdx],
					baseStores, baseDataHashes, sharedQueries, routing, locator, occurrences, rulePlans, results)
				return nil
			}
			var plan *ruleExecPlan
			if u.queryID < len(rulePlans) {
				plan = &rulePlans[u.queryID]
			}
			results[u.queryID] = c.evalQuery(ctx, scanID, filesMap, payloads, queries, u.queryID,
				baseStores, baseDataHashes, sharedQueries, routing, locator, occurrences, plan)
			return nil
		})
}

func (c *Inspector) executeQueriesWithPlans(
	ctx context.Context,
	scanID string,
	filesMap map[string]*model.FileMetadata,
	payloads platformPayloads,
	queries []model.QueryMetadata,
	baseStores map[string]storage.Store,
	baseDataHashes map[string]uint64,
	sharedQueries map[int]*rego.PreparedEvalQuery,
	routing FindingRouter,
	locator FindingLocator,
	occurrences DocumentOccurrenceIndex,
	rulePlans []ruleExecPlan,
	batches []queryBatch,
) ([]model.Vulnerability, error) {
	contextLogger := logger.FromContext(ctx)
	vulnerabilities := make([]model.Vulnerability, 0)

	// OPA eval generates massive transient allocations that outpace the default GC,
	// driving peak RSS well above the live set; a background ticker forces a
	// collection every 30s. Only for heap-gated scans (c.evalGcRelief): mid-size
	// corpora keep the default pacing.
	if c.evalGcRelief {
		const evalGcInterval = 30 * time.Second
		gcCtx, gcCancel := context.WithCancel(ctx)
		defer gcCancel()
		go func() {
			ticker := time.NewTicker(evalGcInterval)
			defer ticker.Stop()
			for {
				select {
				case <-ticker.C:
					runtime.GC()
				case <-gcCtx.Done():
					return
				}
			}
		}()
	}

	results := make([]QueryResult, len(queries))
	err := c.runQueryUnits(ctx, scanID, filesMap, payloads, queries,
		baseStores, baseDataHashes, sharedQueries, routing, locator, occurrences, rulePlans, batches, results)
	// The closure never returns a non-nil error itself, so ForEach only reports
	// context cancellation here; surfacing it keeps a canceled scan from being
	// reported as a successful scan with partial/empty results.
	if err != nil {
		return vulnerabilities, err
	}

	// Aggregate serially: processResult mutates shared state.
	moduleVulns := make(map[string]moduleVulnCounts)
	for i := range results {
		processResult(ctx, &results[i], &vulnerabilities, &moduleVulns, queries, c)
	}
	for name, counts := range moduleVulns {
		event := contextLogger.Info()
		if counts.unique != counts.raised {
			event = event.Int("uniqueFindings", counts.unique)
		}
		event.Msgf("Found %d of module vulnerability %s", counts.raised, name)
	}

	return vulnerabilities, nil
}

type moduleVulnCounts struct {
	raised, unique int
}

// nolint:gocritic
func processResult(ctx context.Context, result *QueryResult,
	vulnerabilities *[]model.Vulnerability, moduleVulns *map[string]moduleVulnCounts,
	queries []model.QueryMetadata, c *Inspector) {
	contextLogger := logger.FromContext(ctx)
	if result.err != nil {
		contextLogger.Warn().Err(result.err).Msgf("query failed to execute: %s", queries[result.queryID].Query)
		c.failedQueriesMu.Lock()
		c.failedQueries[queries[result.queryID].Query] = result.err
		c.failedQueriesMu.Unlock()
		return
	}

	uniqueModule := 0
	moduleName := queries[result.queryID].Query
	var moduleSeverity model.Severity
	// nolint:gocritic
	for _, vulnerability := range result.vulnerabilities {
		if vulnerability.ResourceType == moduleCallRoot {
			uniqueModule++
			if moduleSeverity == "" {
				moduleSeverity = vulnerability.Severity
			}
		}
	}
	// A surviving finding's severity is already resolved. When every module
	// result was filtered or deduplicated and no finding survived, the raw
	// pre-decode fallback is only upper-cased. Overrides, oldSeverity, and
	// the INFO default are not applied.
	if moduleSeverity == "" && result.moduleSeverity != "" {
		moduleSeverity = getSeverity(strings.ToUpper(string(result.moduleSeverity)))
	}
	raisedModule := result.moduleResultsRaised
	if raisedModule == 0 {
		raisedModule = uniqueModule
	}
	if raisedModule > 0 {
		counts := (*moduleVulns)[moduleName]
		if counts.raised == 0 && moduleSeverity != "" {
			contextLogger.Info().Msgf("Found module vulnerability %s of severity %s", moduleName, moduleSeverity)
		}
		counts.raised += raisedModule
		counts.unique += uniqueModule
		(*moduleVulns)[moduleName] = counts
	}
	*vulnerabilities = append(*vulnerabilities, result.vulnerabilities...)
	// The aggregate holds a copy, so releasing the rule's own slice keeps the
	// scan from holding every finding twice until aggregation is done.
	result.vulnerabilities = nil
}

// LenQueriesByPlat returns the number of queries by platforms
func (c *Inspector) LenQueriesByPlat(platforms []string) int {
	count := 0
	for _, query := range c.QueryLoader.QueriesMetadata {
		if contains(platforms, query.Platform) {
			c.tracker.TrackQueryExecuting(query.Aggregation)
			count++
		}
	}
	return count
}

func (c *Inspector) getQueriesByPlat(platforms []string) []model.QueryMetadata {
	queries := make([]model.QueryMetadata, 0)
	for _, query := range c.QueryLoader.QueriesMetadata {
		if contains(platforms, query.Platform) {
			queries = append(queries, query)
		}
	}
	return queries
}

// EnableCoverageReport enables the flag to create a coverage report
func (c *Inspector) EnableCoverageReport() {
	c.enableCoverageReport = true
}

// GetCoverageReport returns the scan coverage report
func (c *Inspector) GetCoverageReport() cover.Report {
	return c.coverageReport
}

// GetFailedQueries returns a map of failed queries and the associated error.
// It returns a copy taken under failedQueriesMu so callers can read the result
// safely even if a scan is still writing to the underlying map.
func (c *Inspector) GetFailedQueries() map[string]error {
	c.failedQueriesMu.Lock()
	defer c.failedQueriesMu.Unlock()
	return maps.Clone(c.failedQueries)
}

func ruleArgumentsValue(rc *config.IacRuleConfig) (ast.Value, bool, error) {
	if rc.Arguments == nil {
		return nil, false, nil
	}

	value, err := ast.InterfaceToValue(rc.Arguments)
	if err != nil {
		return nil, false, err
	}
	return value, true, nil
}

func withRuleArguments(payload, args ast.Value) (ast.Value, error) {
	obj, ok := payload.(ast.Object)
	if !ok {
		return nil, fmt.Errorf("expected OPA input payload object, got %T", payload)
	}

	out := ast.NewObject()
	_ = obj.Iter(func(k, v *ast.Term) error {
		out.Insert(k, v)
		return nil
	})
	out.Insert(ast.StringTerm("arguments"), ast.NewTerm(args))
	return out, nil
}

func queryIDsFromMetadata(ctx context.Context, metadata *model.QueryMetadata) (queryID, legacyQueryID string, legacyQueryIDs []string) {
	queryID = DefaultQueryID
	legacyQueryID = DefaultQueryID
	if id, err := mapKeyToString(ctx, metadata.Metadata, "id", false); err == nil && id != nil {
		queryID = *id
	}
	if legacyID, err := mapKeyToString(ctx, metadata.Metadata, "legacyId", true); err == nil && legacyID != nil {
		legacyQueryID = *legacyID
	}
	legacyQueryIDs = utils.RuleIDsFromMetadata(metadata.Metadata["legacyIds"])
	return queryID, legacyQueryID, legacyQueryIDs
}

func (c *Inspector) doRun(ctx context.Context, qCtx *QueryContext) (
	vulns []model.Vulnerability, moduleRaised int, moduleSeverity model.Severity, err error,
) {
	contextLogger := logger.FromContext(ctx)
	defer func() {
		if r := recover(); r != nil {
			errMessage := fmt.Sprintf("Recovered from panic during query '%s' run. ", qCtx.Query.Metadata.Query)
			err = fmt.Errorf("panic: %v\n%s", r, string(debug.Stack()))
			contextLogger.Err(err).Msg(errMessage)
		}
	}()

	payload := *qCtx.payload
	queryID, legacyQueryID, legacyQueryIDs := queryIDsFromMetadata(ctx, &qCtx.Query.Metadata)
	if rc, found := LookupRuleConfig(c.ruleConfigs, queryID, legacyQueryID, legacyQueryIDs); found {
		if args, ok, err := ruleArgumentsValue(&rc); err != nil {
			return nil, 0, "", errors.Wrap(err, "Failed to prepare rule arguments for query "+queryID)
		} else if ok {
			payload, err = withRuleArguments(payload, args)
			if err != nil {
				return nil, 0, "", err
			}
		}
	}
	options := []rego.EvalOption{rego.EvalParsedInput(payload), rego.EvalVirtualCache(newIdentityVirtualCache())}

	var cov *cover.Cover
	if c.enableCoverageReport {
		cov = cover.New()
		options = append(options, rego.EvalQueryTracer(cov))
	}

	evalStart := time.Now()
	results, err := qCtx.Query.OpaQuery.Eval(qCtx.Ctx, options...)
	evalDuration := time.Since(evalStart)
	if qCtx.timing != nil {
		qCtx.timing.Measured = true
		qCtx.timing.Evaluation += evalDuration
	}
	qCtx.payload = nil
	if err != nil {
		if topdown.IsCancel(err) {
			return nil, 0, "", errors.Wrap(err, "query evaluation canceled (scan aborting)")
		}

		return nil, 0, "", errors.Wrap(err, "failed to evaluate query")
	}
	if c.enableCoverageReport && cov != nil {
		module, parseErr := ast.ParseModuleWithOpts(
			qCtx.Query.Metadata.Query,
			qCtx.Query.Metadata.Content,
			ast.ParserOptions{RegoVersion: ast.RegoV1},
		)
		if parseErr != nil {
			return nil, 0, "", errors.Wrap(parseErr, "failed to parse coverage module")
		}

		c.coverageReport = cov.Report(map[string]*ast.Module{
			qCtx.Query.Metadata.Query: module,
		})
	}

	decodeStart := time.Now()
	vulns, moduleRaised, moduleSeverity, err = c.DecodeQueryResults(ctx, qCtx, qCtx.Ctx, results, evalDuration)
	decodeDuration := time.Since(decodeStart)
	if qCtx.timing != nil {
		qCtx.timing.Decode += decodeDuration
	}

	// Flag slow rules so they can be debugged/optimized later
	if total := evalDuration + decodeDuration; total > slowQueryWarnThreshold {
		contextLogger.Warn().
			Str("event", "slow_rule").
			Str("queryID", qCtx.Query.Metadata.Query).
			Str("platform", qCtx.Query.Metadata.Platform).
			Int64("evalMs", evalDuration.Milliseconds()).
			Int64("decodeMs", decodeDuration.Milliseconds()).
			Int64("totalMs", total.Milliseconds()).
			Int64("thresholdMs", slowQueryWarnThreshold.Milliseconds()).
			Msg("slow rule")
	}
	return vulns, moduleRaised, moduleSeverity, err
}

func (c *Inspector) TransformJsonencodeInPayload(ctx context.Context, value ast.Value) ast.Value {
	switch v := value.(type) {
	case ast.Object:
		newObj := ast.NewObject()
		_ = v.Iter(func(k *ast.Term, val *ast.Term) error {
			newVal := c.TransformJsonencodeInPayload(ctx, val.Value)
			newObj.Insert(k, ast.NewTerm(newVal))
			return nil
		})
		return newObj

	case *ast.Array:
		terms := []*ast.Term{}
		for i := 0; i < v.Len(); i++ {
			elem := v.Elem(i)
			transformed := c.TransformJsonencodeInPayload(ctx, elem.Value)
			terms = append(terms, ast.NewTerm(transformed))
		}
		return ast.NewArray(terms...)

	case ast.String:
		str := string(v)
		if strings.Contains(str, "jsonencode(") {
			// Only try to parse if jsonencode is at the top level (not nested in another function)
			// Check if the string starts with jsonencode or ${jsonencode after trimming
			trimmed := strings.TrimSpace(str)
			if strings.HasPrefix(trimmed, "jsonencode(") || strings.HasPrefix(trimmed, "${jsonencode(") {
				if parsed, err := hclexpr.ParseJsonencode(str); err == nil {
					if astVal, err := ast.InterfaceToValue(parsed); err == nil {
						return astVal
					}
				}
				return v
			}
			// If jsonencode is nested in another function (e.g., sha1(jsonencode(...))),
			// skip transformation and return the original value
		}
		return v

	default:
		return v
	}
}

func (c *Inspector) interfaceToPayloadValue(
	ctx context.Context,
	value interface{},
	cons *payloadHashCons,
) (ast.Value, error) {
	switch v := value.(type) {
	case map[string]interface{}:
		return c.mapToPayloadValue(ctx, v, cons)
	case []interface{}:
		return c.sliceToPayloadValue(ctx, v, cons)
	case string:
		return c.stringToPayloadValue(ctx, v, cons), nil
	case bool:
		return ast.Boolean(v), nil
	case nil:
		return ast.Null{}, nil
	default:
		converted, err := ast.InterfaceToValue(value)
		if err != nil {
			return nil, err
		}
		if s, ok := converted.(ast.String); ok {
			return c.stringToPayloadValue(ctx, string(s), cons), nil
		}
		return converted, nil
	}
}

func (c *Inspector) stringToPayloadValue(ctx context.Context, s string, cons *payloadHashCons) ast.Value {
	converted := ast.String(s)
	if !cons.transformJsonencode || !strings.Contains(s, "jsonencode(") {
		return converted
	}
	if transformed, ok := cons.jsonencodeCache[converted]; ok {
		return transformed
	}
	transformed := c.TransformJsonencodeInPayload(ctx, converted)
	cons.jsonencodeCache[converted] = transformed
	return transformed
}

func (c *Inspector) sliceToPayloadValue(
	ctx context.Context,
	v []interface{},
	cons *payloadHashCons,
) (ast.Value, error) {
	pointer := reflect.ValueOf(v).Pointer()
	if pointer != 0 {
		if memo, ok := cons.byPointer[pointer]; ok && cons.pointerMemoMatches(memo, v) {
			return memo.val, nil
		}
	}
	terms := make([]*ast.Term, 0, len(v))
	contentKey := hashConsBase
	for _, raw := range v {
		converted, err := c.interfaceToPayloadValue(ctx, raw, cons)
		if err != nil {
			return nil, err
		}
		h, ok := cons.valHash[converted]
		if !ok {
			h = hashConsScalarKey(converted)
			cons.valHash[converted] = h
		}
		contentKey = contentKey.mix(h)
		terms = append(terms, cons.valueTerm(converted))
	}
	array := ast.NewArray(terms...)
	// Same shallow verification as maps: a content-key hit requires the
	// pointer-identical canonical element value at every index (see
	// mapToPayloadValue).
	if existing, ok := cons.lookupCanonicalArray(contentKey, terms); ok {
		if pointer != 0 {
			cons.setPointerMemo(pointer, v, existing)
		}
		return existing, nil
	}
	cons.valHash[array] = contentKey
	cons.byContent[contentKey] = array
	if pointer != 0 {
		cons.setPointerMemo(pointer, v, array)
	}
	return array, nil
}

type payloadChildPair struct {
	key  string
	term *ast.Term
	hash hashConsKey
}

// mapToPayloadValue converts a map node, hash-consing the result: children are
// converted first so the content key can mix their canonical keys.
func (c *Inspector) mapToPayloadValue(
	ctx context.Context,
	v map[string]interface{},
	cons *payloadHashCons,
) (ast.Value, error) {
	pointer := reflect.ValueOf(v).Pointer()
	if pointer != 0 {
		if memo, ok := cons.byPointer[pointer]; ok && cons.pointerMemoMatches(memo, v) {
			return memo.val, nil
		}
	}
	pairs := make([]payloadChildPair, 0, len(v))
	for key, raw := range v {
		converted, err := c.interfaceToPayloadValue(ctx, raw, cons)
		if err != nil {
			return nil, err
		}
		h, ok := cons.valHash[converted]
		if !ok {
			h = hashConsScalarKey(converted)
			cons.valHash[converted] = h
		}
		pairs = append(pairs, payloadChildPair{key: key, term: cons.valueTerm(converted), hash: h})
	}
	sort.Slice(pairs, func(i, j int) bool { return pairs[i].key < pairs[j].key })

	contentKey := hashConsBase
	for _, p := range pairs {
		contentKey = contentKey.mixString(p.key).mix(p.hash)
	}

	// A content-key hit is verified shallowly against the stored canonical
	// object: same key count, and the pointer-identical canonical value for
	// every key. Children are canonicalized by the build, so pointer equality
	// of the child values implies equality of the whole subtree — no deep
	// comparison of the source trees (which would both cost CPU on the hot
	// conversion path and pin them, defeating the progressive document
	// release).
	if existing, ok := cons.lookupCanonicalObject(contentKey, pairs); ok {
		if pointer != 0 {
			cons.setMapPointerMemo(pointer, v, pairs, existing)
		}
		return existing, nil
	}
	object := ast.NewObjectWithCapacity(len(pairs))
	for _, p := range pairs {
		object.Insert(cons.stringTerm(p.key), p.term)
	}
	cons.valHash[object] = contentKey
	cons.byContent[contentKey] = object
	if pointer != 0 {
		cons.setMapPointerMemo(pointer, v, pairs, object)
	}
	return object, nil
}

// hashConsKey is a 128-bit content key; lookups verify shallowly against the
// stored canonical value, so a collision only costs sharing, never correctness.
type hashConsKey [2]uint64

// hashConsBase seeds every content key; the combiners are FNV-1a-style mixes,
// sufficient because keys are verified shallowly against canonical children.
var hashConsBase = hashConsKey{1469598103934665603, 2166136261}

func (k hashConsKey) mix(x hashConsKey) hashConsKey {
	k[0] = (k[0] ^ x[0]) * 1099511628211
	k[1] = (k[1]<<7 ^ x[1]>>57) + x[0]*0x9E3779B97F4A7C15
	return k
}

func (k hashConsKey) mixString(s string) hashConsKey {
	for i := 0; i < len(s); i++ {
		k[0] = (k[0] ^ uint64(s[i])) * 1099511628211
		k[1] = (k[1] ^ uint64(s[i])) * 309485009
	}
	return k
}

func hashConsScalarKey(v ast.Value) hashConsKey {
	k := hashConsBase
	switch t := v.(type) {
	case ast.String:
		return k.mixString(string(t))
	case ast.Number:
		return k.mixString(string(t))
	case ast.Boolean:
		if t {
			return k.mixString("\u0001")
		}
		return k.mixString("\u0000")
	case ast.Null:
		return k.mixString("\u0002")
	}
	return k.mixString(v.String())
}

// payloadHashCons is the per-payload-build interning state: byPointer memoizes
// conversions by source-node address, byContent dedups structurally identical
// subtrees at different addresses (label blocks and CRD skeletons repeat across
// nearly every manifest), and terms/strTerms share Term wrappers. Neither
// table retains source trees — byContent stores only the canonical ast.Value
// and byPointer hits are fingerprint-validated — so trees can be released
// progressively mid-build.
type payloadHashCons struct {
	byPointer map[uintptr]pointerMemo
	valHash   map[ast.Value]hashConsKey
	byContent map[hashConsKey]ast.Value
	terms     map[ast.Value]*ast.Term
	strTerms  map[string]*ast.Term
	// jsonencodeCache memoizes TransformJsonencodeInPayload results per
	// input scalar value.
	jsonencodeCache     map[ast.Value]ast.Value
	transformJsonencode bool
}

// pointerMemo is a byPointer entry: the converted value plus a fingerprint of
// the source node. Trees freed mid-build can have their addresses reused, so a
// hit is trusted only when the fingerprint still matches — equal fingerprints
// mean content-equal nodes.
type pointerMemo struct {
	val ast.Value
	fp  hashConsKey
}

func newPayloadHashCons() *payloadHashCons {
	return &payloadHashCons{
		byPointer:           make(map[uintptr]pointerMemo),
		valHash:             make(map[ast.Value]hashConsKey),
		byContent:           make(map[hashConsKey]ast.Value),
		terms:               make(map[ast.Value]*ast.Term),
		strTerms:            make(map[string]*ast.Term),
		jsonencodeCache:     make(map[ast.Value]ast.Value),
		transformJsonencode: true,
	}
}

// setMapPointerMemo computes the fingerprint directly from already-sorted pairs
// so mapToPayloadValue does not allocate and sort map keys a second time.
func (cons *payloadHashCons) setMapPointerMemo(
	pointer uintptr,
	v map[string]interface{},
	sortedPairs []payloadChildPair,
	val ast.Value,
) {
	fp := hashConsBase
	for _, p := range sortedPairs {
		id, ok := childIdentity(v[p.key])
		if !ok {
			return
		}
		fp = fp.mixString(p.key).mix(id)
	}
	cons.byPointer[pointer] = pointerMemo{val: val, fp: fp}
}

// setPointerMemo records the conversion of the source node at the given
// address, keyed by a fingerprint that can be re-checked on every later
// lookup of that address.
func (cons *payloadHashCons) setPointerMemo(pointer uintptr, v interface{}, val ast.Value) {
	if fp, ok := nodeFingerprintOf(v); ok {
		cons.byPointer[pointer] = pointerMemo{val: val, fp: fp}
	}
}

// pointerMemoMatches validates a byPointer hit by fingerprint; non-canonical
// types have no fingerprint and never validate.
func (cons *payloadHashCons) pointerMemoMatches(memo pointerMemo, v interface{}) bool {
	fp, ok := nodeFingerprintOf(v)
	return ok && fp == memo.fp
}

// nodeFingerprintOf computes a node's identity fingerprint from its key
// strings and children's identities; equal fingerprints mean content-equal.
func nodeFingerprintOf(v interface{}) (hashConsKey, bool) {
	switch t := v.(type) {
	case map[string]interface{}:
		keys := make([]string, 0, len(t))
		for key := range t {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		fp := hashConsBase
		for _, key := range keys {
			id, ok := childIdentity(t[key])
			if !ok {
				return hashConsKey{}, false
			}
			fp = fp.mixString(key).mix(id)
		}
		return fp, true
	case []interface{}:
		fp := hashConsBase
		for _, elem := range t {
			id, ok := childIdentity(elem)
			if !ok {
				return hashConsKey{}, false
			}
			fp = fp.mix(id)
		}
		return fp, true
	default:
		return hashConsKey{}, false
	}
}

// childIdentity returns a child's identity: address for containers, value for
// scalars; non-canonical types disable memoization for their parents.
func childIdentity(v interface{}) (hashConsKey, bool) {
	switch t := v.(type) {
	case map[string]interface{}:
		p := reflect.ValueOf(t).Pointer()
		return hashConsKey{uint64(p), ^uint64(p)}, true
	case []interface{}:
		p := reflect.ValueOf(t).Pointer()
		return hashConsKey{uint64(p), ^uint64(p)}, true
	case string:
		return hashConsBase.mixString(t), true
	case bool:
		if t {
			return hashConsBase.mixString("\u0001"), true
		}
		return hashConsBase.mixString("\u0000"), true
	case float64:
		// float64 is the only other scalar in sanitized documents (see
		// normalizeScalar in model_yaml.go).
		return hashConsBase.mixString(strconv.FormatFloat(t, 'g', -1, 64)), true
	case nil:
		return hashConsBase.mixString("\u0002"), true
	default:
		return hashConsKey{}, false
	}
}

// lookupCanonicalObject returns the stored object for a content key when the
// candidate matches shallowly (same key count, pointer-identical canonical
// value per key). A 128-bit collision falls through as a miss.
func (cons *payloadHashCons) lookupCanonicalObject(key hashConsKey, pairs []payloadChildPair) (ast.Value, bool) {
	stored, ok := cons.byContent[key].(ast.Object)
	if !ok || stored.Len() != len(pairs) {
		return nil, false
	}
	for _, p := range pairs {
		if sv := stored.Get(cons.stringTerm(p.key)); sv == nil || sv.Value != p.term.Value {
			return nil, false
		}
	}
	return stored, true
}

// lookupCanonicalArray is lookupCanonicalObject for arrays: same length and
// the pointer-identical canonical element value at every index.
func (cons *payloadHashCons) lookupCanonicalArray(key hashConsKey, terms []*ast.Term) (ast.Value, bool) {
	stored, ok := cons.byContent[key].(*ast.Array)
	if !ok || stored.Len() != len(terms) {
		return nil, false
	}
	for i := range terms {
		if stored.Elem(i).Value != terms[i].Value {
			return nil, false
		}
	}
	return stored, true
}

// valueTerm returns a shared Term wrapper for a canonical value.
func (cons *payloadHashCons) valueTerm(v ast.Value) *ast.Term {
	if t, ok := cons.terms[v]; ok {
		return t
	}
	t := ast.NewTerm(v)
	cons.terms[v] = t
	return t
}

// stringTerm returns a shared StringTerm for a map key.
func (cons *payloadHashCons) stringTerm(s string) *ast.Term {
	if t, ok := cons.strTerms[s]; ok {
		return t
	}
	t := ast.StringTerm(s)
	cons.strTerms[s] = t
	return t
}

// DecodeQueryResults decodes the results into []model.Vulnerability.
// moduleRaised is how many ResourceType=="module" results were decoded before
// identity dedup.
func (c *Inspector) DecodeQueryResults(
	ctx context.Context,
	qCtx *QueryContext,
	ctxTimeout context.Context,
	results rego.ResultSet,
	queryDuration time.Duration) ([]model.Vulnerability, int, model.Severity, error) {
	contextLogger := logger.FromContext(ctx)
	queryResultItems, err := resultItems(results)
	if err != nil {
		return nil, 0, "", err
	}
	if qCtx.discardLineInfoAfterUse {
		// Group findings by file so each file's line-info tree is built once and
		// discarded on its last finding (advanceLineInfoFile); without grouping,
		// interleaved documentIds would discard and reparse per transition.
		// Stable keeps the per-file ordering the query produced.
		sort.SliceStable(queryResultItems, func(i, j int) bool {
			return resultDocumentID(queryResultItems[i]) < resultDocumentID(queryResultItems[j])
		})
	}

	findings := qCtx.findings
	if findings == nil {
		findings = newFindingSet(false, nil)
	}
	failedDetectLine := false
	canceled := false
	moduleRaised := 0
	var moduleSeverity model.Severity
	var activeLineInfoFile string
decodeLoop:
	for i := range queryResultItems {
		queryResultItem := queryResultItems[i]
		// Each item is decoded once; dropping it as it is read lets a rule
		// raising many findings hold one decoded item rather than all of them.
		queryResultItems[i] = nil
		select {
		case <-ctxTimeout.Done():
			// Scan canceled (shutdown/error). Stop decoding entirely. The partial
			// result is discarded by the aborting scan. break must exit the loop.
			canceled = true
			break decodeLoop
		default:
			activeLineInfoFile = advanceLineInfoFile(qCtx, activeLineInfoFile, resultDocumentID(queryResultItem))
			moduleRaised, moduleSeverity = countModuleResult(queryResultItem, moduleRaised, moduleSeverity)
			vulnerability, aux := getVulnerabilitiesFromQuery(ctx, qCtx, c, queryResultItem, queryDuration)
			if aux {
				failedDetectLine = aux
			}
			if vulnerability != nil && !aux {
				findings.addRouted(ctx, c, vulnerability)
			}
		}
	}

	if canceled {
		contextLogger.Err(ctxTimeout.Err()).Msgf(
			"Scan canceled while processing results of the query: %s %s",
			qCtx.Query.Metadata.Platform,
			qCtx.Query.Metadata.Query)
	}

	if failedDetectLine {
		c.tracker.FailedDetectLine()
	}

	if qCtx.discardLineInfoAfterUse && activeLineInfoFile != "" {
		if fm := qCtx.Files[activeLineInfoFile]; fm != nil {
			fm.DiscardLineInfoDocument()
			fm.ReleaseSubstringIndex()
		}
	}

	return findings.findings(), moduleRaised, moduleSeverity, nil
}

func countModuleResult(item interface{}, raised int, severity model.Severity) (int, model.Severity) {
	if resultResourceType(item) != moduleCallRoot {
		return raised, severity
	}
	if severity == "" {
		severity = resultSeverity(item)
	}
	return raised + 1, severity
}

// resultResourceType is the resourceType a rule result raised, before decode
// drops or deduplicates it.
func resultResourceType(item interface{}) string {
	m, ok := item.(map[string]interface{})
	if !ok {
		return ""
	}
	resourceType, _ := m["resourceType"].(string)
	return resourceType
}

func resultSeverity(item interface{}) model.Severity {
	m, ok := item.(map[string]interface{})
	if !ok {
		return ""
	}
	switch severity := m["severity"].(type) {
	case model.Severity:
		return severity
	case string:
		return model.Severity(severity)
	default:
		return ""
	}
}

func advanceLineInfoFile(qCtx *QueryContext, active, nextID string) string {
	if !qCtx.discardLineInfoAfterUse || nextID == "" || nextID == active {
		return active
	}
	if active != "" {
		if fm := qCtx.Files[active]; fm != nil {
			// Module instances of one file share its tree: keep it across them.
			if next := qCtx.Files[nextID]; next != nil && next.LineInfoShareKey() == fm.LineInfoShareKey() {
				return nextID
			}
			fm.DiscardLineInfoDocument()
			fm.ReleaseSubstringIndex()
		}
	}
	return nextID
}

// resultDocumentID returns the file id a result item points at.
func resultDocumentID(item interface{}) string {
	if m, ok := item.(map[string]interface{}); ok {
		if id, ok := m["documentId"].(string); ok && id != "" {
			return id
		}
		if id, ok := m["_dd_id"].(string); ok {
			return id
		}
	}
	return ""
}

// resultItems extracts the finding objects bound to "result" by a query.
func resultItems(results rego.ResultSet) ([]interface{}, error) {
	if len(results) == 0 {
		return nil, ErrNoResult
	}
	queryResult, ok := results[0].Bindings["result"]
	if !ok {
		return nil, ErrNoResult
	}
	items, ok := queryResult.([]interface{})
	if !ok {
		return nil, ErrInvalidResult
	}
	return items, nil
}

func getVulnerabilitiesFromQuery(ctx context.Context, qCtx *QueryContext, c *Inspector,
	queryResultItem interface{}, queryDuration time.Duration) (*model.Vulnerability, bool) {
	contextLogger := logger.FromContext(ctx)
	vulnerability, err := c.vb(ctx, qCtx, c.tracker, queryResultItem, c.detector, queryDuration)
	if err != nil && err.Error() == ErrNoResult.Error() {
		// Ignoring bad results
		return nil, false
	}
	if err != nil {
		c.failedQueriesMu.Lock()
		if _, ok := c.failedQueries[qCtx.Query.Metadata.Query]; !ok {
			c.failedQueries[qCtx.Query.Metadata.Query] = err
		}
		c.failedQueriesMu.Unlock()

		return nil, false
	}
	file, ok := qCtx.Files[vulnerability.FileID]
	if !ok || file == nil {
		return nil, false
	}
	file = qCtx.findingSourceFile(file, vulnerability.TerraformOverride)

	if c.droppedByPathFilters(ctx, file, vulnerability) {
		return nil, false
	}

	commands, ignoreLines, ignoredFile := sourceComments(ctx, file, vulnerability)
	if ignoredFile {
		return nil, false
	}
	if reported := vulnerability.ReportedComments; reported != nil {
		// A finding reported in another file than the scanned one (a plan finding mapped to HCL)
		// is subject to that file's comments.
		commands, ignoreLines = reported.Commands, reported.IgnoreLines
		if _, ignored := commands["ignore"]; ignored {
			contextLogger.Debug().Msgf("Suppressing vulnerability reported in ignored file %s", vulnerability.FileName)
			MarkSuppressed(vulnerability, model.SuppressionJustificationIgnoreComment)
		}
	}
	suppressDisabledInFile(ctx, file, commands, vulnerability)

	// Detect-line failures should not be reported (or drop the finding) once
	// a suppression decision has already been taken; the SARIF entry is
	// still useful even without an exact line.
	// Before the drop below, as the file's own disable directive is.
	applyKustomizeCallSite(vulnerability, file.Kustomize)
	if vulnerability.Line == UndetectedVulnerabilityLine && !vulnerability.IsSuppressed {
		return nil, true
	}

	suppressByIgnoreLines(ctx, vulnerability, ignoreLines)
	suppressAtMappedModuleCall(vulnerability)

	// Must follow the ignore-line checks, which use the detected file's lines.
	file.Reported.Apply(vulnerability)

	return vulnerability, false
}

// sourceComments returns the comments of file that apply to v
// (suppressionData), and drops v, which it reports, when they are those of a
// file a whole-file ignore opens.
func sourceComments(ctx context.Context, file *model.FileMetadata, v *model.Vulnerability) (
	commands model.CommentsCommands, ignoreLines []int, dropped bool) {
	commands, ignoreLines, dropped = suppressionData(file, v)
	if dropped {
		contextLogger := logger.FromContext(ctx)
		contextLogger.Debug().Msgf("Dropping finding in ignored file %s", v.FileName)
	}
	return commands, ignoreLines, dropped
}

// suppressDisabledInFile suppresses v, a finding of file, when commands, the
// comments of its file, disable its rule.
func suppressDisabledInFile(ctx context.Context, file *model.FileMetadata, commands model.CommentsCommands, v *model.Vulnerability) {
	if disabledFor(file, v, commands) {
		contextLogger := logger.FromContext(ctx)
		contextLogger.Debug().Msgf("Suppressing vulnerability in file %s for query '%s':%s", file.FilePath, v.QueryName, v.QueryID)
		MarkSuppressed(v, model.SuppressionJustificationDisableInFile)
	}
}

// disabledFor reports whether commands disable the finding v of file. A
// Kustomize finding reported in a patch still answers to the directives of
// its object's source too, as it did when reported there.
func disabledFor(file *model.FileMetadata, v *model.Vulnerability, commands model.CommentsCommands) bool {
	return ShouldSkipVulnerability(commands, v.QueryID, v.LegacyQueryID, v.LegacyQueryIDs) ||
		v.ReportedComments != nil && file.Kustomize != nil &&
			ShouldSkipVulnerability(file.Commands, v.QueryID, v.LegacyQueryID, v.LegacyQueryIDs)
}

// suppressionData returns the commands and ignore lines that apply to a finding
// of file. A finding a Terragrunt unit reports on a file it reads (such as
// terraform.tfvars) is subject to that file's comments, not the unit's.
// ignoredFile reports that the finding is on such a file and a whole-file ignore
// opens it, which drops the finding as it drops a regular file.
func suppressionData(file *model.FileMetadata, v *model.Vulnerability) (
	commands model.CommentsCommands, ignoreLines []int, ignoredFile bool) {
	if tr := file.TerragruntTranslation; tr != nil && v.FileName != file.FilePath {
		if inc, ok := tr.Included[v.FileName]; ok {
			_, ignored := inc.Commands["ignore"]
			return inc.Commands, inc.LinesIgnore, ignored
		}
	}
	return file.Commands, file.LinesIgnore, false
}

// droppedByPathFilters applies the rule's severity override and path filters, and
// the scan's global path filters, to a finding. It reports that the finding is dropped.
func (c *Inspector) droppedByPathFilters(ctx context.Context, file *model.FileMetadata, v *model.Vulnerability) bool {
	contextLogger := logger.FromContext(ctx)
	if rc, found := LookupRuleConfig(c.ruleConfigs, v.QueryID, v.LegacyQueryID, v.LegacyQueryIDs); found {
		if rc.Severity != nil {
			v.Severity = model.Severity(strings.ToUpper(*rc.Severity))
		}
		if c.rulePathsExcluded(scope.FindingPaths(file, v), rc.IgnorePaths, rc.OnlyPaths) {
			contextLogger.Debug().Msgf("Dropping finding in %s for rule %s (rule path filter)",
				file.Reported.PathOr(file.FilePath), v.QueryID)
			return true
		}
		// A plan finding mapped into a local module's own files is filtered at its caller too.
		if call := v.MappedModuleCall; call != nil && RulePathExcluded(call.Filename, rc.IgnorePaths, rc.OnlyPaths) {
			contextLogger.Debug().Msgf("Dropping finding mapped into a module called from %s for rule %s (rule path filter)",
				call.Filename, v.QueryID)
			return true
		}
	}
	if c.scope.ExcludesFinding(file, v) {
		contextLogger.Debug().Msgf("Dropping finding in %s for rule %s (global path filter)", v.FileName, v.QueryID)
		return true
	}
	return false
}

// LookupRuleConfig returns the rule config matching the queryID, legacyQueryID or one of the legacyQueryIDs.
// If a config holds keys for more than one ID of the same rule, the canonical-ID key wins,
// then the legacy_id key, then the legacy_ids entries in sorted order.
func LookupRuleConfig(ruleConfigs map[string]config.IacRuleConfig,
	queryID, legacyQueryID string, legacyQueryIDs []string,
) (config.IacRuleConfig, bool) {
	if len(ruleConfigs) == 0 {
		return config.IacRuleConfig{}, false
	}
	for _, id := range utils.RuleIDCandidates(queryID, legacyQueryID, legacyQueryIDs) {
		if rc, ok := ruleConfigs[id]; ok {
			return rc, true
		}
	}
	return config.IacRuleConfig{}, false
}

// RulePathFiltersExclude reports whether a rule's own path filters drop its
// findings at path but not at another path that holds the same documents, for
// any rule.
func (c *Inspector) RulePathFiltersExclude(path, other string) bool {
	if c == nil {
		return false
	}
	for _, rc := range c.ruleConfigs {
		if (len(rc.IgnorePaths) > 0 || len(rc.OnlyPaths) > 0) &&
			c.rulePathsExcluded([]string{path}, rc.IgnorePaths, rc.OnlyPaths) &&
			!c.rulePathsExcluded([]string{other}, rc.IgnorePaths, rc.OnlyPaths) {
			return true
		}
	}
	return false
}

// RulePathExcluded returns true if the file should be dropped for a given rule
// based on its ignore-paths and only-paths lists.
func RulePathExcluded(filePath string, ignorePaths, onlyPaths []string) bool {
	return pathutil.Excluded(filePath, ignorePaths, onlyPaths)
}

// rulePathsExcluded applies a rule's path filters to a finding known by
// several paths, such as a file inside a chart archive and the declaration it
// is reported at: an ignore matching any of them drops it, and an only path
// matching any of them keeps it. External module paths match neither.
func (c *Inspector) rulePathsExcluded(paths, ignorePaths, onlyPaths []string) bool {
	return pathutil.ExcludedAny(paths,
		func(p string) bool { return !c.isExternalModulePath(p) && RulePathExcluded(p, ignorePaths, nil) },
		func(p string) bool { return c.isExternalModulePath(p) || !RulePathExcluded(p, nil, onlyPaths) },
		len(onlyPaths) > 0)
}

func (c *Inspector) isExternalModulePath(filePath string) bool {
	if c.platformHook == nil {
		return false
	}
	return c.platformHook.IsExternalPath(filePath)
}

// MarkSuppressed records the first suppression decision; later gates are
// no-ops so SARIF output stays stable.
func MarkSuppressed(vulnerability *model.Vulnerability, justification string) {
	if vulnerability.IsSuppressed {
		return
	}
	vulnerability.IsSuppressed = true
	vulnerability.SuppressionKind = model.SuppressionKindInSource
	vulnerability.SuppressionJustification = justification
}

// CheckComment checks if the vulnerability should be skipped from comment.
func CheckComment(line int, ignoreLines []int) bool {
	for _, ignoreLine := range ignoreLines {
		if line == ignoreLine {
			return true
		}
	}
	return false
}

// Platform keys used to bucket documents and route queries to per-platform payloads.
const (
	platformCommon         = "common"
	platformTerraform      = "terraform"
	platformK8s            = "k8s"
	platformKubernetes     = "kubernetes"
	platformBicep          = "bicep"
	platformAzureRM        = "azureresourcemanager"
	platformKnative        = "knative"
	platformServerlessFW   = "serverlessfw"
	platformCloudFormation = "cloudformation"
)

// platformPayloads holds per-platform OPA input payloads built once per scan,
// plus a per-platform document index for sound rule prefiltering and subsetting.
type platformPayloads struct {
	byPlatform map[string]ast.Value
	full       ast.Value
	index      *docIndex
	// kubernetesScopes splits the Kubernetes payload by Kustomize render
	// root when documents of several roots are scanned, so that a rule only
	// relates documents deployed together; nil otherwise.
	kubernetesScopes []ast.Value
}

// partitionDocsByPlatform groups parsed documents by their file's platform
// bucket(s); multi-platform files (Knative, Serverless Framework) land in both
// their own and their parent platform's bucket via platformBucketKeys.
// Returns the flat doc list, per-doc bucket keys (nil when undetermined) and
// the unknown doc indexes, merged into every platform's payload.
func partitionDocsByPlatform(
	filesMap map[string]*model.FileMetadata,
	combinedDocs, moduleDocs []model.Document,
) (all []interface{}, bucketsPerDoc [][]string, unknown []int) {
	all = make([]interface{}, 0, len(combinedDocs))
	all = slices.Grow(all, len(moduleDocs))
	addDoc := func(d model.Document) {
		m := map[string]interface{}(d)
		id, _ := d["id"].(string)
		var platform string
		if fm := filesMap[id]; fm != nil {
			platform = fm.Platform
		}
		keys := platformBucketKeys(platform)
		all = append(all, m)
		if len(keys) == 0 {
			bucketsPerDoc = append(bucketsPerDoc, nil)
			unknown = append(unknown, len(all)-1)
			return
		}
		bucketsPerDoc = append(bucketsPerDoc, keys)
	}
	for _, d := range combinedDocs {
		addDoc(d)
	}
	for _, d := range moduleDocs {
		addDoc(d)
	}
	return all, bucketsPerDoc, unknown
}

// buildPlatformPayloads partitions documents by platform and builds one OPA
// payload per queried platform. Common-platform queries receive the full
// cross-platform payload.
//
// Every document is converted to ast.Value exactly once through a memo shared
// across the whole build; a document feeding several payloads converts once
// and its term is reused. With releaseDocumentsAfterPayload each source tree
// is dropped once converted, so document trees and payload never coexist in
// full.
func (c *Inspector) buildPlatformPayloads(
	ctx context.Context,
	filesMap map[string]*model.FileMetadata,
	combinedDocs, moduleDocs []model.Document,
	queries []model.QueryMetadata,
) (platformPayloads, error) {
	allDocs, bucketsPerDoc, unknownDocs := partitionDocsByPlatform(filesMap, combinedDocs, moduleDocs)

	needFullPayload := false
	neededPlatforms := make(map[string]bool)
	for i := range queries {
		key := canonicalPlatformKey(queries[i].Platform)
		if key == platformCommon {
			needFullPayload = true
			continue
		}
		neededPlatforms[key] = true
	}

	// Read before conversion, which may release the document trees.
	rootsPerDoc := renderRootsPerDoc(filesMap, allDocs)
	terms := make([]*ast.Term, len(allDocs))
	idxBuilder := newDocIndexBuilder(neededPlatforms)
	cons := newPayloadHashCons()
	for i, doc := range allDocs {
		idxBuilder.addDoc(doc, bucketsPerDoc[i])
		cons.transformJsonencode = len(bucketsPerDoc[i]) == 0 || slices.Contains(bucketsPerDoc[i], platformTerraform)
		v, err := c.interfaceToPayloadValue(ctx, doc, cons)
		if err != nil {
			return platformPayloads{}, err
		}
		terms[i] = ast.NewTerm(v)
		allDocs[i] = nil
		if c.releaseDocumentsAfterPayload {
			releaseDocumentTree(i, filesMap, combinedDocs, moduleDocs)
		}
	}

	payloads, platformTerms := assemblePlatformPayloads(terms, bucketsPerDoc, unknownDocs, neededPlatforms, needFullPayload)
	payloads.index = idxBuilder.finish(platformTerms)
	if neededPlatforms[platformKubernetes] {
		payloads.kubernetesScopes = kubernetesScopes(rootsPerDoc, terms, bucketsPerDoc, unknownDocs)
	}
	return payloads, nil
}

// assemblePlatformPayloads wraps the converted terms into per-platform payloads
// plus the full payload (shared when one platform covers all docs).
func assemblePlatformPayloads(
	terms []*ast.Term,
	bucketsPerDoc [][]string,
	unknownDocs []int,
	neededPlatforms map[string]bool,
	needFullPayload bool,
) (out platformPayloads, resolvedLists map[string][]*ast.Term) {
	platformLists := make(map[string][]*ast.Term, len(neededPlatforms))
	for i, keys := range bucketsPerDoc {
		for _, key := range keys {
			if neededPlatforms[key] {
				platformLists[key] = append(platformLists[key], terms[i])
			}
		}
	}
	out = platformPayloads{
		byPlatform: make(map[string]ast.Value, len(neededPlatforms)),
	}
	resolvedLists = make(map[string][]*ast.Term, len(neededPlatforms))
	for key := range neededPlatforms {
		list := platformLists[key]
		if len(unknownDocs) > 0 {
			combined := make([]*ast.Term, 0, len(list)+len(unknownDocs))
			combined = append(combined, list...)
			for _, idx := range unknownDocs {
				combined = append(combined, terms[idx])
			}
			list = combined
		}
		resolvedLists[key] = list
		pv := assembleDocumentPayload(list)
		out.byPlatform[key] = pv
		if needFullPayload &&
			len(neededPlatforms) == 1 &&
			len(unknownDocs) == 0 &&
			len(list) == len(terms) {
			out.full = pv
		}
	}

	if needFullPayload && out.full == nil {
		out.full = assembleDocumentPayload(terms)
	}

	return out, resolvedLists
}

// assembleDocumentPayload wraps a document term list in the
// {"document": [...]} object handed to OPA as input.
func assembleDocumentPayload(list []*ast.Term) ast.Value {
	obj := ast.NewObject()
	obj.Insert(ast.StringTerm("document"), ast.NewTerm(ast.NewArray(list...)))
	return obj
}

// releaseDocumentTree drops the references to document i's source tree once
// its payload term is built, so it can be collected mid-build.
func releaseDocumentTree(
	i int,
	filesMap map[string]*model.FileMetadata,
	combinedDocs, moduleDocs []model.Document,
) {
	if i < len(combinedDocs) {
		if id, ok := combinedDocs[i]["id"].(string); ok {
			if fm := filesMap[id]; fm != nil {
				fm.Document = nil
			}
		}
		combinedDocs[i] = nil
		return
	}
	moduleDocs[i-len(combinedDocs)] = nil
}

// canonicalPlatformKey maps a query- or file-level platform name to the single
// lowercased key used to bucket documents and select per-platform payloads.
// Kubernetes is keyed "kubernetes" (query metadata uses "k8s"), and Bicep is
// scanned by the Azure Resource Manager rules (Bicep transpiles to ARM).
func canonicalPlatformKey(p string) string {
	p = strings.ToLower(p)
	switch p {
	case platformK8s:
		return platformKubernetes
	case platformBicep:
		return platformAzureRM
	}
	return p
}

// platformBucketKeys returns every payload bucket a document of the given
// platform must belong to. Knative manifests are also scanned by the Kubernetes
// rules and Serverless Framework manifests by the CloudFormation rules; these
// fan-outs mirror multiPlatformTypeCheck in the analyzer (which force-loads the
// parent platform's queries), so those documents are placed in both their own
// bucket and their parent platform's bucket. Every other platform (including
// Crossplane, which is classified consistently by the sink and has its own
// queries) maps to a single bucket. Returns nil for an undetermined platform so
// the caller can treat it as unknown.
func platformBucketKeys(platform string) []string {
	key := canonicalPlatformKey(platform)
	switch key {
	case "":
		return nil
	case platformKnative:
		return []string{platformKnative, platformKubernetes}
	case platformServerlessFW:
		return []string{platformServerlessFW, platformCloudFormation}
	}
	return []string{key}
}

// selectPlatformPayload returns the document payload a query should evaluate
// against: its own platform's payload, or the full payload for common rules
// (and as a defensive fallback when a platform payload was not built).
func selectPlatformPayload(queryPlatform string, byPlatform map[string]ast.Value, full ast.Value) ast.Value {
	if key := canonicalPlatformKey(queryPlatform); key != platformCommon {
		if p, ok := byPlatform[key]; ok {
			return p
		}
	}
	return full
}

// contains is a simple method to check if a slice
// contains an entry
func contains(s []string, e string) bool {
	if canonicalPlatformKey(e) == platformCommon {
		return true
	}
	e = canonicalPlatformKey(e)
	for _, a := range s {
		if strings.EqualFold(a, e) {
			return true
		}
	}
	return false
}

func isDisabled(queries, queryID, legacyQueryID string, legacyQueryIDs []string, output bool) bool {
	for _, query := range strings.Split(queries, ",") {
		if utils.RuleIDMatches(queryID, legacyQueryID, legacyQueryIDs, query) {
			return output
		}
	}

	return !output
}

// ShouldSkipVulnerability verifies if the vulnerability in question should be ignored through comment commands
func ShouldSkipVulnerability(command model.CommentsCommands, queryID, legacyQueryID string, legacyQueryIDs []string) bool {
	if queries, ok := command["enable"]; ok {
		return isDisabled(queries, queryID, legacyQueryID, legacyQueryIDs, false)
	}
	if queries, ok := command["disable"]; ok {
		return isDisabled(queries, queryID, legacyQueryID, legacyQueryIDs, true)
	}
	return false
}

// parsedLibraries holds, by key, the last library parseLibrary parsed: the
// inspectors of a process parse the same libraries, and a parsed module is only
// read (the compiler copies the modules it compiles).
var parsedLibraries sync.Map

type parsedLibrary struct {
	code string
	mod  *ast.Module
}

// parseLibrary parses the library code as the module filename, once per key
// while its code stays the same.
func parseLibrary(key, filename, code string) (*ast.Module, error) {
	if p, ok := parsedLibraries.Load(key); ok && p.(parsedLibrary).code == code {
		return p.(parsedLibrary).mod, nil
	}
	mod, err := ast.ParseModuleWithOpts(filename, code, ast.ParserOptions{RegoVersion: ast.RegoV1})
	if err == nil {
		parsedLibraries.Store(key, parsedLibrary{code, mod})
	}
	return mod, err
}

func prepareQueries(queries []model.QueryMetadata, commonLibrary source.RegoLibraries,
	platformLibraries map[string]source.RegoLibraries, tracker Tracker) (QueryLoader, error) {
	// track queries loaded
	sum := 0
	for _, metadata := range queries {
		tracker.TrackQueryLoad(metadata.Aggregation)
		sum += metadata.Aggregation
	}

	// Pre-parse shared Rego libraries once; each LoadQuery passes them via
	// rego.ParsedModule(). Parse failure is fatal (static embedded code).
	parsedCommon, err := parseLibrary("Common", "Common", commonLibrary.LibraryCode)
	if err != nil {
		return QueryLoader{}, errors.Wrap(err, "failed to parse Common Rego library")
	}

	parsedGeneric := make(map[string]*ast.Module, len(platformLibraries))
	genericReadsInput := make(map[string]bool, len(platformLibraries))
	genericSubtreeFuncs := make(map[string]map[string]map[string]bool, len(platformLibraries))
	platformKeyBases := make(map[string]uint64, len(platformLibraries))
	for platform, lib := range platformLibraries {
		mod, parseErr := parseLibrary("Generic "+platform, "Generic", lib.LibraryCode)
		if parseErr != nil {
			return QueryLoader{}, errors.Wrapf(parseErr, "failed to parse Generic Rego library for platform %s", platform)
		}
		parsedGeneric[platform] = mod
		genericReadsInput[platform] = moduleReadsInput(mod)
		if canonicalPlatformKey(platform) == platformKubernetes {
			genericSubtreeFuncs[platform] = extractLibSubtreeFuncs(mod)
		}
		platformKeyBases[platform] = hashFields(
			commonLibrary.LibraryCode,
			commonLibrary.LibraryInputData,
			lib.LibraryCode,
			lib.LibraryInputData,
		)
	}

	return QueryLoader{
		commonLibrary:       commonLibrary,
		platformLibraries:   platformLibraries,
		querySum:            sum,
		QueriesMetadata:     queries,
		parsedCommon:        parsedCommon,
		parsedGeneric:       parsedGeneric,
		platformKeyBases:    platformKeyBases,
		commonReadsInput:    moduleReadsInput(parsedCommon),
		genericReadsInput:   genericReadsInput,
		genericSubtreeFuncs: genericSubtreeFuncs,
	}, nil
}

// buildMergedInputData merges the platform library and common library input
// data into a single JSON document for a query.
func (q *QueryLoader) buildMergedInputData(query *model.QueryMetadata) (string, error) {
	platformGeneralQuery, ok := q.platformLibraries[query.Platform]
	if !ok {
		return "", errors.New("failed to get platform library")
	}
	mergedInputData, err := source.MergeInputData(platformGeneralQuery.LibraryInputData, query.InputData)
	if err != nil {
		return "", errors.Wrapf(err, "could not merge %s library input data", query.Platform)
	}
	mergedInputData, err = source.MergeInputData(q.commonLibrary.LibraryInputData, mergedInputData)
	if err != nil {
		return "", errors.Wrap(err, "could not merge common library input data")
	}
	return mergedInputData, nil
}

// precomputeBaseInputData builds, once per platform, the merged input data for
// queries that carry no custom InputData.
func (q *QueryLoader) precomputeBaseInputData() map[string]string {
	base := make(map[string]string, len(q.platformLibraries))
	for platform := range q.platformLibraries {
		data, err := q.buildMergedInputData(&model.QueryMetadata{Platform: platform})
		if err != nil {
			continue
		}
		base[platform] = data
	}
	return base
}

// precomputeBaseStores builds one inmem.Store per platform from the already-merged
// input data strings. The store is read-only after construction and is safe for
// concurrent use by all query goroutines, avoiding repeated JSON parsing of the
// same large input-data payload for every LoadQuery call.
func precomputeBaseStores(baseInputData map[string]string) map[string]storage.Store {
	stores := make(map[string]storage.Store, len(baseInputData))
	for platform, data := range baseInputData {
		stores[platform] = inmem.NewFromReader(bytes.NewBufferString(data))
	}
	return stores
}

// LoadQuery loads the query into memory so it can be freed when not used anymore.
//
// baseStores holds one shared, read-only inmem store per platform (the merged
// library + module input data for this scan); baseDataHashes holds a hash of
// each store's data. When the query carries no custom InputData it uses the
// shared base store, and its compiled *PreparedEvalQuery is served from / stored
// in the process-global preparedQueryCache — the cache key folds in the base
// data hash, so a compiled query (whose store bakes in this scan's data) is only
// reused by a later scan whose base data is byte-identical. This makes warm
// scans skip the expensive PrepareForEval compile even when Terraform module
// data is present, as long as that data is unchanged.
func (q *QueryLoader) LoadQuery(ctx context.Context, query *model.QueryMetadata,
	baseStores map[string]storage.Store, baseDataHashes map[string]uint64,
	cacheEnabled bool) (*rego.PreparedEvalQuery, error) {
	platformGeneralQuery, ok := q.platformLibraries[query.Platform]
	if !ok {
		return nil, errors.New("failed to get platform library")
	}

	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	default:
		hasCustomInput := !source.IsEmptyInputData(query.InputData)
		prebuilt, hasBaseStore := baseStores[query.Platform]

		// The compiled query is cacheable only when the caller enabled the cache
		// (server mode via --x-use-rules-cache) AND it uses the shared per-platform
		// base store (no custom per-query InputData, and a base store exists for
		// the platform). The cache key folds in the base data hash so a cached
		// query is reused only by a scan with identical base data — the store it
		// bakes in.
		useCache := cacheEnabled && hasBaseStore && !hasCustomInput
		var cacheKey uint64
		if useCache {
			cacheKey = preparedCacheKey(query, q.platformKeyBases[query.Platform], baseDataHashes[query.Platform])
			if cached, ok := preparedQueryCache.Load(cacheKey); ok {
				return cached.(*rego.PreparedEvalQuery), nil
			}
		}

		var store storage.Store
		if useCache {
			store = prebuilt
		} else {
			mergedInputData, err := q.buildMergedInputData(query)
			if err != nil {
				return nil, err
			}
			store = inmem.NewFromReader(bytes.NewBufferString(mergedInputData))
		}

		// Build the rego.New() options. When pre-parsed AST modules are
		// available, pass them via rego.ParsedModule() to skip re-tokenizing
		// the ~82 KB of shared library Rego text on every call. Each
		// PrepareForEval still compiles its own fresh module set, so there is
		// no shared mutable compiler state and no concurrency hazard.
		opts := []func(*rego.Rego){
			rego.Query(regoQuery),
			rego.SetRegoVersion(ast.RegoV1),
			rego.Store(store),
			rego.UnsafeBuiltins(unsafeRegoFunctions),
		}
		if q.parsedCommon != nil {
			opts = append(opts, rego.ParsedModule(q.parsedCommon))
		} else {
			opts = append(opts, rego.Module("Common", q.commonLibrary.LibraryCode))
		}
		if parsedGen, ok := q.parsedGeneric[query.Platform]; ok {
			opts = append(opts, rego.ParsedModule(parsedGen))
		} else {
			opts = append(opts, rego.Module("Generic", platformGeneralQuery.LibraryCode))
		}
		opts = append(opts, rego.Module(query.Query, query.Content))

		opaQuery, err := rego.New(opts...).PrepareForEval(ctx)
		if err != nil {
			return nil, err
		}

		if useCache {
			// the duplicate compiled query is discarded.
			actual, _ := preparedQueryCache.LoadOrStore(cacheKey, &opaQuery)
			return actual.(*rego.PreparedEvalQuery), nil
		}

		return &opaQuery, nil
	}
}

// pkgDatadogDecl matches the `package datadog` declaration at the head of every
// rule, so it can be rewritten to a unique per-rule package for shared compilation.
var pkgDatadogDecl = regexp.MustCompile(`(?m)^(\s*)package\s+datadog\b`)

// ruleExecPlan holds the pre-parsed AST (for shared compilation) and the
// sound prefilter decision for one query in a scan.
type ruleExecPlan struct {
	mod           *ast.Module
	parseFailed   bool
	isPartialSet  bool
	subsetPayload ast.Value
	subsetKey     string
	skip          bool
}

// planQueries parses every query module in parallel once, analyzes its static
// document requirements against docIdx, and resolves whether the query can be
// skipped or evaluated against a provably equivalent document subset.
func (q *QueryLoader) planQueries(
	ctx context.Context,
	queries []model.QueryMetadata,
	docIdx *docIndex,
	numWorkers int,
) []ruleExecPlan {
	if len(queries) == 0 {
		return nil
	}
	plans := make([]ruleExecPlan, len(queries))
	_ = utils.ForEach(ctx, queries, utils.PoolOptions{Workers: numWorkers, CPUBound: true},
		func(_ context.Context, _ model.QueryMetadata, i int) error {
			query := &queries[i]
			renamed := pkgDatadogDecl.ReplaceAllString(query.Content, fmt.Sprintf("${1}package datadog.q%d", i))
			mod, parseErr := ast.ParseModuleWithOpts(query.Query, renamed,
				ast.ParserOptions{RegoVersion: ast.RegoV1})
			if parseErr != nil {
				plans[i].parseFailed = true
				return nil
			}
			plans[i].mod = mod
			plans[i].isPartialSet = isPartialSetPolicy(mod, policyRuleName)
			if docIdx != nil {
				libReadsInput := q.commonReadsInput || q.genericReadsInput[query.Platform]
				filter := analyzeRuleFilter(mod, query.Platform, libReadsInput, q.genericSubtreeFuncs[query.Platform])
				plans[i].subsetPayload, plans[i].subsetKey, plans[i].skip = filter.resolve(docIdx)
			}
			return nil
		})
	return plans
}

// loadSharedQueries compiles all given queries together with their libraries in
// a SINGLE ast.Compiler per platform, instead of compiling each rule in its own
// isolated compiler. Every rule is rewritten from `package datadog` to a unique
// `package datadog.q<i>` so the rules no longer collide and can co-exist in one
// compiler; the shared common+platform library AST then exists once instead of
// being copied into every compiled query (the dominant retained-heap cost).
//
// It returns a map from the caller's query index to the prepared query. A rule
// that fails to parse or whose platform has no base store is skipped (logged),
// preserving the isolated path's "skip and continue" behavior. Rule identity,
// findings, and SARIF are unaffected: the package rename is internal to
// compilation and never reaches QueryMetadata or the emitted result payload.
func (q *QueryLoader) loadSharedQueries(ctx context.Context, queries []model.QueryMetadata,
	baseStores map[string]storage.Store) map[int]*rego.PreparedEvalQuery {
	prepared, _ := q.loadSharedQueriesWithBatches(ctx, queries, baseStores, nil, platformPayloads{}, nil, 1)
	return prepared
}

func (q *QueryLoader) buildSharedPlatformModules(
	ctx context.Context,
	platform string,
	platformLib source.RegoLibraries,
	indices []int,
	queries []model.QueryMetadata,
	plans []ruleExecPlan,
) (modules map[string]*ast.Module, queryPath map[int]string) {
	contextLogger := logger.FromContext(ctx)
	modules = map[string]*ast.Module{
		"Common":  q.parsedCommon,
		"Generic": q.parsedGeneric[platform],
	}
	if modules["Common"] == nil {
		modules["Common"], _ = ast.ParseModuleWithOpts("Common", q.commonLibrary.LibraryCode,
			ast.ParserOptions{RegoVersion: ast.RegoV1})
	}
	if modules["Generic"] == nil {
		modules["Generic"], _ = ast.ParseModuleWithOpts("Generic", platformLib.LibraryCode,
			ast.ParserOptions{RegoVersion: ast.RegoV1})
	}
	queryPath = make(map[int]string, len(indices))
	for _, i := range indices {
		if !source.IsEmptyInputData(queries[i].InputData) {
			continue
		}
		mod, ok := parseOrTakePlannedModule(ctx, i, &queries[i], plans)
		if !ok {
			contextLogger.Warn().Msgf("shared compile: rule %s failed to parse, skipping", queries[i].Query)
			continue
		}
		modules[fmt.Sprintf("rule%d", i)] = mod
		queryPath[i] = fmt.Sprintf("data.datadog.q%d.DatadogPolicy", i)
	}
	return modules, queryPath
}

func parseOrTakePlannedModule(
	ctx context.Context,
	i int,
	query *model.QueryMetadata,
	plans []ruleExecPlan,
) (*ast.Module, bool) {
	if i < len(plans) && (plans[i].mod != nil || plans[i].parseFailed) {
		if plans[i].parseFailed {
			return nil, false
		}
		mod := plans[i].mod
		plans[i].mod = nil
		return mod, true
	}
	renamed := pkgDatadogDecl.ReplaceAllString(query.Content, fmt.Sprintf("${1}package datadog.q%d", i))
	mod, parseErr := ast.ParseModuleWithOpts(query.Query, renamed, ast.ParserOptions{RegoVersion: ast.RegoV1})
	if parseErr != nil {
		contextLogger := logger.FromContext(ctx)
		contextLogger.Warn().Err(parseErr).Msgf("shared compile: rule %s failed to parse, skipping", query.Query)
		return nil, false
	}
	return mod, true
}

func (q *QueryLoader) loadSharedQueriesWithBatches(
	ctx context.Context,
	queries []model.QueryMetadata,
	baseStores map[string]storage.Store,
	plans []ruleExecPlan,
	payloads platformPayloads,
	canBatch func(int) bool,
	numWorkers int,
) (prepared map[int]*rego.PreparedEvalQuery, allBatches []queryBatch) {
	contextLogger := logger.FromContext(ctx)

	indicesByPlatform := make(map[string][]int)
	for i := range queries {
		if i < len(plans) && plans[i].skip {
			continue
		}
		indicesByPlatform[queries[i].Platform] = append(indicesByPlatform[queries[i].Platform], i)
	}

	prepared = make(map[int]*rego.PreparedEvalQuery, len(queries))
	for platform, indices := range indicesByPlatform {
		store, ok := baseStores[platform]
		if !ok {
			contextLogger.Warn().Msgf("shared compile: no base store for platform %s, skipping %d rules", platform, len(indices))
			continue
		}
		platformLib, ok := q.platformLibraries[platform]
		if !ok {
			contextLogger.Warn().Msgf("shared compile: no library for platform %s, skipping %d rules", platform, len(indices))
			continue
		}

		modules, queryPath := q.buildSharedPlatformModules(ctx, platform, platformLib, indices, queries, plans)
		if len(queryPath) == 0 {
			continue
		}

		compiler := ast.NewCompiler().WithCapabilities(safeCapabilities())
		compiler.Compile(modules)
		if compiler.Failed() {
			contextLogger.Warn().Msgf("shared compile failed for platform %s (%v); falling back to isolated compilation",
				platform, compiler.Errors)
			continue
		}

		var batched map[int]bool
		if canBatch != nil && len(plans) > 0 {
			var platBatches []queryBatch
			platBatches, batched = buildQueryBatches(
				ctx, compiler, store, indices, queryPath, plans, queries, payloads, canBatch, numWorkers)
			allBatches = append(allBatches, platBatches...)
		}

		prepareUnbatchedSharedQueries(ctx, compiler, store, indices, queryPath, batched, queries, prepared)
	}
	return prepared, allBatches
}

func prepareUnbatchedSharedQueries(
	ctx context.Context,
	compiler *ast.Compiler,
	store storage.Store,
	indices []int,
	queryPath map[int]string,
	batched map[int]bool,
	queries []model.QueryMetadata,
	prepared map[int]*rego.PreparedEvalQuery,
) {
	contextLogger := logger.FromContext(ctx)
	for _, i := range indices {
		if batched[i] {
			continue
		}
		path, ok := queryPath[i]
		if !ok {
			continue
		}
		pq, prepErr := rego.New(
			rego.Query(fmt.Sprintf("result = %s", path)),
			rego.SetRegoVersion(ast.RegoV1),
			rego.Compiler(compiler),
			rego.Store(store),
			rego.UnsafeBuiltins(unsafeRegoFunctions),
		).PrepareForEval(ctx)
		if prepErr != nil {
			contextLogger.Warn().Err(prepErr).Msgf("shared compile: failed to prepare rule %s, skipping", queries[i].Query)
			continue
		}
		p := pq
		prepared[i] = &p
	}
}

// loadSharedQueriesCached returns the latest matching co-compiled ruleset.
// Identical cold misses are coalesced by key, while different rulesets compile
// concurrently. The mutex protects only the bounded single-entry cache.
func (q *QueryLoader) loadSharedQueriesCached(ctx context.Context, queries []model.QueryMetadata,
	baseStores map[string]storage.Store, baseDataHashes map[string]uint64,
) (preparedQueries map[int]*rego.PreparedEvalQuery, cacheHit bool, err error) {
	key := sharedCacheKey(queries, q.platformKeyBases, baseDataHashes)
	flightKey := strconv.FormatUint(key, 16)
	for {
		if err := ctx.Err(); err != nil {
			return nil, false, err
		}

		sharedPreparedQueryCache.Lock()
		if sharedPreparedQueryCache.queries != nil && sharedPreparedQueryCache.key == key {
			cached := sharedPreparedQueryCache.queries
			sharedPreparedQueryCache.Unlock()
			return cached, true, nil
		}
		sharedPreparedQueryCache.Unlock()

		resultCh := sharedPreparedQueryCache.flight.DoChan(flightKey, func() (any, error) {
			// Another caller may have populated the cache between the initial check
			// and this keyed singleflight call.
			sharedPreparedQueryCache.Lock()
			if sharedPreparedQueryCache.queries != nil && sharedPreparedQueryCache.key == key {
				cached := sharedPreparedQueryCache.queries
				sharedPreparedQueryCache.Unlock()
				return sharedQueryCacheResult{queries: cached, cacheHit: true}, nil
			}
			sharedPreparedQueryCache.Unlock()

			prepared := q.loadSharedQueries(ctx, queries, baseStores)
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			sharedPreparedQueryCache.Lock()
			sharedPreparedQueryCache.key = key
			sharedPreparedQueryCache.queries = prepared
			sharedPreparedQueryCache.Unlock()
			return sharedQueryCacheResult{queries: prepared}, nil
		})

		select {
		case <-ctx.Done():
			return nil, false, ctx.Err()
		case call := <-resultCh:
			if call.Err != nil {
				if err := ctx.Err(); err != nil {
					return nil, false, err
				}
				// The singleflight leader was canceled while this caller is still
				// active. Retry so an active caller becomes the new leader.
				if errors.Is(call.Err, context.Canceled) || errors.Is(call.Err, context.DeadlineExceeded) {
					continue
				}
				return nil, false, call.Err
			}
			result := call.Val.(sharedQueryCacheResult)
			return result.queries, result.cacheHit || call.Shared, nil
		}
	}
}

// kubernetesScopes builds one Kubernetes payload per render root, documents
// scanned as written and of unknown platform forming their own scope. It
// returns nil when there is a single scope.
func kubernetesScopes(rootsPerDoc []string, terms []*ast.Term, bucketsPerDoc [][]string, unknownDocs []int) []ast.Value {
	if rootsPerDoc == nil {
		return nil
	}
	byScope := map[string][]*ast.Term{}
	for i, keys := range bucketsPerDoc {
		if slices.Contains(keys, platformKubernetes) {
			byScope[rootsPerDoc[i]] = append(byScope[rootsPerDoc[i]], terms[i])
		}
	}
	if len(byScope) < 2 && (len(byScope) == 0 || byScope[""] != nil) {
		return nil
	}
	// A document of unknown platform may be read by any rule, so it stays with
	// the scope it was rendered in, or the raw scope.
	for _, idx := range unknownDocs {
		byScope[rootsPerDoc[idx]] = append(byScope[rootsPerDoc[idx]], terms[idx])
	}
	roots := make([]string, 0, len(byScope))
	for r := range byScope {
		roots = append(roots, r)
	}
	sort.Strings(roots)
	out := make([]ast.Value, 0, len(roots))
	for _, r := range roots {
		out = append(out, assembleDocumentPayload(byScope[r]))
	}
	return out
}

// renderRootsPerDoc returns each document's render root, nil when none has one.
func renderRootsPerDoc(filesMap map[string]*model.FileMetadata, allDocs []interface{}) []string {
	var roots []string
	for i, d := range allDocs {
		m, _ := d.(map[string]interface{})
		id, _ := m["id"].(string)
		if f := filesMap[id]; f != nil && f.RenderRoot != "" {
			if roots == nil {
				roots = make([]string, len(allDocs))
			}
			roots[i] = f.RenderRoot
		}
	}
	return roots
}

// suppressByIgnoreLines suppresses a finding on an ignored line. A finding reported in another
// file than the scanned one is also suppressed when the line it is shown at is ignored.
func suppressByIgnoreLines(ctx context.Context, vulnerability *model.Vulnerability, ignoreLines []int) {
	if vulnerability.SkipInlineSuppression {
		return
	}
	if CheckComment(vulnerability.Line, ignoreLines) || vulnerability.ReportedComments != nil &&
		CheckComment(vulnerability.RemediationLocation.Start.Line, ignoreLines) {
		contextLogger := logger.FromContext(ctx)
		contextLogger.Debug().Msgf("Suppressing result by Comment at line %d", vulnerability.Line)
		MarkSuppressed(vulnerability, model.SuppressionJustificationIgnoreComment)
	}
}

// applyKustomizeCallSite reports a finding on an object loaded through
// another kustomization at the root kustomization's entry that loads it, as a
// module finding is reported at its call. FileName and the detected lines keep
// describing the source, for identity, provenance and fixes. As a caller's
// directives do a module finding's, the root kustomization's disable and
// enable directives and an ignore comment written on the entry suppress it.
// Its fix, which edits the source, is kept only when the detected line holds
// the value: a document start or a generator's name line does not.
func applyKustomizeCallSite(v *model.Vulnerability, a *model.KustomizeAttribution) {
	// A patch of an overlay, the root kustomization or one between it and the
	// source's own, is what a fix edits: its findings are reported on its lines.
	if a == nil || a.CallSite == nil || v.KustomizeOverlayPatch {
		return
	}
	location := *a.CallSite
	v.ReportLocation = &location
	if ShouldSkipVulnerability(a.CallSiteCommands, v.QueryID, v.LegacyQueryID, v.LegacyQueryIDs) {
		MarkSuppressed(v, model.SuppressionJustificationDisableInFile)
	}
	if a.CallSiteIgnored {
		MarkSuppressed(v, model.SuppressionJustificationIgnoreComment)
	}
	if v.SkipInlineSuppression || a.Generator != nil {
		v.Remediation, v.RemediationType = "", ""
	}
}

// suppressAtMappedModuleCall honors, for a plan finding mapped into a local module's own files, the
// caller file's disable directive and an ignore comment on the module call's header, as the HCL
// scan does for its module findings.
func suppressAtMappedModuleCall(vulnerability *model.Vulnerability) {
	call, comments := vulnerability.MappedModuleCall, vulnerability.MappedModuleCallComments
	if call == nil || comments == nil {
		return
	}
	if ShouldSkipVulnerability(comments.Commands, vulnerability.QueryID, vulnerability.LegacyQueryID, vulnerability.LegacyQueryIDs) {
		MarkSuppressed(vulnerability, model.SuppressionJustificationDisableInFile)
	}
	if CheckComment(call.LineStart, comments.IgnoreLines) {
		MarkSuppressed(vulnerability, model.SuppressionJustificationIgnoreComment)
	}
}
