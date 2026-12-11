/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/DataDog/datadog-iac-scanner/pkg/detector"
	"github.com/DataDog/datadog-iac-scanner/pkg/logger"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	tffindings "github.com/DataDog/datadog-iac-scanner/pkg/terraform/findings"
	"github.com/DataDog/datadog-iac-scanner/pkg/utils"
	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
	"github.com/open-policy-agent/opa/v1/storage"
)

// ScopedLocator resolves a scoped finding's anchor path (e.g. `[]`,
// `["acl"]`, or `["versioning", 0, "enabled"]`) to source lines and the
// effective source file metadata lazily when a finding is emitted.
type ScopedLocator func(
	ctx context.Context,
	path []any,
	d *detector.DetectLine,
) (lines model.VulnerabilityLines, file *model.FileMetadata, override *model.TerraformOverrideFinding)

// ScopedIncomplete records exact per-unit uncertainty for absence checks so
// unrelated resource types do not suppress each other.
type ScopedIncomplete struct {
	Parse bool
	Types map[string]bool
	Refs  map[string]bool
	// Targets are the resources that something the scanner could not read
	// (a module call whose source is unknown) may link to.
	Targets map[string]bool
}

// AnyType is the key of incomplete.types under which every type may have
// resources the unit cannot see.
const AnyType = "*"

// Empty reports whether no completeness flags are set.
func (s ScopedIncomplete) Empty() bool {
	return !s.Parse && len(s.Types) == 0 && len(s.Refs) == 0 && len(s.Targets) == 0
}

// ScopedUnit is an independent deployment or build unit evaluated by scoped
// `results` rules. Only `resources` and sparse `incomplete` are serialized into
// OPA's `input`; unit ID and platform remain scanner-internal metadata.
type ScopedUnit struct {
	ID         string // scanner-internal (not serialized to OPA)
	Platform   string // scanner-internal (not serialized to OPA)
	Incomplete ScopedIncomplete
	Resources  map[string][]*ScopedResource // resourceType -> resources
	ByID       map[string]*ScopedResource   // canonical address -> resource
}

// ScopedResultValidator checks one item a scoped rule returned for unit, such as a missing or
// malformed resource_id or path, or a resource the unit does not have. The engine drops such an
// item, so a validator runs before it does; it reports what it finds itself.
type ScopedResultValidator func(unit *ScopedUnit, item any)

// ScopedResultShapeErrors returns the shape errors of an item a scoped rule returned for unit:
// an item that is not an object, has no resource_id or one the unit lacks, or a path that is not
// an array. Each is a result the engine would drop. Test runners report them
// through SetScopedResultValidator.
func ScopedResultShapeErrors(unit *ScopedUnit, item any) []string {
	m, ok := item.(map[string]any)
	if !ok {
		return []string{fmt.Sprintf("Scoped result is %T, not an object", item)}
	}
	id, _ := m["resource_id"].(string)
	var errs []string
	switch {
	case id == "":
		errs = append(errs, "Scoped result has no resource_id")
	case unit != nil && unit.ByID[id] == nil:
		errs = append(errs, fmt.Sprintf("Scoped result resource_id %q is not a resource of the unit", id))
	}
	if raw, present := m["path"]; present {
		if _, isArray := raw.([]any); !isArray {
			errs = append(errs, fmt.Sprintf("Scoped result path is %T, not an array", raw))
		}
	}
	return errs
}

// ScopedFixRenderer validates and renders a declarative remediation payload
// from `dd_output.format(resource, path, remediation)` directly into a
// verified model.SarifFix against the resource's original written source.
// Returning nil omits `fixes[]` while preserving the finding.
type ScopedFixRenderer func(
	ctx context.Context,
	findingPath []any,
	remediation any,
	description string,
) *model.SarifFix

// ScopedResource is one evaluated resource instance inside a ScopedUnit.
// Scanner-internal fields (Type, Name, FileID, ModuleCallChain,
// ModuleAttribution, TerraformBlock, Occurrence, Locate, RenderFix) are never
// serialized into OPA input.
type ScopedResource struct {
	// OPA-facing contract fields:
	ID                   string
	Attrs                map[string]any
	Computed             map[string]any
	Refs                 map[string]map[string][]string
	InferredRefs         map[string]map[string][]string
	ReferencedBy         map[string]map[string][]string
	InferredReferencedBy map[string]map[string][]string
	Unknowns             map[string]any
	ComputedUnknowns     map[string]any
	// OpenBlocks marks the dynamic blocks a rule cannot see into; scanner-internal, it is not
	// part of the Rego input (dynamic blocks are regular blocks there) and the remediation
	// renderer refuses edits inside them.
	OpenBlocks map[string]bool

	// Scanner-internal finding identity & location metadata:
	//
	// Type is the contract type of the resource (its key under input.resources, which the
	// payload also carries as "type"), such as "aws_s3_bucket" or "data.aws_ami".
	Type string
	// FindingType, when set, is the resource type findings on this resource
	// are reported and fingerprinted under, in place of the contract Type:
	// Terraform declarations ("variable", "output", "module") that rules
	// address as "terraform.variable" and so on. Resources and data sources
	// are reported under their contract type ("aws_s3_bucket", "data.aws_ami").
	FindingType       string
	Name              string
	FileID            string
	ModuleCallChain   string
	ModuleAttribution *model.ModuleAttribution
	TerraformBlock    model.TerraformBlock
	Occurrence        *model.ResourceOccurrence
	Locate            ScopedLocator
	RenderFix         ScopedFixRenderer
}

const scopedFieldRemediation = "remediation"

// ScopedUnitPayload is the input a scoped rule receives for u, for the
// producers' tests in other packages, which compare it across formats.
func ScopedUnitPayload(u *ScopedUnit) map[string]any { return u.toPayloadMap() }

func (u *ScopedUnit) toPayloadMap() map[string]any {
	resourcesMap := make(map[string]any, len(u.Resources))
	for resType, list := range u.Resources {
		if len(list) == 0 {
			continue
		}
		byID := make(map[string]any, len(list))
		for _, r := range list {
			byID[r.ID] = r.toPayloadMap(resType)
		}
		resourcesMap[resType] = byID
	}
	payload := map[string]any{
		"resources": resourcesMap,
	}
	if !u.Incomplete.Empty() {
		inc := make(map[string]any, 3)
		if u.Incomplete.Parse {
			inc["parse"] = true
		}
		if len(u.Incomplete.Types) > 0 {
			inc["types"] = boolMapToAny(u.Incomplete.Types)
		}
		if len(u.Incomplete.Refs) > 0 {
			inc["refs"] = boolMapToAny(u.Incomplete.Refs)
		}
		if len(u.Incomplete.Targets) > 0 {
			inc["targets"] = boolMapToAny(u.Incomplete.Targets)
		}
		payload["incomplete"] = inc
	}
	return payload
}

// toPayloadMap is the Rego input of r, of contract type resType: the type is
// what link-state checks read to consult input.incomplete for an unresolved
// reference.
func (r *ScopedResource) toPayloadMap(resType string) map[string]any {
	m := map[string]any{
		"id":    r.ID,
		"type":  resType,
		"attrs": r.Attrs,
	}
	if len(r.Computed) > 0 {
		m["computed"] = r.Computed
	}
	if len(r.Refs) > 0 {
		m["refs"] = typedEdgesToAny(r.Refs)
	}
	if len(r.InferredRefs) > 0 {
		m["inferred_refs"] = typedEdgesToAny(r.InferredRefs)
	}
	if len(r.ReferencedBy) > 0 {
		m["referenced_by"] = typedEdgesToAny(r.ReferencedBy)
	}
	if len(r.InferredReferencedBy) > 0 {
		m["inferred_referenced_by"] = typedEdgesToAny(r.InferredReferencedBy)
	}
	if len(r.Unknowns) > 0 {
		m["unknowns"] = r.Unknowns
	}
	if len(r.ComputedUnknowns) > 0 {
		m["computed_unknowns"] = r.ComputedUnknowns
	}
	return m
}

func boolMapToAny(src map[string]bool) map[string]any {
	out := make(map[string]any, len(src))
	for k, v := range src {
		out[k] = v
	}
	return out
}

func typedEdgesToAny(src map[string]map[string][]string) map[string]any {
	out := make(map[string]any, len(src))
	for outer, innerMap := range src {
		innerOut := make(map[string]any, len(innerMap))
		for inner, ids := range innerMap {
			arr := make([]any, len(ids))
			for i, id := range ids {
				arr[i] = id
			}
			innerOut[inner] = arr
		}
		out[outer] = innerOut
	}
	return out
}

// classifyQueriesByFormat splits queries into legacy `input.document` indices
// and scoped `input.resources` indices without retaining parsed ASTs for legacy
// queries. Queries whose source text does not mention "results" cannot declare
// a scoped `results` entrypoint and skip upfront OPA AST parsing completely so
// legacy-only scans pay zero extra Peak RSS.
func (q *QueryLoader) classifyQueriesByFormat(
	ctx context.Context,
	queries []model.QueryMetadata,
	numWorkers int,
) (legacyIdx, scopedIdx []int, scopedMods []*ast.Module) {
	if len(queries) == 0 {
		return nil, nil, nil
	}
	var candidates []int
	for i := range queries {
		if strings.Contains(queries[i].Content, "results") {
			candidates = append(candidates, i)
		}
	}
	if len(candidates) == 0 {
		legacyIdx = make([]int, len(queries))
		for i := range queries {
			legacyIdx[i] = i
		}
		return legacyIdx, nil, nil
	}
	candidateMods := make([]*ast.Module, len(candidates))
	_ = utils.ForEach(ctx, candidates, utils.PoolOptions{Workers: numWorkers, CPUBound: true},
		func(_ context.Context, qi int, ci int) error {
			query := &queries[qi]
			renamed := pkgDatadogDecl.ReplaceAllString(query.Content, fmt.Sprintf("${1}package datadog.q%d", qi))
			mod, parseErr := ast.ParseModuleWithOpts(query.Query, renamed,
				ast.ParserOptions{RegoVersion: ast.RegoV1})
			if parseErr == nil && RuleInputFormat(mod) == InputFormatResources {
				candidateMods[ci] = mod
			}
			return nil
		})
	isScoped := make([]*ast.Module, len(queries))
	for ci, qi := range candidates {
		isScoped[qi] = candidateMods[ci]
	}
	for i := range queries {
		if mod := isScoped[i]; mod != nil {
			scopedIdx = append(scopedIdx, i)
			scopedMods = append(scopedMods, mod)
		} else {
			legacyIdx = append(legacyIdx, i)
		}
	}
	return legacyIdx, scopedIdx, scopedMods
}

func (c *Inspector) prepareScopedQueries(
	ctx context.Context,
	scopedQueries []model.QueryMetadata,
	scopedMods []*ast.Module,
	baseStores map[string]storage.Store,
	baseDataHashes map[string]uint64,
) (map[int]*rego.PreparedEvalQuery, error) {
	if c.useRulesCache {
		prepared, _, err := c.QueryLoader.loadSharedQueriesCached(ctx, scopedQueries, baseStores, baseDataHashes)
		return prepared, err
	}
	plans := make([]ruleExecPlan, len(scopedQueries))
	for i, mod := range scopedMods {
		if mod == nil {
			plans[i].parseFailed = true
			continue
		}
		plans[i].mod = mod
		plans[i].isPartialSet = isPartialSetPolicy(mod)
	}
	prepared, _ := c.QueryLoader.loadSharedQueriesWithBatches(
		ctx, scopedQueries, baseStores, plans, platformPayloads{}, nil, c.QueryConcurrency(),
	)
	return prepared, nil
}

func matchingScopedQueryIndices(unit *ScopedUnit, scopedQueries []model.QueryMetadata) []int {
	if unit == nil {
		return nil
	}
	unitPlat := canonicalPlatformKey(unit.Platform)
	matching := make([]int, 0, len(scopedQueries))
	for si := range scopedQueries {
		qp := canonicalPlatformKey(scopedQueries[si].Platform)
		if qp != platformCommon && qp != unitPlat {
			continue
		}
		matching = append(matching, si)
	}
	return matching
}

type unitLineInfoTracker struct {
	mu    sync.Mutex
	files map[any]*model.FileMetadata
}

func (t *unitLineInfoTracker) record(f *model.FileMetadata) {
	if f == nil {
		return
	}
	key := f.LineInfoShareKey()
	t.mu.Lock()
	if t.files == nil {
		t.files = make(map[any]*model.FileMetadata)
	}
	t.files[key] = f
	t.mu.Unlock()
}

// discardAll releases every lazy line-info tree loaded while decoding findings
// for one ScopedUnit. Calling this once after all concurrent workers for the
// unit finish guarantees zero concurrent discard races while keeping line-info
// memory bounded to a single unit.
func (t *unitLineInfoTracker) discardAll() {
	for _, fm := range t.files {
		if fm != nil {
			fm.DiscardLineInfoDocument()
			fm.ReleaseSubstringIndex()
		}
	}
	t.files = nil
}

// executeScopedQueriesStreaming compiles all scoped rules once, then streams
// ScopedUnits one at a time via produce so Peak RSS stays bounded by one unit.
func (c *Inspector) executeScopedQueriesStreaming(
	ctx context.Context,
	scanID string,
	filesMap map[string]*model.FileMetadata,
	queries []model.QueryMetadata,
	scopedMods []*ast.Module,
	scopedIndices []int,
	produce ScopedUnitProducer,
	baseStores map[string]storage.Store,
	baseDataHashes map[string]uint64,
	routing FindingRouter,
	locator FindingLocator,
	occurrences DocumentOccurrenceIndex,
) ([]model.Vulnerability, error) {
	if len(scopedIndices) == 0 || produce == nil {
		return nil, nil
	}

	scopedQueries := make([]model.QueryMetadata, len(scopedIndices))
	for si, qi := range scopedIndices {
		scopedQueries[si] = queries[qi]
	}

	prepared, err := c.prepareScopedQueries(ctx, scopedQueries, scopedMods, baseStores, baseDataHashes)
	// Release parsed scoped ASTs immediately after compilation.
	clear(scopedMods)
	if err != nil {
		return nil, err
	}
	prepared, loadErrs := c.prepareIsolatedScopedQueries(ctx, scopedQueries, prepared, baseStores, baseDataHashes)

	var allVulns []model.Vulnerability
	outcomes := make([]scopedOutcome, len(scopedQueries))

	streamErr := produce(ctx, func(unit *ScopedUnit) error {
		vulns, evalErr := c.evalScopedUnit(
			ctx, scanID, filesMap, unit, scopedQueries, prepared, loadErrs, outcomes, routing, locator, occurrences,
		)
		if evalErr != nil {
			return evalErr
		}
		allVulns = append(allVulns, vulns...)
		return nil
	})
	trackExecutedScopedQueries(c.tracker, scopedQueries, outcomes)
	if streamErr != nil {
		return allVulns, streamErr
	}
	if c.releaseDocumentsAfterPayload {
		runtime.GC()
	}
	return allVulns, nil
}

func (c *Inspector) evalScopedUnit(
	ctx context.Context,
	scanID string,
	filesMap map[string]*model.FileMetadata,
	unit *ScopedUnit,
	scopedQueries []model.QueryMetadata,
	prepared map[int]*rego.PreparedEvalQuery,
	loadErrs map[int]error,
	outcomes []scopedOutcome,
	routing FindingRouter,
	locator FindingLocator,
	occurrences DocumentOccurrenceIndex,
) ([]model.Vulnerability, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if unit == nil || len(unit.ByID) == 0 {
		return nil, nil
	}
	matching := matchingScopedQueryIndices(unit, scopedQueries)
	if len(matching) == 0 {
		return nil, nil
	}

	cons := newPayloadHashCons()
	cons.transformJsonencode = false
	unitPayload, convErr := c.interfaceToPayloadValue(ctx, unit.toPayloadMap(), cons)
	if convErr != nil {
		return nil, convErr
	}

	var lineInfoTracker *unitLineInfoTracker
	if c.discardLineInfoAfterUse {
		lineInfoTracker = &unitLineInfoTracker{}
	}

	results := make([]QueryResult, len(matching))
	evalErr := utils.ForEach(ctx, matching, utils.PoolOptions{Workers: c.numWorkers, CPUBound: true},
		func(ctx context.Context, si, idx int) error {
			if loadErrs[si] != nil {
				return nil
			}
			results[idx] = c.evalScopedQueryOnUnit(
				ctx, scanID, filesMap, unit, unitPayload,
				&scopedQueries[si], prepared[si], routing, locator, occurrences, lineInfoTracker,
			)
			return nil
		})
	if lineInfoTracker != nil {
		lineInfoTracker.discardAll()
	}
	if evalErr != nil {
		return nil, evalErr
	}
	recordScopedOutcomes(outcomes, results, matching, loadErrs)
	return c.collectScopedUnitResults(results, scopedQueries, matching), nil
}

// scopedOutcome is how a scoped query fared on the units of a scan so far.
type scopedOutcome uint8

const (
	scopedNotRun scopedOutcome = iota
	scopedRan
	scopedFailed
)

// recordScopedOutcomes records how each query that matched a unit fared on
// it: an evaluation error on any unit makes the query failed for the scan.
func recordScopedOutcomes(outcomes []scopedOutcome, results []QueryResult, matching []int, loadErrs map[int]error) {
	for idx, si := range matching {
		switch {
		case loadErrs[si] != nil:
		case results[idx].err != nil:
			outcomes[si] = scopedFailed
		case outcomes[si] == scopedNotRun:
			outcomes[si] = scopedRan
		}
	}
}

// trackExecutedScopedQueries counts the queries that ran on at least one unit
// and failed on none as executed, once per scan.
func trackExecutedScopedQueries(t Tracker, scopedQueries []model.QueryMetadata, outcomes []scopedOutcome) {
	for si, o := range outcomes {
		if o == scopedRan {
			t.TrackQueryExecution(scopedQueries[si].Aggregation)
		}
	}
}

func (c *Inspector) collectScopedUnitResults(
	results []QueryResult,
	scopedQueries []model.QueryMetadata,
	matching []int,
) []model.Vulnerability {
	var out []model.Vulnerability
	for i := range results {
		res := &results[i]
		if res.err != nil {
			c.failedQueriesMu.Lock()
			if _, exists := c.failedQueries[scopedQueries[matching[i]].Query]; !exists {
				c.failedQueries[scopedQueries[matching[i]].Query] = res.err
			}
			c.failedQueriesMu.Unlock()
			continue
		}
		out = append(out, res.vulnerabilities...)
	}
	return out
}

// prepareIsolatedScopedQueries compiles any unshared/isolated scoped queries
// (e.g. custom InputData) once per scan rather than once per ScopedUnit.
func (c *Inspector) prepareIsolatedScopedQueries(
	ctx context.Context,
	scopedQueries []model.QueryMetadata,
	prepared map[int]*rego.PreparedEvalQuery,
	baseStores map[string]storage.Store,
	baseDataHashes map[string]uint64,
) (resolved map[int]*rego.PreparedEvalQuery, loadErrs map[int]error) {
	resolved = make(map[int]*rego.PreparedEvalQuery, len(scopedQueries))
	for si, pq := range prepared {
		resolved[si] = pq
	}
	loadErrs = make(map[int]error)
	for si := range scopedQueries {
		if resolved[si] != nil {
			continue
		}
		pq, loadErr := c.QueryLoader.loadQueryWithExpr(ctx, &scopedQueries[si], scopedRegoQuery, baseStores, baseDataHashes, c.useRulesCache)
		if loadErr != nil {
			loadErrs[si] = loadErr
			c.failedQueriesMu.Lock()
			if _, exists := c.failedQueries[scopedQueries[si].Query]; !exists {
				c.failedQueries[scopedQueries[si].Query] = loadErr
			}
			c.failedQueriesMu.Unlock()
			continue
		}
		resolved[si] = pq
	}
	return resolved, loadErrs
}

func (c *Inspector) evalScopedQueryOnUnit(
	ctx context.Context,
	scanID string,
	filesMap map[string]*model.FileMetadata,
	unit *ScopedUnit,
	unitPayload ast.Value,
	query *model.QueryMetadata,
	prepared *rego.PreparedEvalQuery,
	routing FindingRouter,
	locator FindingLocator,
	occurrences DocumentOccurrenceIndex,
	lineInfoTracker *unitLineInfoTracker,
) QueryResult {
	if prepared == nil {
		return QueryResult{}
	}
	var err error
	payload := unitPayload
	queryID, legacyQueryID, legacyQueryIDs := queryIDsFromMetadata(ctx, query)
	if rc, found := LookupRuleConfig(c.ruleConfigs, queryID, legacyQueryID, legacyQueryIDs); found {
		if args, hasArgs, argErr := ruleArgumentsValue(rc); argErr != nil {
			return QueryResult{err: argErr}
		} else if hasArgs {
			payload, err = withRuleArguments(payload, args)
			if err != nil {
				return QueryResult{err: err}
			}
		}
	}
	evalStart := time.Now()
	evalOpts := []rego.EvalOption{rego.EvalParsedInput(payload), rego.EvalVirtualCache(newIdentityVirtualCache())}
	rs, err := prepared.Eval(ctx, evalOpts...)
	evalDur := time.Since(evalStart)
	if err != nil {
		return QueryResult{err: err}
	}

	items, err := resultItems(rs)
	if errors.Is(err, ErrNoResult) {
		return QueryResult{}
	}
	if err != nil {
		return QueryResult{err: err}
	}
	findings := newFindingSet(c.compactFindingsAtDecode, routing)
	findings.recordDuplicates = c.inventory != nil
	for _, item := range items {
		if c.scopedResultValidator != nil {
			c.scopedResultValidator(unit, item)
		}
		v, targetFile, ok := c.decodeScopedFinding(ctx, scanID, filesMap, unit, query, item, evalDur, locator, occurrences)
		if lineInfoTracker != nil && targetFile != nil {
			lineInfoTracker.record(targetFile)
		}
		if !ok {
			continue
		}
		findings.addRouted(ctx, c, v)
	}
	return QueryResult{vulnerabilities: findings.findings()}
}

func (c *Inspector) decodeScopedFinding(
	ctx context.Context,
	scanID string,
	filesMap map[string]*model.FileMetadata,
	unit *ScopedUnit,
	query *model.QueryMetadata,
	item any,
	queryDuration time.Duration,
	locator FindingLocator,
	occurrences DocumentOccurrenceIndex,
) (*model.Vulnerability, *model.FileMetadata, bool) {
	contextLogger := logger.FromContext(ctx)
	obj, ok := item.(map[string]any)
	if !ok {
		return nil, nil, false
	}
	resourceID, _ := obj["resource_id"].(string)
	if resourceID == "" {
		return nil, nil, false
	}
	res := unit.ByID[resourceID]
	if res == nil {
		contextLogger.Debug().Msgf("Scoped finding references unknown resource_id %q for rule %s", resourceID, query.Query)
		return nil, nil, false
	}

	var path []any
	if rawPath, present := obj["path"]; present {
		slice, ok := rawPath.([]any)
		if !ok {
			contextLogger.Warn().Msgf("Scoped finding has non-array path %T for rule %s", rawPath, query.Query)
			return nil, nil, false
		}
		path = slice
	}

	lines, file, override := locateScopedFinding(ctx, res, path, filesMap, c.detector)
	if file == nil {
		return nil, nil, false
	}
	platform := canonicalScopedPlatform(getMetaString(query.Metadata, "platform"), unit.Platform)
	searchKey := formatScopedSearchKey(res, path)
	if mapped, ok := locateWithPlatformLocator(ctx, locator, file, platform, searchKey, res, c.detector); ok {
		lines = placeMappedFinding(&lines, &mapped, file)
	}

	var sarifFix *model.SarifFix
	if rawRem := obj[scopedFieldRemediation]; rawRem != nil && res.RenderFix != nil {
		sarifFix = res.RenderFix(ctx, path, rawRem, getMetaString(query.Metadata, "queryName"))
	}

	severity := getSeverity(strings.ToUpper(getMetaString(query.Metadata, "severity")))
	if severity == "" {
		severity = model.SeverityInfo
	}

	queryID, legacyQueryID, legacyQueryIDs := queryIDsFromMetadata(ctx, query)
	if legacyQueryID == DefaultQueryID {
		legacyQueryID = ""
	}
	frameworks := deduplicateFrameworks(append(
		extractDefaultFrameworks(ctx, query.Metadata, c.flagEvaluator),
		extractCustomFrameworks(ctx, query.Metadata, c.flagEvaluator)...,
	))
	sourcePath := ScopedPathToSourcePath(res.TerraformBlock, path)
	v := &model.Vulnerability{
		ID:                    0,
		ScanID:                scanID,
		FileID:                res.FileID,
		FileName:              file.FilePath,
		QueryID:               queryID,
		DefaultRuleID:         getMetaString(query.Metadata, "defaultRuleId"),
		LegacyQueryID:         legacyQueryID,
		LegacyQueryIDs:        legacyQueryIDs,
		Frameworks:            frameworks,
		QueryName:             getMetaString(query.Metadata, "queryName"),
		QueryURI:              getMetaString(query.Metadata, "descriptionUrl"),
		Category:              getMetaString(query.Metadata, "category"),
		Description:           getMetaString(query.Metadata, "descriptionText"),
		DescriptionID:         getMetaString(query.Metadata, "descriptionID"),
		CWE:                   getMetaString(query.Metadata, "cwe"),
		Severity:              severity,
		Platform:              platform,
		CloudProvider:         getMetaString(query.Metadata, "cloudProvider"),
		ResourceType:          res.findingType(),
		ResourceName:          res.Name,
		SearchKey:             searchKey,
		SearchLine:            lines.Line,
		Line:                  lines.Line,
		LineWithVulnerability: lines.LineWithVulnerability,
		ResourceSource:        lines.ResourceSource,
		VulnLines:             lines.VulnLines,
		VulnerabilityLocation: lines.VulnerablilityLocation,
		RemediationLocation:   lines.RemediationLocation,
		BlockLocation:         lines.BlockLocation,
		FileSource:            lines.FileSource,
		SarifFix:              sarifFix,
		ModuleCallChain:       res.ModuleCallChain,
		TerraformOverride:     override,
		TerraformBlock:        res.TerraformBlock,
		QueryDuration:         queryDuration,
	}
	if res.ModuleAttribution != nil {
		v.ModuleAttribution = tffindings.ModuleAttributionForResource(
			map[model.TerraformBlock]*model.ModuleAttribution{res.TerraformBlock: res.ModuleAttribution}, v,
		)
	}
	tffindings.ApplyPlanMapping(v, file, &lines, c.repoPath)
	if res.Occurrence != nil {
		v.ResourceOccurrences = []*model.ResourceOccurrence{res.Occurrence}
	} else if indexed := occurrences[res.FileID]; len(indexed) > 0 {
		v.ResourceOccurrences = resolveResourceOccurrences(
			file.Platform, indexed, sourcePath, searchKey, v.Line, res.TerraformBlock,
		)
	}

	filtered, ok := c.applyFindingFiltersAndSuppressions(ctx, file, v)
	return filtered, file, ok
}

// placeMappedFinding returns the lines of a finding the platform locator mapped to mapped, which
// the scoped locator placed at located on file. The mapping wins, except that a finding the mapper
// leaves in the plan keeps the more precise plan line the scoped locator found (an attribute's
// after_unknown entry rather than the resource header the mapper falls back to). A mapper line
// that is not detected never replaces the located one: the finding is never dropped for lack of a
// line. The mapper's resource and change metadata carries over either way.
func placeMappedFinding(located, mapped *model.VulnerabilityLines, file *model.FileMetadata) model.VulnerabilityLines {
	samePlan := mapped.ResolvedFile == "" || mapped.ResolvedFile == file.FilePath
	if mapped.Line > 0 && (!samePlan || located.Line <= 1) {
		return *mapped
	}
	out := *located
	out.TFPlanResource = mapped.TFPlanResource
	out.TransformedSearchKey = mapped.TransformedSearchKey
	out.ReportedComments = mapped.ReportedComments
	return out
}

// locateWithPlatformLocator gives locator, the platform's, a finding on file
// to place in another source file, such as a Plan finding on the HCL line
// setting its value. ok is false when the finding stays where it was located.
func locateWithPlatformLocator(
	ctx context.Context,
	locator FindingLocator,
	file *model.FileMetadata,
	platform, searchKey string,
	res *ScopedResource,
	d *detector.DetectLine,
) (lines model.VulnerabilityLines, ok bool) {
	if locator == nil {
		return lines, false
	}
	_ = file.UseLineInfoDocumentSections(ctx, locator.LineInfoSections(file), func(map[string]interface{}) error {
		lines, ok = locator.Locate(ctx, file, platform, searchKey, res.findingType(), res.Name, d)
		return nil
	})
	return lines, ok
}

func locateScopedFinding(
	ctx context.Context,
	res *ScopedResource,
	path []any,
	filesMap map[string]*model.FileMetadata,
	d *detector.DetectLine,
) (model.VulnerabilityLines, *model.FileMetadata, *model.TerraformOverrideFinding) {
	var lines model.VulnerabilityLines
	var file *model.FileMetadata
	var override *model.TerraformOverrideFinding
	if res.Locate != nil {
		lines, file, override = res.Locate(ctx, path, d)
	} else {
		lines.Line = 1
	}
	if file == nil {
		file = filesMap[res.FileID]
	}
	return lines, file, override
}

func (r *ScopedResource) findingType() string {
	if r.FindingType != "" {
		return r.FindingType
	}
	return r.Type
}

func formatScopedSearchKey(res *ScopedResource, path []any) string {
	var b strings.Builder
	b.WriteString(res.findingType())
	b.WriteByte('[')
	b.WriteString(res.Name)
	b.WriteByte(']')
	for _, seg := range path {
		switch s := seg.(type) {
		case string:
			b.WriteByte('.')
			b.WriteString(s)
		case json.Number:
			b.WriteByte('[')
			b.WriteString(s.String())
			b.WriteByte(']')
		case float64:
			b.WriteByte('[')
			b.WriteString(strconv.Itoa(int(s)))
			b.WriteByte(']')
		case int:
			b.WriteByte('[')
			b.WriteString(strconv.Itoa(s))
			b.WriteByte(']')
		}
	}
	return b.String()
}

// ScopedPathToSourcePath builds a structured model.SourcePath for block plus
// a scoped finding anchor path (e.g. ["versioning", 0, "enabled"]).
func ScopedPathToSourcePath(block model.TerraformBlock, path []any) model.SourcePath {
	if block.Type == "" {
		return nil
	}
	kind := block.Kind
	if kind == "" {
		kind = "resource"
	}
	sp := make(model.SourcePath, 0, 3+len(path))
	sp = append(sp,
		model.PathSegment{Key: kind},
		model.PathSegment{Key: block.Type},
		model.PathSegment{Key: block.Name},
	)
	for _, seg := range path {
		switch s := seg.(type) {
		case string:
			sp = append(sp, model.PathSegment{Key: s})
		case json.Number:
			if n, err := s.Int64(); err == nil {
				sp = append(sp, model.PathSegment{IsIndex: true, Index: int(n)})
			}
		case float64:
			sp = append(sp, model.PathSegment{IsIndex: true, Index: int(s)})
		case int:
			sp = append(sp, model.PathSegment{IsIndex: true, Index: s})
		}
	}
	return sp
}

func canonicalScopedPlatform(metaPlatform, unitPlatform string) string {
	p := metaPlatform
	if p == "" || strings.EqualFold(p, "Common") {
		p = unitPlatform
	}
	if strings.EqualFold(p, "Terraform") {
		return "Terraform"
	}
	return p
}

func getMetaString(meta map[string]interface{}, key string) string {
	if meta == nil {
		return ""
	}
	s, _ := meta[key].(string)
	return s
}
