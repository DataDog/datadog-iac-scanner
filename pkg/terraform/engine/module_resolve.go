/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package tfengine

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/DataDog/datadog-iac-scanner/pkg/engine"
	"github.com/DataDog/datadog-iac-scanner/pkg/inventory"
	"github.com/DataDog/datadog-iac-scanner/pkg/logger"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	tfmodules "github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/modules"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/tfeval"
	"github.com/DataDog/datadog-iac-scanner/pkg/tfpath"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
	"github.com/cespare/xxhash/v2"
	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	hcljson "github.com/hashicorp/hcl/v2/json"
	"github.com/rs/zerolog"
	"github.com/zclconf/go-cty/cty"
)

// extraCallerInfo records a deduplicated module caller so its findings can be
// cloned from the primary OPA doc after eval without adding a separate doc to input.document.
type extraCallerInfo struct {
	callChain    string
	docID        string
	attributions map[model.TerraformBlock]*model.ModuleAttribution
}

// moduleResolutionResult bundles all outputs of resolveModuleDocuments.
type moduleResolutionResult struct {
	// evaluationBase resolves relative input paths without turning an omitted
	// repository boundary into a restriction on which files may be scanned.
	evaluationBase       string
	docs                 []model.Document
	syntheticFiles       []*model.FileMetadata
	rootResources        rootResourceProjection
	suppressed           instantiatedIndex
	calledDirs           map[string]bool
	successfulRoots      map[string]bool
	rootDirs             []string
	unresolvedModuleDirs map[string]bool
	extras               map[string][]extraCallerInfo
	// moduleFiles holds, by file ID, the calls reaching each external module file.
	moduleFiles   map[string]*moduleFileCalls
	overrides     *terraformOverrides
	resourceCount int
	rootCount     int
	ok            bool
}

// instantiateLocalModules evaluates Terraform roots and their called modules.
// Root resource/data instances overlay their original file documents; called
// module instances remain synthetic documents grouped by call and source file.
// The original documents retain other blocks and effective override values.
// Instantiated local module calls are stripped so call-site rule branches do
// not duplicate findings from the called instances.
//
// It mutates the input FileMetadata documents in place. Mutations are applied
// only after evaluation succeeds (see resolveModulesSafely); a panic during
// evaluation leaves the scan input untouched rather than removing coverage
// without a synthetic replacement.
// Returns synthetic docs and matching FileMetadata (call chain for fingerprints).
// Caller must append the files before Combine/ToMap. extras lists duplicate callers for post-OPA finding expansion,
// and moduleFiles the calls reaching each external module file.
func (o *Orchestrator) instantiateLocalModules(
	ctx context.Context,
	files model.FileMetadatas,
	repoPath string,
	fsys vfs.FS,
	sink engine.InventorySink,
	targets *engine.RuleTargets,
	occurrences engine.DocumentOccurrenceIndex,
) (
	docs []model.Document,
	syntheticFiles []*model.FileMetadata,
	extras map[string][]extraCallerInfo,
	moduleFiles map[string]*moduleFileCalls,
) {
	resolver := o.buildRemoteResolver(repoPath)
	res := o.resolveModulesSafely(ctx, files, repoPath, fsys, sink, resolver, targets, occurrences)
	contextLogger := logger.FromContext(ctx)
	logModuleInstantiationSummary(&contextLogger, &res)
	if !res.ok {
		return nil, nil, nil, nil
	}
	rootDirs := newRootIndex(res.rootDirs)
	for _, f := range files {
		if f == nil || !tfpath.IsConfig(f.FilePath) {
			continue
		}
		if replaced := res.suppressed[f.ID]; len(replaced) > 0 {
			if res.unresolvedModuleDirs[moduleFileDir(f.FilePath, res.evaluationBase)] {
				continue
			}
			// Drop projected blocks and successfully evaluated root declarations
			// with no instances. Failed evaluations retain their original input.
			// Other blocks (variable/output/locals) remain available to rules.
			removeInstantiatedResources(f.Document, replaced)
		}
		if projection := res.rootResources[f.ID]; projection != nil {
			if !res.unresolvedModuleDirs[moduleFileDir(f.FilePath, res.evaluationBase)] {
				overlayRootResources(f.Document, projection)
				if len(projection.instances) > 0 {
					f.TerraformInstances = projection.instances
				}
			}
		}
		// Only remove local module call-sites that were instantiated; remote/registry
		// module blocks must remain so the corresponding Rego branches can still fire.
		stripModuleCalls(ctx, f.Document, f.FilePath, res.evaluationBase, res.calledDirs, res.successfulRoots, rootDirs, resolver, fsys)
	}
	res.overrides.apply(files, res.docs, res.syntheticFiles)
	return res.docs, res.syntheticFiles, res.extras, res.moduleFiles
}

// logModuleInstantiationSummary emits the per-scan record of module
// instantiation. The counts are informational and log at info level; a scan
// that never evaluated a module root stays quiet.
func logModuleInstantiationSummary(log *zerolog.Logger, res *moduleResolutionResult) {
	if res.rootCount == 0 && res.resourceCount == 0 {
		return
	}
	log.Info().
		Int("module_resources_instantiated", res.resourceCount).
		Int("module_root_count", res.rootCount).
		Int("module_documents", len(res.docs)).
		Int("deduplicated_callers", deduplicatedCallerCount(res)).
		Msg("tfeval: module instantiation summary")
}

// probeLocalModuleCalls resolves local module sources through fsys so missing
// local module directories are recorded on MemFS for serve hybrid escalation
// independently of which rules are loaded, and returns the set of resolved
// local child directories so standalone root projections never evaluate a
// called child module with its own defaults.
func probeLocalModuleCalls(
	ctx context.Context,
	files model.FileMetadatas,
	repoPath string,
	resolver tfeval.RemoteResolver,
	fsys vfs.FS,
) map[string]bool {
	localCalledDirs := make(map[string]bool)
	for _, f := range files {
		if f == nil || !tfpath.IsConfig(f.FilePath) {
			continue
		}
		modules := docAsMap(f.Document["module"])
		if len(modules) == 0 {
			continue
		}
		fileDir := filepath.Dir(absPath(f.FilePath, repoPath))
		for name, callRaw := range modules {
			call := docAsMap(callRaw)
			if call == nil {
				continue
			}
			source, _ := call["source"].(string)
			if source == "" || !tfmodules.LooksLikeLocalModuleSource(source) {
				continue
			}
			version, _ := call["version"].(string)
			if resolvedDir, _ := resolveModuleTargetDir(
				ctx, fsys, fileDir, repoPath, source, version, f.FilePath, name, resolver,
			); resolvedDir != "" {
				localCalledDirs[resolvedDir] = true
			}
		}
	}
	return localCalledDirs
}

// shallowProjectionRootDirs returns the sorted root directories (excluding
// directories called as local child modules) that declare either a provider
// block or an unresolved non-local module call, so root provider configs and
// retained remote call arguments still resolve variables, locals, and overrides
// when no targeted resources exist in the scan.
func shallowProjectionRootDirs(
	ctx context.Context,
	files model.FileMetadatas,
	repoPath string,
	resolver tfeval.RemoteResolver,
	fsys vfs.FS,
	localCalledDirs map[string]bool,
) []string {
	seen := make(map[string]bool)
	var dirs []string
	for _, f := range files {
		if f == nil || !tfpath.IsConfig(f.FilePath) {
			continue
		}
		fileDir := filepath.Dir(absPath(f.FilePath, repoPath))
		if seen[fileDir] || localCalledDirs[fileDir] {
			continue
		}
		if len(docAsMap(f.Document["provider"])) > 0 || fileHasUnresolvedRemoteCall(ctx, f, fileDir, repoPath, resolver, fsys) {
			seen[fileDir] = true
			dirs = append(dirs, fileDir)
		}
	}
	sort.Strings(dirs)
	return dirs
}

func fileHasUnresolvedRemoteCall(
	ctx context.Context,
	f *model.FileMetadata,
	fileDir, repoPath string,
	resolver tfeval.RemoteResolver,
	fsys vfs.FS,
) bool {
	for name, callRaw := range docAsMap(f.Document["module"]) {
		call := docAsMap(callRaw)
		if call == nil {
			continue
		}
		source, _ := call["source"].(string)
		if source == "" || tfmodules.LooksLikeLocalModuleSource(source) {
			continue
		}
		version, _ := call["version"].(string)
		if resolvedDir, _ := resolveModuleTargetDir(
			ctx, fsys, fileDir, repoPath, source, version, f.FilePath, name, resolver,
		); resolvedDir == "" {
			return true
		}
	}
	return false
}

// projectShallowRoots evaluates only root provider blocks and root module call
// arguments (using override-aware EvaluateDirRootShallow, without scheduling
// resource/data blocks or expanding local child module trees) on the no-target
// fast path.
func projectShallowRoots(
	ctx context.Context,
	dirs []string,
	filesByDir map[string][]*model.FileMetadata,
	byAbsPath map[string]*model.FileMetadata,
	repoPath string,
	fsys vfs.FS,
	mergeAllow map[string]struct{},
	rootVars map[string]cty.Value,
) {
	if len(dirs) == 0 {
		return
	}
	evaluator := tfeval.NewWithFS(fsys)
	evaluator.SetMergeAllow(mergeAllow)
	evaluator.SetExplicitRootVars(rootVars)
	defer evaluator.ReleaseCaches()

	merge := &rootMerge{
		ctx:           ctx,
		byAbsPath:     byAbsPath,
		repoPath:      repoPath,
		rootResources: make(rootResourceProjection),
	}
	for _, dir := range dirs {
		inputs := evaluator.LoadRootVarsWithContext(ctx, dir)
		providers, calls := evaluator.EvaluateDirRootShallow(ctx, dir, inputs)
		merge.addRootProviders(providers)
		merge.addRootModuleCalls(calls)
		// If an override disabled a module call in dir, remove it from every
		// file in dir (both base and override files).
		for i := range calls {
			if !calls[i].Disabled {
				continue
			}
			for _, fm := range filesByDir[dir] {
				if fm == nil {
					continue
				}
				proj := merge.rootProjectionFor(fm.ID)
				if proj.disabledModules == nil {
					proj.disabledModules = make(map[string]bool)
				}
				proj.disabledModules[calls[i].Name] = true
			}
		}
	}
	for _, f := range byAbsPath {
		if proj := merge.rootResources[f.ID]; proj != nil {
			overlayRootProviders(f.Document, proj.providers)
			overlayRootModules(f.Document, proj.modules, proj.disabledModules)
		}
	}
}

// declaresTargetedResource reports whether any scanned Terraform file declares
// a resource or data type some rule can match by name, in its document or,
// failing that, in its source (see writesTargetedBlock).
func declaresTargetedResource(ctx context.Context, files model.FileMetadatas, targets *engine.RuleTargets) bool {
	if targets == nil {
		return true
	}
	for _, f := range files {
		if f == nil || !tfpath.IsConfig(f.FilePath) {
			continue
		}
		for _, key := range [...]string{"resource", "data"} {
			blocks, ok := asStringMap(f.Document[key])
			if !ok {
				continue
			}
			for typ := range blocks {
				if targets.Matches(typ) {
					return true
				}
			}
		}
	}
	return writesTargetedBlock(ctx, files, targets)
}

// sourceBlockHeaders are the blocks writesTargetedBlock reads off a source:
// their headers only.
var sourceBlockHeaders = &hcl.BodySchema{Blocks: []hcl.BlockHeaderSchema{
	{Type: "resource", LabelNames: []string{"type", "name"}},
	{Type: "data", LabelNames: []string{"type", "name"}},
}}

// writesTargetedBlock reports whether the source of a scanned Terraform file
// writes a resource or data block of a type some rule can match by name. The
// parser drops a block whose count is zero with the directory's own variable
// defaults, while a module call or Terraform's own evaluation may still create
// it. Sources are parsed as Terraform parses them, so comments, spacing and
// the JSON forms of a block do not hide one. A native source without the
// identifier count, or naming neither block type, cannot hold a dropped block
// and is skipped unparsed; a JSON one is always parsed, as its keys may be
// escaped ("\u0072esource"). It reports false once ctx is done.
func writesTargetedBlock(ctx context.Context, files model.FileMetadatas, targets *engine.RuleTargets) bool {
	for _, f := range files {
		if ctx.Err() != nil {
			return false
		}
		if f == nil || !tfpath.IsConfig(f.FilePath) {
			continue
		}
		if !tfpath.IsJSONConfig(f.FilePath) && (!containsIdentifier(f.OriginalData, "count") ||
			!strings.Contains(f.OriginalData, "resource") && !strings.Contains(f.OriginalData, "data")) {
			continue
		}
		for _, typ := range sourceBlockTypes(f.FilePath, []byte(f.OriginalData)) {
			if targets.Matches(typ) {
				return true
			}
		}
	}
	return false
}

// containsIdentifier reports whether src holds name with no identifier
// character right before or after it, so "account" does not hold "count".
func containsIdentifier(src, name string) bool {
	for from := 0; ; {
		i := strings.Index(src[from:], name)
		if i < 0 {
			return false
		}
		start, end := from+i, from+i+len(name)
		if (start == 0 || !isIdentifierByte(src[start-1])) && (end == len(src) || !isIdentifierByte(src[end])) {
			return true
		}
		from = start + 1
	}
}

// isIdentifierByte reports whether b is an ASCII character of a Terraform
// identifier. Other bytes count as separators, which can only make a source
// parsed when it need not be.
func isIdentifierByte(b byte) bool {
	return b == '_' || b == '-' || '0' <= b && b <= '9' || 'a' <= b && b <= 'z' || 'A' <= b && b <= 'Z'
}

// sourceBlockTypes returns the types of the resource and data blocks src
// writes at its top level, as far as it parses.
func sourceBlockTypes(filename string, src []byte) []string {
	var file *hcl.File
	if tfpath.IsJSONConfig(filename) {
		file, _ = hcljson.Parse(src, filename)
	} else {
		file, _ = hclsyntax.ParseConfig(src, filename, hcl.InitialPos)
	}
	if file == nil || file.Body == nil {
		return nil
	}
	content, _, _ := file.Body.PartialContent(sourceBlockHeaders)
	if content == nil {
		return nil
	}
	types := make([]string, 0, len(content.Blocks))
	for _, block := range content.Blocks {
		if len(block.Labels) > 0 {
			types = append(types, block.Labels[0])
		}
	}
	return types
}

// dataTypePrefix marks a data block's type wherever data and resource blocks
// share a namespace, as it does in the resourceType of a finding.
const dataTypePrefix = "data."

// blockKind is the type a resolved block is indexed and attributed under.
func blockKind(r *tfeval.ResolvedResource) string {
	if r.Data {
		return dataTypePrefix + r.Type
	}
	return r.Type
}

// instantiatedIndex records which resource and data blocks of a file were
// re-emitted as instantiated documents, as file ID -> block kind -> block name.
type instantiatedIndex map[string]map[string]map[string]bool

func (idx instantiatedIndex) add(fileID, typ, name string) {
	byType, ok := idx[fileID]
	if !ok {
		byType = make(map[string]map[string]bool)
		idx[fileID] = byType
	}
	names, ok := byType[typ]
	if !ok {
		names = make(map[string]bool)
		byType[typ] = names
	}
	names[name] = true
}

// removeInstantiatedResources deletes the named resource and data blocks from
// a parsed file so they are not scanned twice, once where they are written and
// once instantiated.
func removeInstantiatedResources(doc map[string]interface{}, replaced map[string]map[string]bool) {
	var resources, data map[string]map[string]bool
	for kind, names := range replaced {
		if typ, ok := strings.CutPrefix(kind, dataTypePrefix); ok {
			if data == nil {
				data = make(map[string]map[string]bool)
			}
			data[typ] = names
			continue
		}
		if resources == nil {
			resources = make(map[string]map[string]bool, len(replaced))
		}
		resources[kind] = names
	}
	removeInstantiatedBlocks(doc, "resource", resources)
	removeInstantiatedBlocks(doc, "data", data)
}

func removeInstantiatedBlocks(doc map[string]interface{}, key string, replaced map[string]map[string]bool) {
	if len(replaced) == 0 {
		return
	}
	resources, ok := asStringMap(doc[key])
	if !ok {
		return
	}
	for typ, names := range replaced {
		byName, ok := asStringMap(resources[typ])
		if !ok {
			// A nameless resource block parses to a list, leaving no name to
			// match on; drop the type so nothing is counted twice.
			delete(resources, typ)
			continue
		}
		for name := range names {
			delete(byName, name)
		}
		if onlyMetadataKeys(byName) {
			delete(resources, typ)
		}
	}
	if onlyMetadataKeys(resources) {
		delete(doc, key)
	}
}

// asStringMap accepts either shape a parsed document uses for an object.
func asStringMap(value interface{}) (map[string]interface{}, bool) {
	switch m := value.(type) {
	case model.Document:
		return m, true
	case map[string]interface{}:
		return m, true
	default:
		return nil, false
	}
}

// onlyMetadataKeys reports whether a map holds nothing but the parser's own
// bookkeeping (line numbers and the like), which describes content that is no
// longer there.
func onlyMetadataKeys(m map[string]interface{}) bool {
	for key := range m {
		if !strings.HasPrefix(key, "_") {
			return false
		}
	}
	return true
}

func deduplicatedCallerCount(res *moduleResolutionResult) int {
	count := 0
	for _, extras := range res.extras {
		count += len(extras)
	}
	return count
}

func lookupRemoteModule(
	modules map[string]RemoteModuleProvenance,
	root, source, version, name string,
) (RemoteModuleProvenance, bool) {
	if m, ok := modules[RemoteModuleCallKey(root, source, version, name)]; ok {
		return m, true
	}
	if m, ok := modules[RemoteModuleCallKey(root, source, "", name)]; ok {
		return m, true
	}
	if m, ok := modules[RemoteModuleKey(root, source, version)]; ok {
		return m, true
	}
	if version != "" {
		if m, ok := modules[RemoteModuleKey(root, source, "")]; ok {
			return m, true
		}
	}
	return RemoteModuleProvenance{}, false
}

func RemoteModuleKey(root, source, version string) string {
	return filepath.Clean(root) + "\x00" + strings.TrimSpace(source) + "\x00" + strings.TrimSpace(version)
}

func RemoteModuleCallKey(root, source, version, moduleName string) string {
	return RemoteModuleKey(root, source, version) + "\x00" + strings.TrimSpace(moduleName)
}

func remoteModuleRoot(fileName, repoPath string) string {
	if fileName == "" {
		return filepath.Clean(repoPath)
	}
	return filepath.Clean(filepath.Dir(absPath(fileName, repoPath)))
}

// resolveModulesSafely runs the panic-prone module evaluation under a recover so
// a malformed module aborts only the synthetic-doc injection, not the scan. It
// performs no in-place mutation of files, so returning ok=false on panic leaves
// the scan input untouched and the caller skips all document mutations.
func (o *Orchestrator) resolveModulesSafely(
	ctx context.Context,
	files model.FileMetadatas,
	repoPath string,
	fsys vfs.FS,
	sink engine.InventorySink,
	resolver tfeval.RemoteResolver,
	targets *engine.RuleTargets,
	occurrences engine.DocumentOccurrenceIndex,
) (res moduleResolutionResult) {
	var inv *terraformInventory
	defer func() {
		if r := recover(); r != nil {
			contextLogger := logger.FromContext(ctx)
			contextLogger.Error().Interface("panic", r).Msg(
				"instantiateLocalModules: recovered from panic; skipping synthetic module docs",
			)
			res = moduleResolutionResult{}
			// The roots after the panic were not evaluated.
			inv.fail(inventory.FailureTerraformPanic)
		}
	}()
	externalModuleFile := o.IsExternalPath
	lookup := o.buildModuleProvenanceLookup()
	inv = o.newTerraformInventory(sink, repoPath, lookup, externalModuleFile, occurrences)
	files = withoutExcludedRoots(ctx, files, repoPath, fsys, resolver, o.scope)
	return resolveModuleDocuments(
		ctx, files, repoPath, resolver, targets, lookup, o.mergeAllow, fsys,
		externalModuleFile, inv, o.rootVars,
	)
}

// evaluateRootModules evaluates roots with bounded concurrency and projects
// their results in deterministic root order. Serial and concurrent evaluation
// consume the same rootResult, including declarations with no instances.
func evaluateRootModules(
	ctx context.Context,
	evaluator *tfeval.Evaluator,
	roots []string,
	filesByDir map[string][]*model.FileMetadata,
	repoPath string,
	resolver tfeval.RemoteResolver,
	targets *engine.RuleTargets,
	lookup moduleProvenanceLookup,
	byAbsPath map[string]*model.FileMetadata,
	seen map[docContentKey]string,
	extras map[string][]extraCallerInfo,
	instantiated instantiatedIndex,
	rootResources rootResourceProjection,
	successfulRoots map[string]bool,
	unresolvedModuleDirs map[string]bool,
	actualCalledDirs map[string]bool,
	extra *[]model.Document,
	syntheticFiles *[]*model.FileMetadata,
	resourceCount *int,
	rootEvalOK *bool,
	moduleCalls *moduleCallIndex,
	inv *terraformInventory,
	overrides *terraformOverrides,
) {
	m := &rootMerge{
		ctx: ctx, evaluator: evaluator, filesByDir: filesByDir, repoPath: repoPath, resolver: resolver,
		targets: targets, lookup: lookup, byAbsPath: byAbsPath, seen: seen, extras: extras,
		instantiated: instantiated, successfulRoots: successfulRoots, unresolvedModuleDirs: unresolvedModuleDirs,
		rootResources:    rootResources,
		actualCalledDirs: actualCalledDirs, extra: extra, syntheticFiles: syntheticFiles,
		resourceCount: resourceCount, rootEvalOK: rootEvalOK, moduleCalls: moduleCalls, inventory: inv,
		overrides: overrides,
	}
	next := 0
	if workers := min(rootEvalWorkers, runtime.GOMAXPROCS(0), len(roots)); workers > 1 {
		next = m.evaluateConcurrently(ctx, roots, workers)
	}
	if ctx.Err() != nil {
		// The workers stop with the context; do not merge their partial results.
		return
	}
	for _, dir := range roots[next:] {
		result := evaluateRoot(ctx, evaluator, dir)
		evaluator.AddNotEvaluatedDirs(result.notEvaluated)
		m.merge(dir, &result)
	}
}

// rootEvalWorkers bounds the roots evaluated at once. Each holds its own
// evaluation values until it is merged, so this also bounds the memory
// concurrency adds.
var rootEvalWorkers = 4

// rootMerge folds root evaluations into the scan's documents, in root order.
type rootMerge struct {
	ctx                  context.Context
	evaluator            *tfeval.Evaluator
	filesByDir           map[string][]*model.FileMetadata
	repoPath             string
	resolver             tfeval.RemoteResolver
	targets              *engine.RuleTargets
	lookup               moduleProvenanceLookup
	byAbsPath            map[string]*model.FileMetadata
	seen                 map[docContentKey]string
	extras               map[string][]extraCallerInfo
	instantiated         instantiatedIndex
	successfulRoots      map[string]bool
	unresolvedModuleDirs map[string]bool
	actualCalledDirs     map[string]bool
	rootResources        rootResourceProjection
	extra                *[]model.Document
	syntheticFiles       *[]*model.FileMetadata
	resourceCount        *int
	rootEvalOK           *bool
	moduleCalls          *moduleCallIndex
	inventory            *terraformInventory
	overrides            *terraformOverrides
}

func (m *rootMerge) merge(dir string, result *rootResult) {
	defer m.evaluator.ForgetRootParse(dir)
	if result.panicked != nil {
		panic(result.panicked)
	}
	if err := result.err; err != nil {
		if isContextError(err) {
			// The scan is stopping; there is nothing left to attribute.
			return
		}
		contextLogger := logger.FromContext(m.ctx)
		contextLogger.Warn().Err(err).Msgf("tfeval: failed to evaluate root module %s", dir)
		for _, called := range discoverCalledModuleClosure(
			m.ctx, m.evaluator, m.filesByDir, m.repoPath, m.resolver, dir,
		) {
			m.unresolvedModuleDirs[called] = true
		}
		if fallbackCount := m.projectFallbackRootFiles(dir); fallbackCount > 0 {
			*m.rootEvalOK = true
			*m.resourceCount += fallbackCount
		}
		return
	}
	rootDeclarationsUnique := uniqueRootDeclarations(result.declarations)
	if !rootDeclarationsUnique {
		// Duplicate root addresses cannot safely be projected across sibling
		// files as one module; evaluate each file independently via tfeval while
		// still projecting called child modules.
		log := logger.FromContext(m.ctx)
		log.Warn().Str("root", dir).Msg("tfeval: evaluating ambiguous root per file")
	}
	if rootDeclarationsUnique {
		// Root suppression includes declarations with zero instances.
		m.recordRootDeclarations(result.declarations)
	}
	// This also records live overrides in successfully evaluated child modules.
	m.overrides.record(m.ctx, m.evaluator, result.resources)
	// Every resource and data source of the root, before instantiation keeps
	// only what rules can match.
	occurrences := m.inventory.addRoot(dir, result.resources, true, m.targets)
	var occurrenceDocuments engine.DocumentOccurrenceIndex
	if len(occurrences) > 0 {
		occurrenceDocuments = m.inventory.documents
	}
	*m.rootEvalOK = true
	m.successfulRoots[dir] = true
	for d := range result.childDirs {
		m.actualCalledDirs[d] = true
	}
	attributions := newModuleAttributionCache()
	var rootCount int
	if rootDeclarationsUnique {
		rootCount = m.addRootResources(result.resources)
		m.addRootProviders(result.providers)
		m.addRootModuleCalls(result.moduleCalls)
	} else {
		rootCount = m.projectFallbackRootFiles(dir)
	}
	docs, syn, count := instantiatedDocs(
		m.ctx, result.resources, m.byAbsPath, m.repoPath, m.targets, m.seen, m.extras, m.instantiated, m.lookup,
		attributions, occurrences, occurrenceDocuments)
	m.moduleCalls.record(result.instances, m.repoPath, m.lookup, attributions)
	*m.extra = append(*m.extra, docs...)
	*m.syntheticFiles = append(*m.syntheticFiles, syn...)
	*m.resourceCount += count + rootCount
}

// rootResult is a root evaluated by a worker.
type rootResult struct {
	resources    []tfeval.ResolvedResource
	providers    []*tfeval.ProviderConfig
	declarations []*hclsyntax.Block
	moduleCalls  []tfeval.ResolvedModuleCall
	instances    []tfeval.ModuleInstance
	childDirs    map[string]bool
	err          error
	notEvaluated []string
	panicked     any
}

// evaluateConcurrently evaluates roots on workers and merges them in order, so
// shared documents get the same owners as when roots are evaluated one by one.
// A root is only evaluated apart from the roots before it, and merging follows
// the same order, so ownership is identical. It returns the index of the first
// root it did not merge, from which the caller evaluates serially.
func (m *rootMerge) evaluateConcurrently(ctx context.Context, roots []string, workers int) int {
	results := make([]chan rootResult, len(roots))
	for i := range results {
		results[i] = make(chan rootResult, 1)
	}
	// Tokens bound the roots evaluated but not yet merged. Workers take a token
	// before an index, so the roots in flight are always the next ones to merge.
	window := make(chan struct{}, 2*workers)
	stop := make(chan struct{})
	var (
		mu       sync.Mutex
		nextRoot int
		wg       sync.WaitGroup
	)
	for range workers {
		worker := m.evaluator.Fork()
		wg.Go(func() {
			for {
				select {
				case window <- struct{}{}:
				case <-stop:
					return
				}
				mu.Lock()
				i := nextRoot
				nextRoot++
				mu.Unlock()
				if i >= len(roots) {
					return
				}
				select {
				case <-stop:
					return
				default:
				}
				results[i] <- evaluateRoot(m.ctx, worker, roots[i])
			}
		})
	}
	defer func() {
		close(stop)
		wg.Wait()
	}()

	for i, dir := range roots {
		var r rootResult
		select {
		case r = <-results[i]:
		case <-ctx.Done():
			// The workers stop with the context; the caller abandons the rest.
			return i
		}
		<-window
		m.evaluator.AddNotEvaluatedDirs(r.notEvaluated)
		m.merge(dir, &r)
	}
	return len(roots)
}

func evaluateRoot(ctx context.Context, worker *tfeval.Evaluator, dir string) (r rootResult) {
	defer func() {
		if p := recover(); p != nil {
			r = rootResult{panicked: p}
		}
		r.notEvaluated = worker.TakeNotEvaluatedDirs()
		worker.ReleaseEvalCache()
	}()
	r.resources, _, r.childDirs, r.err = worker.EvaluateModule(ctx, dir, worker.LoadRootVarsWithContext(ctx, dir))
	r.instances = worker.TakeModuleInstances()
	r.moduleCalls = worker.TakeRootModuleCalls()
	if r.err == nil {
		r.declarations = worker.ResourceDeclarations(ctx, dir)
		r.providers = worker.RootFileProviders()
	}
	return r
}

// collectNotEvaluatedDirs marks the directories the evaluator skipped, and
// everything they call, as unresolved.
//
// A directory is reached from several call sites, and an evaluation can be
// skipped at one call site while other instances resolve. Suppression is decided
// per directory, so without this the resolved instances would suppress the body and
// the skipped ones would be represented by nothing at all — a silent false
// negative for exactly the inputs that were never evaluated. Keeping the body
// costs a finding that also appears on a resolved instance, which is the safe
// side of that trade. The subtree is included because a skipped call site did
// not materialize any of the modules underneath it either.
func collectNotEvaluatedDirs(
	ctx context.Context,
	evaluator *tfeval.Evaluator,
	filesByDir map[string][]*model.FileMetadata,
	repoPath string,
	resolver tfeval.RemoteResolver,
	unresolvedModuleDirs map[string]bool,
) {
	// One walk over every skipped directory at once, using the result set as the
	// visited set: the subtrees overlap heavily, and dirs marked by a failed root
	// already had their own subtree walked.
	var queue []string
	for _, dir := range evaluator.NotEvaluatedDirs() {
		if unresolvedModuleDirs[dir] {
			continue
		}
		unresolvedModuleDirs[dir] = true
		queue = append(queue, dir)
	}
	for len(queue) > 0 {
		dir := queue[0]
		queue = queue[1:]
		for _, called := range discoverCalledModuleDirs(
			ctx, evaluator, filesByDir[dir], repoPath, resolver, dir,
		) {
			if unresolvedModuleDirs[called] {
				continue
			}
			unresolvedModuleDirs[called] = true
			queue = append(queue, called)
		}
	}
}

// isContextError reports whether err is the scan context stopping, which is
// not a per-root failure to report or to walk.
func isContextError(err error) bool {
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

// suppressExternalModuleDeclarations removes targeted resource and data
// declarations from evaluated external/remote module files so blocks whose
// count or for_each evaluated to empty (0 instances) do not emit false
// positives on third-party modules. Local repository modules remain scanned as
// written (matching `main` across create=false, count=0, and logging=false).
func suppressExternalModuleDeclarations(
	actualCalledDirs map[string]bool,
	unresolvedModuleDirs map[string]bool,
	filesByDir map[string][]*model.FileMetadata,
	externalModuleFile func(string) bool,
	targets *engine.RuleTargets,
	instantiated instantiatedIndex,
) {
	if externalModuleFile == nil {
		return
	}
	for dir := range actualCalledDirs {
		if unresolvedModuleDirs[dir] {
			continue
		}
		for _, f := range filesByDir[dir] {
			if f == nil || !tfpath.IsConfig(f.FilePath) || !externalModuleFile(f.FilePath) {
				continue
			}
			for _, sec := range [...]struct {
				key    string
				prefix string
			}{{terraformResourceBlock, ""}, {dataRoot, dataTypePrefix}} {
				for typ, namesRaw := range docAsMap(f.Document[sec.key]) {
					if !targets.Matches(typ) {
						continue
					}
					for name := range docAsMap(namesRaw) {
						instantiated.add(f.ID, sec.prefix+typ, name)
					}
				}
			}
		}
	}
}

func scrubInstantiatedForUnresolvedDirs(
	instantiated instantiatedIndex,
	files model.FileMetadatas,
	unresolvedModuleDirs map[string]bool,
	repoPath string,
) {
	for _, f := range files {
		if f == nil {
			continue
		}
		if unresolvedModuleDirs[moduleFileDir(f.FilePath, repoPath)] {
			delete(instantiated, f.ID)
		}
	}
}

// terraformRootDirs returns the directories evaluated as roots. Their order
// determines which document represents several callers with the same input.
// A fetched package is only evaluated through a repository call, including
// when its uncalled entry points contain nested module calls.
func terraformRootDirs(dirsWithTf, called map[string]bool, external func(string) bool) []string {
	roots := make([]string, 0, len(dirsWithTf))
	for dir := range dirsWithTf {
		if !called[dir] && !external(dir) {
			roots = append(roots, dir)
		}
	}
	sort.Strings(roots)
	return roots
}

func newModuleEvaluator(
	fsys vfs.FS,
	mergeAllow map[string]struct{},
	rootVars map[string]cty.Value,
	inv *terraformInventory,
	targets *engine.RuleTargets,
	trackInstances bool,
	resolver tfeval.RemoteResolver,
) *tfeval.Evaluator {
	evaluator := tfeval.NewWithFS(fsys)
	evaluator.SetMergeAllow(mergeAllow)
	evaluator.SetExplicitRootVars(rootVars)
	// The inventory and the resource index cover the root resources no rule
	// targets by name, which a generic rule can still report.
	if inv == nil && targets != nil {
		evaluator.SetRootResourceFilter(targets.Matches)
	}
	evaluator.SetTrackModuleInstances(trackInstances)
	if resolver != nil {
		evaluator.SetRemoteResolver(resolver)
	}
	return evaluator
}

// resolveModuleDocuments resolves the scan's local modules, as described above
// evaluateRootModules. When inv is not nil, every evaluated resource is also
// reported to it.
func resolveModuleDocuments(
	ctx context.Context,
	files model.FileMetadatas,
	repoPath string,
	resolver tfeval.RemoteResolver,
	targets *engine.RuleTargets,
	lookup moduleProvenanceLookup,
	mergeAllow map[string]struct{},
	fsys vfs.FS,
	externalModuleFile func(string) bool,
	inv *terraformInventory,
	rootVars map[string]cty.Value,
) moduleResolutionResult {
	externalModuleFile = externalModuleFiles(repoPath, externalModuleFile)
	base, err := terraformEvaluationBase(repoPath, fsys)
	if err != nil {
		log := logger.FromContext(ctx)
		log.Warn().Err(err).Msg("tfeval: failed to resolve evaluation base")
		return moduleResolutionResult{}
	}
	repoPath = base
	byAbsPath, filesByDir, dirsWithTf := indexTerraformFiles(ctx, files, repoPath)
	if len(dirsWithTf) == 0 {
		return moduleResolutionResult{}
	}
	if inv != nil {
		inv.files = byAbsPath
		inv.external = externalModuleFile
	}
	// Evaluating a module tree is the expensive part, and it is pure waste when
	// the repository declares nothing any rule can match by name. The block
	// labels are read from the parsed documents first, then, only when those
	// declare nothing targeted, from the block headers of the sources, as a
	// block whose count is zero by default is missing from its document.
	// External module files still need their calls, whatever they declare.
	moduleCalls := newModuleCallIndex(filesByDir, externalModuleFile)
	localCalledDirs := probeLocalModuleCalls(ctx, files, repoPath, resolver, fsys)
	declaresResource := declaresTargetedResource(ctx, files, targets)
	if moduleCalls == nil && !declaresResource {
		shallowDirs := shallowProjectionRootDirs(ctx, files, repoPath, resolver, fsys, localCalledDirs)
		projectShallowRoots(ctx, shallowDirs, filesByDir, byAbsPath, repoPath, fsys, mergeAllow, rootVars)
		inv.evaluateAllRoots(ctx, fsys, mergeAllow, resolver, filesByDir, dirsWithTf)
		return moduleResolutionResult{}
	}
	// With no resource to resolve, a root only matters for the calls it makes
	// to external module directories, so the others are not evaluated.
	onlyExternalCalls := moduleCalls != nil && !declaresResource

	evaluator := newModuleEvaluator(fsys, mergeAllow, rootVars, inv, targets, moduleCalls != nil, resolver)
	overrides := scanTerraformOverrides(ctx, evaluator, byAbsPath, filesByDir, repoPath)

	// staticCalledDirs is used only to classify root vs. child dirs before evaluation.
	// Suppression and stripping are driven by actualCalledDirs (evaluation results).
	staticCalledDirs, staticCalls := discoverStaticCalls(
		ctx, evaluator, filesByDir, dirsWithTf, repoPath, resolver, onlyExternalCalls)

	// seen maps a content-based key to the primary docID so duplicate callers can
	// be recorded in extras rather than emitted as separate OPA documents.
	seen := make(map[docContentKey]string)
	extras := make(map[string][]extraCallerInfo)
	instantiated := make(instantiatedIndex)
	rootResources := make(rootResourceProjection)
	var rootEvalOK bool
	actualCalledDirs := make(map[string]bool)
	successfulRoots := make(map[string]bool)
	unresolvedModuleDirs := make(map[string]bool)
	var extra []model.Document
	var syntheticFiles []*model.FileMetadata
	var resourceCount int

	roots := terraformRootDirs(dirsWithTf, staticCalledDirs, externalModuleFile)

	evaluatedRoots := roots
	if onlyExternalCalls {
		evaluatedRoots = rootsReaching(roots, staticCalls, moduleCalls.files)
	}

	evaluateRootModules(
		ctx, evaluator, evaluatedRoots, filesByDir, repoPath, resolver, targets, lookup,
		byAbsPath, seen, extras, instantiated, rootResources,
		successfulRoots, unresolvedModuleDirs, actualCalledDirs,
		&extra, &syntheticFiles, &resourceCount, &rootEvalOK, moduleCalls, inv, overrides,
	)
	if ctx.Err() != nil {
		// The scan is stopping: report no resolution rather than one whose
		// modules were evaluated only in part.
		return moduleResolutionResult{}
	}
	collectNotEvaluatedDirs(
		ctx, evaluator, filesByDir, repoPath, resolver, unresolvedModuleDirs,
	)
	inv.evaluateSkippedRoots(ctx, fsys, mergeAllow, resolver, roots, evaluatedRoots)

	// If every root evaluation failed, do not strip or suppress module bodies: that would
	// remove coverage with no synthetic replacement. Keep the root count so the
	// instantiation summary still records that evaluation ran and produced nothing;
	// budget and truncation stats of a failed evaluation are moot, since nothing it
	// computed reaches the scan output.
	if !rootEvalOK {
		evaluator.ReleaseCaches()
		return moduleResolutionResult{rootCount: len(roots)}
	}

	// A call site is only stripped once the module behind it actually produced
	// instantiated documents. Stripping it otherwise — because evaluation
	// resolved nothing, or because the module's files are not part of the scan
	// — would remove the call-site rule branches without putting anything in
	// their place.
	strippedDirs := make(map[string]bool, len(actualCalledDirs))
	for dir := range actualCalledDirs {
		// A directory with any unevaluated call site keeps its call sites too. The
		// resolved instances no longer stand in for the whole directory, so removing
		// the call-site blocks would drop the rules that match them for an instance
		// that has nothing else representing it.
		if unresolvedModuleDirs[dir] {
			continue
		}
		for _, f := range filesByDir[dir] {
			if len(instantiated[f.ID]) > 0 {
				strippedDirs[dir] = true
				break
			}
		}
	}

	suppressExternalModuleDeclarations(
		actualCalledDirs, unresolvedModuleDirs, filesByDir, externalModuleFile, targets, instantiated,
	)
	evaluator.ReleaseCaches()
	scrubInstantiatedForUnresolvedDirs(instantiated, files, unresolvedModuleDirs, repoPath)

	result := moduleResolutionResult{
		evaluationBase:       repoPath,
		rootResources:        rootResources,
		docs:                 extra,
		syntheticFiles:       syntheticFiles,
		suppressed:           instantiated,
		calledDirs:           strippedDirs,
		successfulRoots:      successfulRoots,
		rootDirs:             roots,
		unresolvedModuleDirs: unresolvedModuleDirs,
		extras:               extras,
		moduleFiles:          moduleCalls.fileCalls(),
		overrides:            overrides,
		resourceCount:        resourceCount,
		rootCount:            len(roots),
		ok:                   true,
	}
	overrides.prepare(ctx, evaluator, &result, actualCalledDirs)
	return result
}

// terraformEvaluationBase aligns relative disk paths with tfeval's absolute
// paths. A filesystem that keeps relative paths (content-push) keeps the empty
// base too, preserving its source paths and module attribution conventions.
func terraformEvaluationBase(repoPath string, fsys vfs.FS) (string, error) {
	if repoPath != "" {
		return repoPath, nil
	}
	if fsys == nil {
		fsys = vfs.Default()
	}
	base, err := fsys.Abs(".")
	if base == "." {
		base = ""
	}
	return base, err
}

// discoverStaticCalls returns the directories some scanned directory calls,
// and, when withGraph is set, the calls of each directory.
func discoverStaticCalls(
	ctx context.Context,
	evaluator *tfeval.Evaluator,
	filesByDir map[string][]*model.FileMetadata,
	dirsWithTf map[string]bool,
	repoPath string,
	resolver tfeval.RemoteResolver,
	withGraph bool,
) (called map[string]bool, graph staticCallGraph) {
	called = make(map[string]bool)
	if withGraph {
		graph = staticCallGraph{
			calls:  make(map[string][]string, len(dirsWithTf)),
			opaque: make(map[string]bool),
		}
	}
	for dir := range dirsWithTf {
		calledDirs := discoverCalledModuleDirs(ctx, evaluator, filesByDir[dir], repoPath, resolver, dir)
		if withGraph {
			graph.calls[dir] = calledDirs
			graph.opaque[dir] = hasUnresolvableModuleCall(filesByDir[dir])
		}
		for _, calledDir := range calledDirs {
			called[calledDir] = true
		}
	}
	return called, graph
}

// staticCallGraph is the module calls readable without evaluating anything.
type staticCallGraph struct {
	calls map[string][]string
	// opaque holds the directories making a call the graph cannot follow, such
	// as a source built from a variable. What they reach is unknown.
	opaque map[string]bool
}

// hasUnresolvableModuleCall reports whether files make a module call whose
// source is not a literal. Files without a parsed document are unreadable here
// and count as unresolvable.
func hasUnresolvableModuleCall(files []*model.FileMetadata) bool {
	for _, file := range files {
		if file == nil {
			continue
		}
		if len(file.Document) == 0 {
			return true
		}
		for _, callRaw := range docAsMap(file.Document["module"]) {
			source, ok := docAsMap(callRaw)["source"].(string)
			if !ok || strings.Contains(source, "${") || strings.Contains(source, "%{") {
				return true
			}
		}
	}
	return false
}

// rootsOutside returns the roots that are not in subset.
func rootsOutside(roots, subset []string) []string {
	in := make(map[string]bool, len(subset))
	for _, dir := range subset {
		in[dir] = true
	}
	var out []string
	for _, dir := range roots {
		if !in[dir] {
			out = append(out, dir)
		}
	}
	return out
}

// rootsReaching returns the roots whose module calls lead, through any depth
// of local or remote calls, to one of the target directories. A root reaching
// a directory with a call the graph cannot follow is kept: it may reach them.
func rootsReaching(roots []string, graph staticCallGraph, targets map[string][]*model.FileMetadata) []string {
	callers := make(map[string][]string, len(graph.calls))
	for dir, called := range graph.calls {
		for _, c := range called {
			callers[c] = append(callers[c], dir)
		}
	}
	// Walking the calls backwards from the directories of interest is safe on
	// cycles and does not depend on the order roots are visited in.
	reaches := make(map[string]bool, len(graph.calls))
	var queue []string
	mark := func(dir string) {
		if !reaches[dir] {
			reaches[dir] = true
			queue = append(queue, dir)
		}
	}
	for dir := range targets {
		mark(dir)
	}
	for dir, opaque := range graph.opaque {
		if opaque {
			mark(dir)
		}
	}
	for len(queue) > 0 {
		dir := queue[len(queue)-1]
		queue = queue[:len(queue)-1]
		for _, caller := range callers[dir] {
			mark(caller)
		}
	}
	var out []string
	for _, root := range roots {
		if reaches[root] {
			out = append(out, root)
		}
	}
	return out
}

// instantiatedResource is one resolved resource or data block as it is placed
// into a document.
type instantiatedResource struct {
	// typ is the block kind, the type prefixed with "data." for a data block.
	typ       string
	baseName  string
	fullName  string
	defLine   int
	attrs     map[string]interface{}
	attrsHash uint64
}

// docGroup collects every resource one module call resolved in one defining file.
type docGroup struct {
	fm            *model.FileMetadata
	callChain     string
	moduleAddress string
	layer         int
	entries       []instantiatedResource
	attributions  map[model.TerraformBlock]*model.ModuleAttribution
}

func (g *docGroup) documentID() string {
	return g.fm.ID + "\x00" + g.callChain + "\x00" + strconv.Itoa(g.layer)
}

// docContentKey identifies a document by its content. Two independent digests
// keep the collision probability negligible across the hundreds of thousands of
// documents a large repository resolves: a collision would silently merge two
// different resources into one finding.
type docContentKey struct{ a, b uint64 }

// instantiatedDocs emits synthetic OPA documents for evaluated called-module
// resources, grouped by call and defining file. Repeated instance names spill
// into additional documents so every instance keeps the legacy base-name keys.
//
// This is exactly the shape an ordinary Terraform file has in the payload: one
// document, all of the file's resources, nothing from its siblings. A rule
// therefore cannot tell whether a resource was written inline or reached
// through a module, and cross-file rules are neither better nor worse inside a
// module than they already are outside one.
//
// The shape is also what keeps the payload proportional to the configuration
// rather than to the call graph. A document per resource, or a document
// carrying an index of its siblings, ties each document to the call it came
// from and defeats the deduplication below: on a repository where 77 roots call
// the same modules, that is the difference between 20k and 197k documents, and
// every document costs a synthetic file, a payload entry and a pass of every
// rule.
//
// Callers whose resolved content is identical share one document; the rest are
// recorded in extras so their findings are cloned after evaluation, keeping
// per-call-site attribution without re-evaluating identical input.
func instantiatedDocs(
	ctx context.Context, resources []tfeval.ResolvedResource,
	byAbsPath map[string]*model.FileMetadata,
	repoPath string,
	targets *engine.RuleTargets,
	seen map[docContentKey]string,
	extras map[string][]extraCallerInfo,
	instantiated instantiatedIndex,
	lookup moduleProvenanceLookup,
	attributions *moduleAttributionCache,
	occurrences map[*tfeval.ResolvedResource]*model.ResourceOccurrence,
	occurrenceDocuments engine.DocumentOccurrenceIndex,
) (docs []model.Document, synthetic []*model.FileMetadata, resourceCount int) {
	groups := make(map[string]*docGroup)
	var order []string
	// A base name repeats within one call and file whenever count/for_each
	// expands a block. Document keys stay base-named so line detection can
	// resolve them against the file's HCL, so repeats spill into a further
	// document rather than overwriting each other.
	layers := make(map[string]int)

	for i := range resources {
		r := &resources[i]
		if r.ModuleAddress == "" {
			// Root resources are overlaid onto the written document so siblings
			// remain present once and cross-resource rules retain their context.
			continue
		}
		if !targets.Matches(r.Type) {
			// No rule can match this type by name, so resolving its values
			// cannot change a finding. It keeps being scanned where it is
			// written, exactly as it is without module evaluation.
			continue
		}
		kind := blockKind(r)
		fm, ok := byAbsPath[absPath(r.DefinedIn, repoPath)]
		if !ok {
			continue
		}
		cck := callChainKey(r, repoPath)
		base := tfeval.ResourceBaseName(r.Name)
		attrs := tfeval.AttributesToDocumentWithContext(ctx, r)
		entry := instantiatedResource{
			typ:       kind,
			baseName:  base,
			fullName:  r.Name,
			defLine:   r.DefLine,
			attrs:     attrs,
			attrsHash: hashAttributes(attrs),
		}

		slot := cck + "\x00" + fm.ID + "\x00" + kind + "\x00" + base
		layer := layers[slot]
		layers[slot] = layer + 1

		key := cck + "\x00" + fm.ID + "\x00" + strconv.Itoa(layer)
		g, exists := groups[key]
		if !exists {
			g = &docGroup{
				fm: fm, callChain: cck, moduleAddress: r.ModuleAddress, layer: layer,
				attributions: make(map[model.TerraformBlock]*model.ModuleAttribution),
			}
			groups[key] = g
			order = append(order, key)
		}
		g.attributions[moduleAttributionKey(kind, base)] =
			attributions.attribution(r, repoPath, lookup)
		g.entries = append(g.entries, entry)
		if occurrence := occurrences[r]; occurrence != nil {
			// Deduplicated documents still need their own associations for
			// findings cloned onto their callers.
			id := g.documentID()
			occurrenceDocuments[id] = append(occurrenceDocuments[id], occurrence)
		}
		// Recorded before deduplication: a document that dedupes away still
		// covers its resource, through a finding cloned onto its call site.
		instantiated.add(fm.ID, kind, base)
		resourceCount++
	}

	for _, key := range order {
		g := groups[key]
		docID := g.documentID()

		contentKey := groupContentKey(g)
		if primaryDocID, dup := seen[contentKey]; dup {
			extras[primaryDocID] = append(extras[primaryDocID], extraCallerInfo{
				callChain:    g.callChain,
				docID:        docID,
				attributions: cloneModuleAttributions(g.attributions),
			})
			continue
		}
		seen[contentKey] = docID

		resource := make(map[string]interface{})
		var data map[string]interface{}
		for i := range g.entries {
			e := &g.entries[i]
			blocks, typ := resource, e.typ
			if dataType, ok := strings.CutPrefix(e.typ, dataTypePrefix); ok {
				if data == nil {
					data = make(map[string]interface{})
				}
				blocks, typ = data, dataType
			}
			byName, ok := blocks[typ].(map[string]interface{})
			if !ok {
				byName = make(map[string]interface{})
				blocks[typ] = byName
			}
			byName[e.baseName] = e.attrs
		}

		doc := model.Document{
			"id":       docID,
			"file":     g.fm.FilePath,
			"resource": resource,
		}
		if data != nil {
			doc["data"] = data
		}
		docs = append(docs, doc)
		synthetic = append(synthetic, newInstanceFileMetadata(g.fm, docID, g.callChain, g.attributions))
	}
	return docs, synthetic, resourceCount
}

// groupContentKey identifies a document by the module call address it belongs
// to, its defining file, and the content it resolved to.
//
// The module address keeps two distinct calls in one configuration apart even
// when they resolve identically, since a rule that aggregates across documents
// must still see both; leaving out the calling root is what lets the same call
// deduplicate across roots.
func groupContentKey(g *docGroup) docContentKey {
	sortInstantiated(g.entries)

	h := newContentHasher()
	h.str(g.moduleAddress)
	h.str(g.fm.ID)
	h.u64(uint64(g.layer))
	for i := range g.entries {
		e := &g.entries[i]
		h.str(e.typ)
		h.str(e.baseName)
		h.u64(uint64(e.defLine))
		h.u64(e.attrsHash)
	}
	return h.key()
}

func sortInstantiated(entries []instantiatedResource) {
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].typ != entries[j].typ {
			return entries[i].typ < entries[j].typ
		}
		if entries[i].fullName != entries[j].fullName {
			return entries[i].fullName < entries[j].fullName
		}
		return entries[i].defLine < entries[j].defLine
	})
}

func hashAttributes(attrs map[string]interface{}) uint64 {
	b, err := json.Marshal(attrs)
	if err != nil {
		// Unmarshalable attributes must never collapse onto each other, so fall
		// back to a value that cannot match another resource's content.
		return xxhash.Sum64String(fmt.Sprintf("%v", attrs))
	}
	return xxhash.Sum64(b)
}

// contentHasher folds fields into a 128-bit key using two independent digests.
type contentHasher struct{ a, b *xxhash.Digest }

func newContentHasher() contentHasher {
	h := contentHasher{a: xxhash.New(), b: xxhash.New()}
	_, _ = h.b.WriteString("\x00datadog-iac-scanner\x00")
	return h
}

func (h contentHasher) str(s string) {
	for _, d := range [...]*xxhash.Digest{h.a, h.b} {
		_, _ = d.WriteString(s)
		_, _ = d.WriteString("\x1f")
	}
}

func (h contentHasher) u64(v uint64) {
	var buf [8]byte
	binary.LittleEndian.PutUint64(buf[:], v)
	for _, d := range [...]*xxhash.Digest{h.a, h.b} {
		_, _ = d.Write(buf[:])
	}
}

func (h contentHasher) key() docContentKey {
	return docContentKey{a: h.a.Sum64(), b: h.b.Sum64()}
}

// newInstanceFileMetadata clones fm for a synthetic doc (empty Document so Combine skips it).
func newInstanceFileMetadata(
	fm *model.FileMetadata, id, callChain string, attributions map[model.TerraformBlock]*model.ModuleAttribution,
) *model.FileMetadata {
	clone := fm.ShallowCopy()
	clone.ID = id
	clone.Document = model.Document{}
	clone.ModuleCallChain = callChain
	clone.ModuleAttributions = cloneModuleAttributions(attributions)
	if fm.LineInfoDocument != nil {
		// Already materialized: shallow-clone so later mutations on the
		// parent (e.g. deleting a suppressed "resource" key) don't alias
		// into this synthetic instance's copy.
		clone.LineInfoDocument = maps.Clone(fm.LineInfoDocument)
	}
	return clone
}

// callChainKey is repo-relative outer caller + "|" + module address (no line numbers, to keep fingerprints stable).
func callChainKey(r *tfeval.ResolvedResource, repoPath string) string {
	return moduleCallChainKey(r.CallChain, r.ModuleAddress, repoPath)
}

func moduleCallChainKey(chain []tfeval.CallSite, moduleAddress, repoPath string) string {
	if len(chain) == 0 {
		return moduleAddress
	}
	root := absPath(chain[0].CalledFrom, repoPath)
	rel := root
	if rp, err := filepath.Rel(repoPath, root); err == nil {
		rel = rp
	}
	return filepath.ToSlash(rel) + "|" + moduleAddress
}

// stripModuleCalls drops module blocks whose target dir is in calledDirs.
// Remote/registry sources stay so existing Rego call-site rules still match.
// Call sites under a root whose evaluation failed are left in place so a
// failed instantiation does not remove coverage with no synthetic replacement.
func stripModuleCalls(
	ctx context.Context,
	doc model.Document,
	filePath, repoPath string,
	calledDirs map[string]bool,
	successfulRoots map[string]bool,
	rootDirs rootIndex,
	resolver tfeval.RemoteResolver,
	fsys vfs.FS,
) {
	// Checked before ownership because most files declare no module calls at all,
	// and resolving the owning root is the more expensive of the two guards.
	modules := docAsMap(doc["module"])
	if modules == nil {
		return
	}
	fileDir := filepath.Dir(absPath(filePath, repoPath))
	if root := rootDirs.owningRoot(fileDir); root == "" || !successfulRoots[root] {
		return
	}
	for name, callRaw := range modules {
		call := docAsMap(callRaw)
		if call == nil {
			continue
		}
		source, _ := call["source"].(string)
		if source == "" {
			continue
		}
		version, _ := call["version"].(string)
		resolvedDir, _ := resolveModuleTargetDir(ctx, fsys, fileDir, repoPath, source, version, filePath, name, resolver)

		if resolvedDir != "" && calledDirs[resolvedDir] {
			delete(modules, name)
		}
	}
	if len(modules) == 0 {
		delete(doc, "module")
	}
}

// moduleFileDir returns the absolute directory containing a scanned Terraform file.
func moduleFileDir(filePath, repoPath string) string {
	return filepath.Dir(absPath(filePath, repoPath))
}

// rootIndex resolves which root module directory owns a file. Roots are already
// absolute and cleaned, so ownership is a walk up the file's parents rather than
// a scan of every root: on a repository with thousands of independent stacks the
// scan is the dominant cost of the whole instantiation pass.
type rootIndex map[string]bool

func newRootIndex(roots []string) rootIndex {
	idx := make(rootIndex, len(roots))
	for _, root := range roots {
		idx[root] = true
	}
	return idx
}

// owningRoot returns the innermost root module directory containing fileDir,
// or "" when no root does.
func (idx rootIndex) owningRoot(fileDir string) string {
	for dir := fileDir; ; {
		if idx[dir] {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return ""
		}
		dir = parent
	}
}

func discoverCalledModuleDirs(
	ctx context.Context,
	evaluator *tfeval.Evaluator,
	files []*model.FileMetadata,
	repoPath string,
	resolver tfeval.RemoteResolver,
	dir string,
) []string {
	calledDirs, ok := calledModuleDirsFromDocuments(ctx, evaluator.FS(), files, repoPath, resolver)
	if ok {
		return calledDirs
	}
	contextLogger := logger.FromContext(ctx)
	contextLogger.Debug().Str("dir", dir).Msg(
		"module resolve: falling back to directory parse for called module discovery",
	)
	return evaluator.CalledModuleDirsWithContext(ctx, dir)
}

// discoverCalledModuleClosure returns every module transitively reachable from
// dir. It is used when a call chain was not evaluated and suppression must be
// conservative, because no synthetic documents exist for anything under it.
func discoverCalledModuleClosure(
	ctx context.Context,
	evaluator *tfeval.Evaluator,
	filesByDir map[string][]*model.FileMetadata,
	repoPath string,
	resolver tfeval.RemoteResolver,
	dir string,
) []string {
	seen := map[string]bool{dir: true}
	queue := []string{dir}
	var closure []string

	for len(queue) > 0 {
		current := queue[0]
		queue = queue[1:]
		for _, called := range discoverCalledModuleDirs(
			ctx, evaluator, filesByDir[current], repoPath, resolver, current,
		) {
			if seen[called] {
				continue
			}
			seen[called] = true
			closure = append(closure, called)
			queue = append(queue, called)
		}
	}
	return closure
}

func calledModuleDirsFromDocuments(
	ctx context.Context,
	fsys vfs.FS,
	files []*model.FileMetadata,
	repoPath string,
	resolver tfeval.RemoteResolver,
) ([]string, bool) {
	calls, ok := moduleCallsFromDocuments(fsys, files, repoPath)
	if !ok {
		return nil, false
	}
	var dirs []string
	for _, c := range calls {
		fileDir := filepath.Dir(absPath(c.file, repoPath))
		if dir, ok := resolveModuleTargetDir(ctx, fsys, fileDir, repoPath, c.source, c.version, c.file, c.name, resolver); ok {
			dirs = append(dirs, dir)
		}
	}
	return dirs, true
}

type documentModuleCall struct {
	name, source, version, file string
}

// moduleCallsFromDocuments lists a folder's module calls, with override files applied in name order
// as Terraform does. ok is false when a file has no document.
func moduleCallsFromDocuments(fsys vfs.FS, files []*model.FileMetadata, repoPath string) (calls []*documentModuleCall, ok bool) {
	byName := make(map[string]*documentModuleCall)
	var overrides []*model.FileMetadata
	for _, file := range files {
		if file == nil {
			return nil, false
		}
		if len(file.Document) == 0 {
			if declaresNoModule(fsys, file, repoPath) {
				continue
			}
			return nil, false
		}
		if tfpath.IsOverrideFile(file.FilePath) {
			overrides = append(overrides, file)
			continue
		}
		for name, callRaw := range docAsMap(file.Document["module"]) {
			call := docAsMap(callRaw)
			source, _ := call["source"].(string)
			version, _ := call["version"].(string)
			c := &documentModuleCall{name: name, source: source, version: version, file: file.FilePath}
			byName[name] = c
			calls = append(calls, c)
		}
	}
	slices.SortFunc(overrides, func(a, b *model.FileMetadata) int {
		return strings.Compare(filepath.Base(a.FilePath), filepath.Base(b.FilePath))
	})
	for _, file := range overrides {
		for name, callRaw := range docAsMap(file.Document["module"]) {
			c := byName[name]
			if c == nil {
				// Terraform rejects it, but the evaluator keeps such a call.
				c = &documentModuleCall{name: name, file: file.FilePath}
				byName[name] = c
				calls = append(calls, c)
			}
			call := docAsMap(callRaw)
			if source, ok := call["source"].(string); ok {
				c.source = source
			}
			if version, ok := call["version"].(string); ok {
				c.version = version
			}
		}
	}
	return slices.DeleteFunc(calls, func(c *documentModuleCall) bool { return c.source == "" }), true
}

// declaresNoModule reports a file whose source parses and holds no module block, such as a
// comment-only file, which has no document.
func declaresNoModule(fsys vfs.FS, file *model.FileMetadata, repoPath string) bool {
	src := []byte(file.OriginalData)
	if len(src) == 0 {
		if fsys == nil {
			fsys = vfs.Default()
		}
		var err error
		if src, err = fsys.ReadFile(absPath(file.FilePath, repoPath)); err != nil {
			return false
		}
	}
	var f *hcl.File
	var diags hcl.Diagnostics
	if tfpath.IsJSONConfig(file.FilePath) {
		f, diags = hcljson.Parse(src, file.FilePath)
	} else {
		f, diags = hclsyntax.ParseConfig(src, file.FilePath, hcl.InitialPos)
	}
	if diags.HasErrors() || f == nil || f.Body == nil {
		return false
	}
	content, _, diags := f.Body.PartialContent(&hcl.BodySchema{
		Blocks: []hcl.BlockHeaderSchema{{Type: "module", LabelNames: []string{"name"}}},
	})
	return !diags.HasErrors() && len(content.Blocks) == 0
}

func resolveModuleTargetDir(
	ctx context.Context,
	fsys vfs.FS,
	callerDir, repoPath, source, version, callerFile, moduleName string,
	resolver tfeval.RemoteResolver,
) (string, bool) {
	ctx = tfmodules.WithLinkPlaceholderRoot(ctx, repoPath)
	if dir, local, err := tfmodules.LocalModuleDirWithContext(ctx, fsys, callerDir, source); local {
		return dir, err == nil
	}
	if resolver == nil {
		return "", false
	}
	dir, _, ok := resolver(source, version, callerFile, moduleName)
	return dir, ok
}

// indexTerraformFiles builds lookup maps from a flat FileMetadatas slice.
func indexTerraformFiles(ctx context.Context, files model.FileMetadatas, repoPath string) (
	byAbsPath map[string]*model.FileMetadata,
	filesByDir map[string][]*model.FileMetadata,
	dirsWithTf map[string]bool,
) {
	contextLogger := logger.FromContext(ctx)
	byAbsPath = make(map[string]*model.FileMetadata)
	filesByDir = make(map[string][]*model.FileMetadata)
	dirsWithTf = make(map[string]bool)
	for _, f := range files {
		if f == nil || !tfpath.IsConfig(f.FilePath) {
			continue
		}
		abs := absPath(f.FilePath, repoPath)
		dir := filepath.Dir(abs)
		if prev, exists := byAbsPath[abs]; exists && prev != nil && prev.ID != f.ID {
			contextLogger.Warn().Msgf(
				"duplicate terraform file path in scan input %s (file ids %s and %s); using the latter",
				abs, prev.ID, f.ID,
			)
		}
		byAbsPath[abs] = f
		filesByDir[dir] = append(filesByDir[dir], f)
		dirsWithTf[dir] = true
	}
	return
}

// docAsMap coerces v to a string-keyed map regardless of whether it is a
// model.Document (the Terraform parser's named type) or a plain map.
func docAsMap(v interface{}) map[string]interface{} {
	switch m := v.(type) {
	case model.Document:
		return map[string]interface{}(m)
	case map[string]interface{}:
		return m
	}
	return nil
}

// absPath returns a cleaned path. Relative paths are resolved against base
// (typically the scan repo root), not the process working directory.
func absPath(p, base string) string {
	if filepath.IsAbs(p) {
		return filepath.Clean(p)
	}
	return filepath.Clean(filepath.Join(base, p))
}
