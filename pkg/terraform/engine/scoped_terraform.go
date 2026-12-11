/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package tfengine

import (
	"context"
	"encoding/json"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	"github.com/DataDog/datadog-iac-scanner/pkg/detector"
	"github.com/DataDog/datadog-iac-scanner/pkg/engine"
	"github.com/DataDog/datadog-iac-scanner/pkg/logger"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	tfaddress "github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/address"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/functions"
	tfmodules "github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/modules"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/tfeval"
	"github.com/DataDog/datadog-iac-scanner/pkg/platforms"
	tffindings "github.com/DataDog/datadog-iac-scanner/pkg/terraform/findings"
	"github.com/DataDog/datadog-iac-scanner/pkg/tfpath"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
)

// discoverScopedCalledDirs returns the directories some directory of dirsWithTf
// calls as modules. filesByDir holds the configuration files of each directory.
func discoverScopedCalledDirs(
	ctx context.Context,
	evaluator *tfeval.Evaluator,
	dirsWithTf map[string]bool,
	filesByDir map[string][]*model.FileMetadata,
) map[string]bool {
	called := make(map[string]bool)
	for dir := range dirsWithTf {
		if ctx.Err() != nil {
			break
		}
		for _, target := range evaluator.CalledModuleDirs(dir) {
			called[target] = true
		}
		for _, target := range pathSourceCalledDirs(ctx, evaluator.FS(), dir, filesByDir[dir]) {
			called[target] = true
		}
		// Evict each directory's discovery parse immediately so scanning many
		// roots does not retain all ASTs in memory before the first unit emits.
		evaluator.ForgetRootParse(dir)
	}
	return called
}

// pathSourceCalledDirs returns the local directories the module blocks of
// files, configuration files of dir, call through a source that reads path.module
// or path.root. Static discovery reads a source without an evaluation context, so
// such a call goes unseen there and its module directory would be evaluated as a
// root of its own, with the module's defaults. Each source is evaluated as
// Terraform evaluates it, with dir as both the module and the root directory.
func pathSourceCalledDirs(ctx context.Context, fsys vfs.FS, dir string, files []*model.FileMetadata) []string {
	var out []string
	for _, f := range files {
		if f == nil || f.OriginalData == "" || !tfpath.IsHCLConfig(f.FilePath) {
			continue
		}
		file, diags := hclsyntax.ParseConfig([]byte(f.OriginalData), f.FilePath, hcl.InitialPos)
		if diags.HasErrors() || file == nil {
			continue
		}
		body, ok := file.Body.(*hclsyntax.Body)
		if !ok {
			continue
		}
		for _, b := range body.Blocks {
			attr := b.Body.Attributes["source"]
			if b.Type != "module" || attr == nil || !readsPathVariable(attr.Expr) {
				continue
			}
			source, ok := evalPathSource(attr.Expr, dir)
			if !ok {
				continue
			}
			if localDir, local, err := tfmodules.LocalModuleDirWithContext(ctx, fsys, dir, source); local && err == nil {
				out = append(out, localDir)
			}
		}
	}
	return out
}

func readsPathVariable(expr hclsyntax.Expression) bool {
	for _, tr := range expr.Variables() {
		if tr.RootName() == "path" {
			return true
		}
	}
	return false
}

// evalPathSource evaluates a module source that reads path.module or path.root
// with dir as the module and root directory. ok is false when the source is not
// a known string.
func evalPathSource(expr hclsyntax.Expression, dir string) (string, bool) {
	ctx := &hcl.EvalContext{Variables: functions.ContextVariables(dir, dir)}
	v, diags := expr.Value(ctx)
	if diags.HasErrors() || !v.IsWhollyKnown() || v.IsNull() || v.Type() != cty.String {
		return "", false
	}
	return v.AsString(), true
}

// unparsedConfigGap is what the configuration files of a scan that do not parse
// declare. The files are read lexically, as the parse gave no tree for them.
type unparsedConfigGap struct {
	// types holds the contract types their block headers declare: a resource
	// type as is, a data source as data.<type>, and the declarations as the
	// terraform.module/variable/output pseudo types.
	types map[string]bool
	// unknown is set when a file that does not parse declares no recognizable
	// header, so that the scan cannot tell which types it holds.
	unknown bool
}

var (
	hclHeaderPattern  = regexp.MustCompile(`(?m)^[ \t]*(resource|data|module|variable|output)[ \t]+"([^"\r\n]+)"`)
	jsonHeaderPattern = regexp.MustCompile(`"(resource|data)"\s*:\s*\{\s*"([^"]+)"\s*:`)
	jsonKindPattern   = regexp.MustCompile(`"(module|variable|output)"\s*:\s*\{`)
)

// unparsedConfigFileGap returns the gap of f when it is a configuration file
// that does not parse: the types its block headers declare, or unknown when
// none can be recovered.
func unparsedConfigFileGap(f *model.FileMetadata) (unparsedConfigGap, bool) {
	if f == nil || !tfpath.IsConfig(f.FilePath) || f.OriginalData == "" || !configFileFailsToParse(f) {
		return unparsedConfigGap{}, false
	}
	headers := headerTypes(f)
	return unparsedConfigGap{unknown: len(headers) == 0, types: headers}, true
}

func configFileFailsToParse(f *model.FileMetadata) bool {
	if tfpath.IsJSONConfig(f.FilePath) {
		return !json.Valid([]byte(f.OriginalData))
	}
	_, diags := hclsyntax.ParseConfig([]byte(f.OriginalData), f.FilePath, hcl.InitialPos)
	return diags.HasErrors()
}

// headerTypes returns the contract types the block headers of the configuration
// file f name, found in its raw bytes.
func headerTypes(f *model.FileMetadata) map[string]bool {
	out := make(map[string]bool)
	if tfpath.IsJSONConfig(f.FilePath) {
		for _, m := range jsonHeaderPattern.FindAllStringSubmatch(f.OriginalData, -1) {
			out[dataOrResourceType(m[1], m[2])] = true
		}
		for _, m := range jsonKindPattern.FindAllStringSubmatch(f.OriginalData, -1) {
			out[declarationType(m[1])] = true
		}
		return out
	}
	for _, m := range hclHeaderPattern.FindAllStringSubmatch(f.OriginalData, -1) {
		if m[1] == terraformResourceBlock || m[1] == dataRoot {
			out[dataOrResourceType(m[1], m[2])] = true
		} else {
			out[declarationType(m[1])] = true
		}
	}
	return out
}

func dataOrResourceType(kind, typ string) string {
	if kind == dataRoot {
		return tfaddress.KindData + "." + typ
	}
	return typ
}

// declarationType is the contract type of a declaration kind the header
// patterns match: module, variable or output.
func declarationType(kind string) string {
	switch kind {
	case tfaddress.KindModule:
		return tfeval.ScopedTypeModule
	case tfaddress.KindVariable:
		return tfeval.ScopedTypeVariable
	case tfaddress.KindOutput:
		return tfeval.ScopedTypeOutput
	}
	return ""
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

// streamHCLScopedUnits evaluates and emits one Terraform HCL root ScopedUnit
// at a time after legacy evaluation has released its input.document payload,
// keeping Peak RSS bounded by a single root.
func (o *Orchestrator) streamHCLScopedUnits(
	ctx context.Context,
	req *engine.PlatformEvalRequest,
	existingOccurrences map[string]map[string]*model.ResourceOccurrence,
	registerRoots bool,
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
	filesByID := indexFilesByID(req.Files)
	if len(dirsWithTf) == 0 {
		return o.streamStandaloneJSONScopedUnits(ctx, req, base, byAbsPath, filesByID, emit)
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

	staticCalledDirs := discoverScopedCalledDirs(ctx, evaluator, dirsWithTf, filesByDir)
	roots := terraformRootDirs(dirsWithTf, staticCalledDirs, externalModuleFile)
	parseGaps := &lazyParseGap{files: req.Files}

	for _, dir := range roots {
		if err := ctx.Err(); err != nil {
			return err
		}
		unit, ok := o.evaluateOneHCLScopedRoot(
			ctx, evaluator, dir, base, req.Files, byAbsPath, filesByDir, filesByID, lookup, inv, existingOccurrences[dir], registerRoots, parseGaps,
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
	return o.streamStandaloneJSONScopedUnits(ctx, req, base, byAbsPath, filesByID, emit)
}

// streamStandaloneJSONScopedUnits evaluates standalone Terraform/CDKTF `.json`
// config files (non-`.tf.json`, non-Plan JSON) classified as Terraform by the
// analyzer so CDKTF JSON fixtures evaluate through the same scoped contract.
func (o *Orchestrator) streamStandaloneJSONScopedUnits(
	ctx context.Context,
	req *engine.PlatformEvalRequest,
	repoPath string,
	byAbsPath map[string]*model.FileMetadata,
	filesByID map[string]*model.FileMetadata,
	emit func(*engine.ScopedUnit) error,
) error {
	for _, f := range req.Files {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !isStandaloneTerraformJSON(f) {
			continue
		}
		cfg, ok := tfeval.EvaluateStandaloneJSONConfig(ctx, f.FilePath, []byte(f.OriginalData))
		if !ok {
			continue
		}
		fileMap := map[string]*model.FileMetadata{absPath(f.FilePath, repoPath): f}
		unit := buildTerraformScopedUnit(
			ctx, f.FilePath, repoPath, !cfg.ScopeComplete, false, cfg.Resources, cfg.Decls,
			resolveTerraformScopedGraph(ctx, cfg.Resources, cfg.Decls),
			fileMap, filesByID, nil, newModuleAttributionCache(), nil, o.IsExternalPath,
		)
		if unit == nil {
			continue
		}
		if err := emit(unit); err != nil {
			return err
		}
	}
	_ = byAbsPath
	return nil
}

func isStandaloneTerraformJSON(f *model.FileMetadata) bool {
	if f == nil || f.Kind == model.KindTerraformPlan || f.OriginalData == "" {
		return false
	}
	lower := strings.ToLower(f.FilePath)
	if !strings.HasSuffix(lower, ".json") || strings.HasSuffix(lower, ".tf.json") || strings.HasSuffix(lower, ".tofu.json") {
		return false
	}
	if f.Kind != model.KindTerraform && f.Kind != model.KindJSON {
		return false
	}
	if f.Document != nil {
		if _, isPlan := f.Document["format_version"]; isPlan {
			return false
		}
		return hasTerraformTopLevelKey(f.Document)
	}
	// ReleaseDocumentsAfterPayload may clear f.Document before scoped evaluation
	// begins; recover top-level keys lazily from OriginalData.
	var raw map[string]json.RawMessage
	if err := json.Unmarshal([]byte(f.OriginalData), &raw); err != nil {
		return false
	}
	if _, isPlan := raw["format_version"]; isPlan {
		return false
	}
	return hasTerraformTopLevelKey(raw)
}

func hasTerraformTopLevelKey[V any](doc map[string]V) bool {
	for _, k := range [...]string{terraformResourceBlock, dataRoot, tfaddress.KindModule, tfaddress.KindVariable, tfaddress.KindOutput} {
		if _, ok := doc[k]; ok {
			return true
		}
	}
	return false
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
	registerRoot bool,
	parseGaps *lazyParseGap,
) (*engine.ScopedUnit, bool) {
	resources, _, _, err := evaluator.EvaluateModule(ctx, dir, evaluator.LoadRootVarsWithContext(ctx, dir))
	if err != nil {
		if !isContextError(err) {
			log := logger.FromContext(ctx)
			log.Warn().Err(err).Msgf("tfeval: failed to evaluate scoped root module %s", dir)
		}
		return nil, false
	}

	decls := evaluator.ResourceDeclarations(ctx, dir)
	rootDeclarationsUnique := uniqueRootDeclarations(decls)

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
	parseIncomplete, gapTypes := scopedParseCompleteness(evaluator, rootDeclarationsUnique, parseGaps, unitFilesByDir)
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

	scopedDecls := evaluator.ScopedDeclarations(ctx, resources)
	graph := resolveTerraformScopedGraph(ctx, resources, scopedDecls)
	for t := range gapTypes {
		graph.edges.Incomplete.MarkType(t)
	}
	if registerRoot {
		o.registerPlanRoot(ctx, repoPath, decls, resources, scopedDecls)
	}
	attributions := newModuleAttributionCache()
	unit := buildTerraformScopedUnit(
		ctx, dir, repoPath, parseIncomplete, !rootDeclarationsUnique, resources, scopedDecls, graph,
		byAbsPath, filesByID, lookup, attributions, occurrences, o.IsExternalPath,
	)
	if unit == nil {
		return nil, false
	}
	if !evaluator.ModulesComplete() {
		markUnreadModuleGaps(unit)
	}
	return unit, true
}

// markUnreadModuleGaps records what a module call the scanner could not read
// may hide: resources of any type (incomplete.types["*"]), and links to the
// resources the module calls' arguments reference (incomplete.targets). A module
// can only reference a resource of its caller through its arguments, so a link
// to any other resource of the unit stays decidable.
func markUnreadModuleGaps(unit *engine.ScopedUnit) {
	if unit.Incomplete.Types == nil {
		unit.Incomplete.Types = map[string]bool{}
	}
	unit.Incomplete.Types[engine.AnyType] = true
	for _, call := range unit.Resources[tfeval.ScopedTypeModule] {
		for _, edges := range []tfeval.TypedEdgeMap{call.Refs, call.InferredRefs} {
			for typ, byAttr := range edges {
				if strings.HasPrefix(typ, "terraform.") {
					continue
				}
				for _, ids := range byAttr {
					for _, id := range ids {
						if unit.Incomplete.Targets == nil {
							unit.Incomplete.Targets = map[string]bool{}
						}
						unit.Incomplete.Targets[id] = true
					}
				}
			}
		}
	}
}

// scopedParseCompleteness is what a root unit's evaluation could not read.
// A file of the unit's directories that does not parse leaves its
// declarations out: only the types it declares are incomplete (gapTypes),
// unless its headers cannot be recovered or the gap is in a directory with no
// resource of the unit. Duplicate root declarations are incomplete for the
// whole unit; unresolved module sources and failed calls are recorded by
// markUnreadModuleGaps.
func scopedParseCompleteness(
	evaluator *tfeval.Evaluator,
	rootDeclarationsUnique bool,
	parseGaps *lazyParseGap,
	unitFilesByDir map[string][]*model.FileMetadata,
) (parseIncomplete bool, gapTypes map[string]bool) {
	parseIncomplete = !rootDeclarationsUnique
	if evaluator.ParseComplete() || parseIncomplete {
		return parseIncomplete, nil
	}
	gap := parseGaps.get(unitFilesByDir)
	if gap.unknown || len(gap.types) == 0 {
		return true, nil
	}
	return false, gap.types
}

// lazyParseGap computes the gap of each configuration file that does not
// parse once, when a root first needs it: the scan reads each file again,
// which only a scan with such a file pays.
type lazyParseGap struct {
	files  model.FileMetadatas
	once   sync.Once
	byFile map[string]unparsedConfigGap
}

// get is the gap of the files of filesByDir that do not parse.
func (l *lazyParseGap) get(filesByDir map[string][]*model.FileMetadata) unparsedConfigGap {
	l.once.Do(func() {
		l.byFile = make(map[string]unparsedConfigGap)
		for _, f := range l.files {
			if gap, ok := unparsedConfigFileGap(f); ok {
				l.byFile[f.FilePath] = gap
			}
		}
	})
	out := unparsedConfigGap{types: make(map[string]bool)}
	for _, files := range filesByDir {
		for _, f := range files {
			gap, ok := l.byFile[f.FilePath]
			if !ok {
				continue
			}
			out.unknown = out.unknown || gap.unknown
			for t := range gap.types {
				out.types[t] = true
			}
		}
	}
	return out
}

// terraformScopedGraph is the edge graph of an evaluated Terraform root: the
// scoped IDs of its resources and their edges, those of its declarations
// included (tfeval.AttachScopedDeclRefs sets them on the declarations).
type terraformScopedGraph struct {
	resIDs    []string
	hasDupIDs bool
	edges     tfeval.ScopedEdgeGraph
}

func resolveTerraformScopedGraph(
	ctx context.Context,
	resources []tfeval.ResolvedResource,
	decls []tfeval.ScopedDeclaration,
) *terraformScopedGraph {
	resIDs, hasDupIDs := tfeval.AssignScopedIDs(resources)
	edges := tfeval.ResolveScopedRefsWithIDs(ctx, resIDs, hasDupIDs, resources)
	tfeval.AttachScopedDeclRefs(ctx, resIDs, resources, decls, &edges)
	return &terraformScopedGraph{resIDs: resIDs, hasDupIDs: hasDupIDs, edges: edges}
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
	decls []tfeval.ScopedDeclaration,
	scopedGraph *terraformScopedGraph,
	byAbsPath map[string]*model.FileMetadata,
	filesByID map[string]*model.FileMetadata,
	lookup moduleProvenanceLookup,
	attributions *moduleAttributionCache,
	occurrences map[*tfeval.ResolvedResource]*model.ResourceOccurrence,
	isExternal func(string) bool,
) *engine.ScopedUnit {
	rootID := scopedRootID(rootDir, repoPath)
	resIDs, graph := scopedGraph.resIDs, scopedGraph.edges
	hasDups := hasDuplicateDecls || scopedGraph.hasDupIDs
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
			Type:                 resType,
			Name:                 base,
			FileID:               fm.ID,
			ModuleCallChain:      cck,
			ModuleAttribution:    attr,
			TerraformBlock:       block,
			Occurrence:           occurrences[r],
			Locate:               newTerraformScopedLocator(fm, filesByID, block, r.Body, r.DefLine),
			RenderFix:            newTerraformScopedFixRenderer(r, fm, &data, hasDups, isExternal),
		}
		unit.Resources[resType] = append(unit.Resources[resType], res)
		unit.ByID[resID] = res
	}

	attachHCLDeclarationsToUnit(unit, decls, repoPath, byAbsPath, filesByID, lookup, attributions, isExternal)

	if len(unit.ByID) == 0 {
		return nil
	}
	return unit
}

func attachHCLDeclarationsToUnit(
	unit *engine.ScopedUnit,
	decls []tfeval.ScopedDeclaration,
	repoPath string,
	byAbsPath map[string]*model.FileMetadata,
	filesByID map[string]*model.FileMetadata,
	lookup moduleProvenanceLookup,
	attributions *moduleAttributionCache,
	isExternal func(string) bool,
) {
	for i := range decls {
		d := &decls[i]
		fm := byAbsPath[absPath(d.DefinedIn, repoPath)]
		if fm == nil {
			continue
		}
		// A declaration reads the same under every call of its module, so a
		// finding on it belongs to the declaring file. Only a declaration that
		// has no file in the repository is reported through its call chain.
		var cck string
		var attr *model.ModuleAttribution
		if d.ModuleAddress != "" && len(d.CallChain) > 0 && isExternal != nil && isExternal(fm.FilePath) {
			synth := &tfeval.ResolvedResource{
				ModuleAddress: d.ModuleAddress,
				CallChain:     d.CallChain,
				DefinedIn:     d.DefinedIn,
			}
			cck = callChainKey(synth, repoPath)
			attr = attributions.attribution(synth, repoPath, lookup)
		}
		block := model.TerraformBlock{
			Kind: d.Kind,
			Name: d.Name,
		}
		res := &engine.ScopedResource{
			ID:                d.ID,
			Attrs:             d.Attrs,
			Refs:              d.Refs,
			InferredRefs:      d.InferredRefs,
			Unknowns:          d.Unknowns,
			Type:              d.Type,
			FindingType:       d.Kind,
			Name:              d.Name,
			FileID:            fm.ID,
			ModuleCallChain:   cck,
			ModuleAttribution: attr,
			TerraformBlock:    block,
			Locate:            newTerraformScopedLocator(fm, filesByID, block, d.Body, d.DefLine),
		}
		unit.Resources[d.Type] = append(unit.Resources[d.Type], res)
		unit.ByID[d.ID] = res
	}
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
	body *hclsyntax.Body,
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
		isNativeHCL := targetFile == file && override == nil && body != nil &&
			!strings.HasSuffix(strings.ToLower(file.FilePath), ".json")
		if lines, ok := locateScopedDirect(ctx, targetFile, file, block, body, defLine, path, isNativeHCL); ok {
			return lines, targetFile, override
		}
		if lines, ok := detectTerraformScopedLine(ctx, targetFile, searchKey, d, isNativeHCL, defLine); ok {
			return lines, targetFile, override
		}
		// Never pair an override file with the base declaration's line number:
		// fall back to defLine only when the target file is the base file.
		fallbackLine := 1
		if targetFile == file && defLine >= 1 {
			fallbackLine = defLine
		}
		return buildHCLLineMatch(targetFile, fallbackLine, fallbackLine), targetFile, override
	}
}

func locateScopedDirect(
	ctx context.Context,
	targetFile, baseFile *model.FileMetadata,
	block model.TerraformBlock,
	body *hclsyntax.Body,
	defLine int,
	path []any,
	isNativeHCL bool,
) (model.VulnerabilityLines, bool) {
	if isNativeHCL {
		if astLine, exact := resolveHCLScopedLine(body, defLine, path); exact && astLine > 0 {
			return buildHCLLineMatch(targetFile, astLine, defLine), true
		}
		return model.VulnerabilityLines{}, false
	}
	if targetFile == baseFile && strings.HasSuffix(strings.ToLower(baseFile.FilePath), ".json") && block.Type != "" && len(path) > 0 {
		var jsonLine int
		_ = targetFile.UseLineInfoDocument(ctx, func(doc map[string]interface{}) error {
			jsonLine = resolvePlanLineInfoPath(doc, block.Kind, block.Type, block.Name, path)
			return nil
		})
		if jsonLine > 1 {
			return buildHCLLineMatch(targetFile, jsonLine, defLine), true
		}
	}
	return model.VulnerabilityLines{}, false
}

func detectTerraformScopedLine(
	ctx context.Context,
	targetFile *model.FileMetadata,
	searchKey string,
	d *detector.DetectLine,
	isNativeHCL bool,
	defLine int,
) (model.VulnerabilityLines, bool) {
	if d == nil || searchKey == "" {
		return model.VulnerabilityLines{}, false
	}
	var lines model.VulnerabilityLines
	_ = targetFile.UseLineInfoDocument(ctx, func(_ map[string]interface{}) error {
		lines = d.DetectLine(ctx, targetFile, searchKey)
		return nil
	})
	if lines.Line <= 0 {
		lines = d.DetectLine(ctx, targetFile.WithoutLineInfoView(), searchKey)
	}
	// Guard against text-based line detection matching an earlier block
	// with the same type/name (e.g. a `data` block above a `resource`).
	if lines.Line > 0 && (!isNativeHCL || defLine <= 0 || lines.Line >= defLine) {
		return lines, true
	}
	return model.VulnerabilityLines{}, false
}

func buildHCLLineMatch(file *model.FileMetadata, lineNr, blockLine int) model.VulnerabilityLines {
	if blockLine <= 0 {
		blockLine = lineNr
	}
	loc := model.ResourceLocation{
		Start: model.ResourceLine{Line: lineNr, Col: 1},
		End:   model.ResourceLine{Line: lineNr, Col: 1},
	}
	blkLoc := model.ResourceLocation{
		Start: model.ResourceLine{Line: blockLine, Col: 1},
		End:   model.ResourceLine{Line: blockLine, Col: 1},
	}
	fileLines := file.Lines()
	var vulnLines *[]model.CodeLine
	if lineNr > 0 && lineNr <= len(fileLines) {
		vulnLines = detector.GetAdjacentVulnLines(lineNr-1, 3, fileLines)
	}
	return model.VulnerabilityLines{
		Line:                   lineNr,
		VulnLines:              vulnLines,
		ResolvedFile:           file.FilePath,
		BlockLocation:          blkLoc,
		VulnerablilityLocation: loc,
	}
}

// resolveHCLScopedLine walks path directly against the parsed HCL resource AST.
// Returns (line, true) when path terminates cleanly at the resource header, a
// nested HCL block, an existing HCL attribute, or an absent leaf inside an
// existing block (anchoring at the enclosing block rather than letting string
// search accidentally match a sibling prefix like transit_encryption_port).
// Returns (bestLine, false) when path descends inside an attribute value (e.g.
// heredoc JSON Statement[0], map member tags.Owner, or object-list attribute)
// so DetectLine can locate the exact inner line.
func resolveHCLScopedLine(body *hclsyntax.Body, defLine int, path []any) (int, bool) {
	if body == nil {
		return defLine, false
	}
	bestLine := defLine
	if len(path) == 0 {
		return bestLine, bestLine > 0
	}
	cur := body
	i := 0
	for i < len(path) {
		key, ok := path[i].(string)
		if !ok || key == "" {
			return bestLine, false
		}
		if attr, hasAttr := cur.Attributes[key]; hasAttr && attr != nil {
			if attr.NameRange.Start.Line > 0 {
				bestLine = attr.NameRange.Start.Line
			}
			if i == len(path)-1 {
				return bestLine, bestLine > 0
			}
			return resolveHCLExprLine(attr.Expr, bestLine, path[i+1:])
		}
		if hasDynamicBlockFamily(cur, key) {
			return bestLine, false
		}
		blockIdx, nextI := consumeHCLPathIndex(path, i+1)
		i = nextI
		nextBody, blkLine, found := findHCLChildBlock(cur, key, blockIdx)
		if !found {
			return bestLine, bestLine > 0
		}
		if blkLine > 0 {
			bestLine = blkLine
		}
		if nextBody == nil {
			return bestLine, bestLine > 0
		}
		cur = nextBody
	}
	return bestLine, bestLine > 0
}

func consumeHCLPathIndex(path []any, i int) (blockIdx, nextI int) {
	if i < len(path) {
		if idx, hasIdx := hclPathIntIndex(path[i]); hasIdx {
			return idx, i + 1
		}
	}
	return 0, i
}

func findHCLChildBlock(body *hclsyntax.Body, key string, blockIdx int) (childBody *hclsyntax.Body, line int, found bool) {
	var matching []*hclsyntax.Block
	for _, b := range body.Blocks {
		if b.Type == key {
			matching = append(matching, b)
		}
	}
	if len(matching) > 0 && blockIdx >= 0 && blockIdx < len(matching) {
		blk := matching[blockIdx]
		return blk.Body, blk.DefRange().Start.Line, true
	}
	return nil, 0, false
}

// resolveHCLExprLine walks literal HCL tuple/object attribute expressions
// (`TupleConsExpr`, `ObjectConsExpr`) using the same singleton-index `0`
// semantics as `data.datadog.scoped._walk_mixed`. Returns (bestLine, false)
// when an expression is not a literal tuple/object (e.g. heredoc JSON,
// dynamic object key, or function call) so DetectLine can inspect the value.
func resolveHCLExprLine(expr hclsyntax.Expression, bestLine int, rest []any) (int, bool) {
	cur := expr
	for _, seg := range rest {
		next, line, cont, exact := stepHCLExprLine(cur, bestLine, seg)
		bestLine = line
		if !cont {
			return bestLine, exact
		}
		cur = next
	}
	return bestLine, bestLine > 0
}

func stepHCLExprLine(expr hclsyntax.Expression, bestLine int, seg any) (next hclsyntax.Expression, line int, cont, exact bool) {
	if expr == nil {
		return nil, bestLine, false, false
	}
	switch e := unwrapParens(expr).(type) {
	case *hclsyntax.TupleConsExpr:
		idx, ok := hclPathIntIndex(seg)
		if !ok {
			return nil, bestLine, false, false
		}
		if idx < 0 || idx >= len(e.Exprs) {
			return nil, bestLine, false, bestLine > 0
		}
		child := e.Exprs[idx]
		if l := child.Range().Start.Line; l > 0 {
			bestLine = l
		}
		return child, bestLine, true, false
	case *hclsyntax.ObjectConsExpr:
		if idx, ok := hclPathIntIndex(seg); ok {
			if idx == 0 {
				return e, bestLine, true, false
			}
			return nil, bestLine, false, bestLine > 0
		}
		key, ok := seg.(string)
		if !ok || key == "" {
			return nil, bestLine, false, false
		}
		item, found, ambiguous := findHCLObjectConsItem(e, key)
		if ambiguous {
			return nil, bestLine, false, false
		}
		if !found {
			return nil, bestLine, false, bestLine > 0
		}
		if l := item.KeyExpr.Range().Start.Line; l > 0 {
			bestLine = l
		}
		return item.ValueExpr, bestLine, true, false
	default:
		return nil, bestLine, false, false
	}
}

// findHCLObjectConsItem scans obj.Items in reverse so duplicate keys resolve
// to the last (surviving) HCL entry. If an unresolvable dynamic key appears at
// or after a match (or anywhere when no static key matches), ambiguous is true
// so the caller falls back to DetectLine.
func findHCLObjectConsItem(obj *hclsyntax.ObjectConsExpr, key string) (item hclsyntax.ObjectConsItem, found, ambiguous bool) {
	hasLaterDynamic := false
	for i := len(obj.Items) - 1; i >= 0; i-- {
		it := obj.Items[i]
		name, isLit := literalObjectKey(it.KeyExpr)
		if !isLit {
			hasLaterDynamic = true
			continue
		}
		if name == key {
			if hasLaterDynamic {
				return hclsyntax.ObjectConsItem{}, false, true
			}
			return it, true, false
		}
	}
	return hclsyntax.ObjectConsItem{}, false, hasLaterDynamic
}

func hclPathIntIndex(raw any) (int, bool) {
	switch v := raw.(type) {
	case int:
		return v, true
	case int64:
		return int(v), true
	case float64:
		if v == float64(int(v)) {
			return int(v), true
		}
	case json.Number:
		if n, err := v.Int64(); err == nil {
			return int(n), true
		}
	}
	return 0, false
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
