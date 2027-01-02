/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

// Package tfeval evaluates local Terraform modules: bind inputs, resolve locals,
// recurse into nested modules, emit resource and data instances with concrete cty
// values where possible. Anything still unresolvable (e.g. computed attributes or
// data source results localdata does not compute) stays cty.UnknownVal.
package tfeval

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"iter"
	"maps"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/DataDog/datadog-iac-scanner/internal/pathutil"
	"github.com/DataDog/datadog-iac-scanner/pkg/ctyutil"
	"github.com/DataDog/datadog-iac-scanner/pkg/logger"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform"
	tfaddress "github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/address"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/dynamicblock"
	tffunctions "github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/functions"
	tfmodules "github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/modules"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/modules/resolver"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/partial"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
	"github.com/zclconf/go-cty/cty/convert"
	"github.com/zclconf/go-cty/cty/function"
	"github.com/zclconf/go-cty/cty/gocty"
)

// ErrModuleNotEvaluated reports that a module was skipped rather than evaluated,
// so callers must leave it to be scanned as written instead of treating it as a
// module that resolved to nothing.
var ErrModuleNotEvaluated = errors.New("tfeval: module not evaluated")

// ResolvedResource is a resource block after evaluation with attributes
// resolved to concrete cty values where possible, unknown otherwise.
type ResolvedResource struct {
	Type string
	Name string
	// InstanceKey is the raw count/for_each key for canonical address APIs.
	// Nil means unexpanded; unknown means the concrete key is unresolved.
	InstanceKey cty.Value
	Attributes  map[string]cty.Value
	// Body is the resource's HCL body, used to recover the reference text of
	// attributes evaluation could not resolve. It is not consulted during
	// evaluation, so recovered references never feed back into resolved values.
	Body *hclsyntax.Body
	// DeclarationBody is the written body when overrides changed Body.
	DeclarationBody *hclsyntax.Body
	// Scope is the module declaring the resource as it was evaluated.
	Scope *ModuleScope
	// Iteration holds the each or count value of an expanded instance, nil
	// for a block without count or for_each.
	Iteration map[string]cty.Value

	// Source location and module address for finding attribution.
	DefinedIn     string
	DefLine       int
	DefEndLine    int
	DefColumn     int
	DefEndColumn  int
	ModuleAddress string     // "" for root module resources
	CallChain     []CallSite // Read-only; prefixes may be shared.
	chain         *callChain
	// DynamicCounts is how many blocks each dynamic block of Body generated for
	// this instance, so generated blocks can be mapped back to their sources.
	DynamicCounts DynamicCounts
	documentScope *documentScope

	// Data marks an instance of a data block rather than a resource.
	Data bool
	// Decoded is the instance as the evaluator's ResourceDecoder decoded it,
	// nil when the evaluator has none.
	Decoded any
	// Invalid means Terraform refuses the block's count or for_each, so this
	// one instance, with an unknown key, stands for none it would plan: the
	// expression does not evaluate, or its value is not one Terraform expands.
	Invalid bool
	// OverBudget means the block's instances are past the instance limit, so
	// this one instance, with an unknown key, stands for all of them (see
	// SetMaxInstances).
	OverBudget bool
}

// ResourceDecoder decodes one instance of a resource or data block in the
// context the evaluator evaluates its body in: each and count bound, and the
// module's variables, locals and references set.
type ResourceDecoder func(block *hclsyntax.Block, ctx *hcl.EvalContext) any

// CallSite records one hop in a module call chain.
type CallSite struct {
	ModuleName string
	// InstanceKey preserves the raw key for canonical address formatting. Nil
	// means the call is unexpanded; an unknown value means its key is unresolved.
	InstanceKey     cty.Value
	Source          string
	Version         string
	CalledFrom      string
	CalledLine      int
	CalledEndLine   int
	CalledColumn    int
	CalledEndColumn int
	// Body is the module block's body, used to trace a resource attribute back
	// to the call argument that sets it. Read-only after evaluation.
	Body *hclsyntax.Body
	// Caller is the module declaring the call as it was evaluated.
	Caller *ModuleScope
	// Invalid means Terraform refuses the call's count or for_each, as
	// ResolvedResource.Invalid.
	Invalid bool
	// OverBudget means the call's instances are past the instance limit, as
	// ResolvedResource.OverBudget.
	OverBudget bool
}

// ModuleScope is a module's local value expressions with the var and local
// values its blocks were evaluated with, so a value can be traced back to the
// module inputs it reads after evaluation. Read-only after evaluation, except
// for the concurrency-safe partial-document and presentation memos.
type ModuleScope struct {
	Locals map[string]hclsyntax.Expression
	// Bodies are the module's parsed files, from which the resource and data
	// blocks a value references can be read.
	Bodies []*hclsyntax.Body
	Var    cty.Value
	Local  cty.Value

	// evalCtx is the context the module's blocks were evaluated in, final once
	// evaluation completes, and sources the module's files by filename. They
	// let a value evaluation could not resolve be rendered as its parts.
	evalCtx    *hcl.EvalContext
	fsys       vfs.FS
	sources    map[string][]byte
	fileInputs *fileInputs
	// dataSources retains only the source/instance metadata
	// needed to render partial documents after authoritative evaluation finishes.
	renderedData *sync.Map
	dataSources  map[documentDataKey]documentDataSource

	// presentation is derived from the final evaluation context and static
	// resource declarations, and shared by every rendered resource in the scope.
	presentationOnce sync.Once
	presentation     *documentPresentation

	// localGraph is the graph of the module directory's locals, which gives
	// the order they resolve in and which of the roots that change during
	// evaluation (the module's resources, its module outputs, its data) each
	// reads; localCache holds the values the last resolution returned. A
	// re-resolution re-evaluates only the locals reading a root that changed,
	// and reuses the rest verbatim.
	localGraph *localGraph
	localCache map[string]cty.Value
	static     *dirStatic
}

// ModuleInstance is one evaluated call of a module directory, whether or not
// the module declares resources.
type ModuleInstance struct {
	Dir           string
	ModuleAddress string
	CallChain     []CallSite // Read-only; prefixes may be shared.
	chain         *callChain
}

// Evaluator evaluates local Terraform modules.
type Evaluator struct {
	funcs map[string]function.Function
	// cycleWarned holds the directories already warned about for a reference
	// cycle among their locals or data blocks.
	cycleWarned sync.Map
	// fsys serves the evaluator's directory reads (module and tfvars files).
	// Defaults to the real disk; content-push scans inject an in-memory FS.
	fsys vfs.FS
	// Root inputs from the scan's explicitly selected variable definitions file.
	explicitRootVars map[string]cty.Value
	// cache memoizes completed module evaluations keyed by (dir, packageRoot,
	// input digest). A single Evaluator is used for an entire scan, so entries
	// with the same key represent the same module reached with the same resolved
	// inputs, whatever path led there.
	cache   map[evalCacheKey]*evalCacheEntry
	keyMemo keyMemo
	// contexts shares the read-only functions and path values of a directory
	// within a root. Scopes retain these after evaluation for attribution and
	// rendering; rebuilding the functions for each instance pins all their
	// filesystem closures once per call, even when every value is unique.
	contexts map[moduleContextKey]moduleContext
	// localMemo shares locals and invariant resource attributes across module
	// evaluations reading the same values; localReads records their dependencies.
	// Both follow the evaluation cache's lifetime.
	localMemo  map[localMemoKey]cty.Value
	localReads map[hclsyntax.Expression]localReads
	// static holds what the parsed expressions read. It follows the
	// evaluation cache's lifetime and is each fork's own: shared, it would
	// hold every expression of every root until the scan ends.
	static *staticReads
	// When set, non-local module sources resolve here and recurse with caller inputs.
	remoteResolver RemoteResolver

	// evaluation exists only while one recursive root evaluation is running.
	// Its partial cache and speculative effects are never retained across roots.
	evaluation *evaluationRun

	// dataBlockEvals counts the data block expansions that actually ran, so
	// tests can check what the eval cache saves.
	dataBlockEvals int

	// notEvaluatedDirs holds every module directory this evaluator declined to
	// evaluate for an active-path cycle. It accumulates for the whole scan
	// because suppression is decided per directory over all call sites at once:
	// one skipped instance means the directory is only partially resolved, so
	// its body must stay in the scan even though other instances did resolve.
	notEvaluatedDirs map[string]bool

	// instances holds the module calls the running EvaluateModule evaluated.
	// They are only collected when trackInstances is set.
	instances         []ModuleInstance
	instanceWatermark int
	trackInstances    bool

	// moduleViews, when set, picks the filesystem a module call reads its directory through.
	moduleViews ModuleViews

	// parseMu guards dirCache, which evaluators forked from one another share.
	parseMu  *sync.Mutex
	dirCache map[string]dirParse
	// parsing holds, under parseMu, a channel for each directory a fork is
	// parsing, closed once it is in dirCache: forks that need it meanwhile
	// wait for that parse rather than parse it too.
	parsing map[string]chan struct{}
	// used, for an evaluator of ForkRoot, holds the keys of the directories
	// its evaluations parsed or read from the shared cache, which
	// UnparsedFiles and RedeclaresVariable read alone.
	used map[string]bool
	// pins counts, under parseMu, the evaluators of ForkRoot and their forks
	// that use the parse of each key, which ForgetParsedDirs keeps.
	pins map[string]int
	// funcFS serves the Terraform filesystem functions of every module this
	// evaluator reaches, so paths confined once stay resolved for the scan.
	funcFS *tffunctions.ScanFS
	// viewFuncFS holds the same for module views, by vfs.ViewID; forks share it.
	viewFuncFS map[string]*tffunctions.ScanFS

	// mergeAllow, when set, limits OpenTofu twin-shadowing to inventory paths.
	mergeAllow map[string]struct{}

	// decoder, when set, decodes each resource and data instance into
	// ResolvedResource.Decoded. The evaluation reads only whether it is set:
	// it then marks the sensitive variables and counts the unresolved calls.
	decoder ResourceDecoder
	// speculative counts the evaluations running whose instances are not
	// kept: the evaluation of the resources module calls read before they
	// run (preinjectResourceRefs), which keeps the values references read.
	// They decode nothing, and an evaluation with a decoder caches none of
	// what they evaluate, whose instances are not decoded. The sibling
	// pre-pass decodes what it evaluates, which the main pass reuses
	// (reuseCachedEvaluation).
	speculative int
	// maxInstances, when positive, is the most instances an evaluation
	// expands (see SetMaxInstances); expanded counts them, and overLimit is
	// the error of the first expansion past the limit.
	maxInstances int
	expanded     int
	overLimit    error
	// unresolvedCalls counts the module calls with instances whose source
	// resolved to no directory, or to one that does not exist (see
	// UnresolvedCalls).
	unresolvedCalls int
	// tracer, when set, gives the values references read (see SetTracer).
	tracer Tracer

	// skipRootResources avoids evaluating root-level resources and outputs when
	// the caller only consumes child-module resources (non-inventory scans).
	skipRootResources bool
	// rootResourceFilter, when set, restricts root-level block evaluation to
	// resource/data types matching the filter and their transitive dependencies.
	rootResourceFilter func(string) bool
	rootModuleCalls    []ResolvedModuleCall
	// rootFileProviders holds per-file evaluated root provider blocks (without
	// cross-file override merging) for legacy document projection so each file
	// retains both evaluated attributes and written-file attribution.
	rootFileProviders []*ProviderConfig
}

// SetRootResourceFilter limits root-level resource and data block evaluation
// to blocks matching fn and their transitive dependencies. Changing the filter
// invalidates cached root evaluations so subsequent calls do not reuse stale
// filtered results.
func (e *Evaluator) SetRootResourceFilter(fn func(string) bool) {
	e.rootResourceFilter = fn
	e.ReleaseEvalCache()
}

// RootFileProviders returns the per-file evaluated provider blocks of the most
// recent EvaluateModule call's root directory (without cross-file override
// merging) so each source file keeps evaluated values and its own provenance.
func (e *Evaluator) RootFileProviders() []*ProviderConfig {
	return e.rootFileProviders
}

// ModuleViews returns the filesystem to read moduleDir through (parse and file
// functions) for the module call callAddr of the root rootDir, or nil for the
// evaluator's own. The answer must depend only on rootDir and moduleDir, and
// views with the same vfs.ViewID must show the same files.
type ModuleViews func(rootDir, callAddr, moduleDir string) vfs.FS

// dirParse is a parsed module directory: its files, the blocks evaluation
// reads, and the graph of its locals and data blocks.
type dirParse struct {
	bodies        []*hclsyntax.Body
	sources       map[string][]byte
	overrides     []BlockOverride
	declarations  map[*hclsyntax.Body]*hclsyntax.Body
	varDecls      map[string]variableDecl
	localExprs    map[string]hclsyntax.Expression
	modules       []*hclsyntax.Block
	resources     []*hclsyntax.Block
	outputs       map[string]hclsyntax.Expression
	resourceTypes map[string]struct{}
	locals        *localGraph
	static        *dirStatic
	err           error
	// configOverrides are the module, variable and output overrides, merged
	// into bodies like the resource and data ones in overrides.
	configOverrides []BlockOverride
	// unparsed are the configuration files of the directory that could not
	// be read or parsed, and so are not in bodies.
	unparsed []string
	// tracer is the tracer whose operations bodies hold (trace), and
	// parsedOps the operation hclsyntax parses of each operation a tracer
	// gave them.
	tracer    Tracer
	parsedOps map[*hclsyntax.Operation]*hclsyntax.Operation
	// traced are the operators and conditionals of bodies, in the order the
	// first trace that walked bodies found them, nil before it.
	traced []hclsyntax.Node
}

func New() *Evaluator {
	return NewWithFS(vfs.DiskFS{})
}

// FS returns the filesystem the evaluator reads module and tfvars files through.
func (e *Evaluator) FS() vfs.FS {
	return e.fsys
}

// NewWithFS builds an Evaluator that reads module and tfvars files through
// fsys. A nil fsys falls back to the real disk.
func NewWithFS(fsys vfs.FS) *Evaluator {
	if fsys == nil {
		fsys = vfs.Default()
	}
	return &Evaluator{
		funcs:            tffunctions.TerraformFuncs,
		cache:            make(map[evalCacheKey]*evalCacheEntry),
		parseMu:          &sync.Mutex{},
		dirCache:         make(map[string]dirParse),
		parsing:          make(map[string]chan struct{}),
		pins:             make(map[string]int),
		funcFS:           tffunctions.NewScanFS(fsys),
		viewFuncFS:       make(map[string]*tffunctions.ScanFS),
		notEvaluatedDirs: make(map[string]bool),
		fsys:             fsys,
		static:           newStaticReads(),
	}
}

// skipEvaluation records dir as not evaluated and returns ErrModuleNotEvaluated.
func (e *Evaluator) skipEvaluation(dir string) error {
	e.evaluation.recordStop(filepath.Clean(dir), e.notEvaluatedDirs)
	return ErrModuleNotEvaluated
}

// NotEvaluatedDirs returns the module directories that were skipped rather than
// evaluated. Callers must keep the content of these directories in the scan: a
// directory can have both resolved and skipped call sites, and the skipped ones
// have no synthetic document standing in for them.
func (e *Evaluator) NotEvaluatedDirs() []string {
	dirs := make([]string, 0, len(e.notEvaluatedDirs))
	for dir := range e.notEvaluatedDirs {
		dirs = append(dirs, dir)
	}
	return dirs
}

func (e *Evaluator) parseDirForChain(ctx context.Context, dir, packageRoot, addr string, fsys vfs.FS) dirParse {
	if addr == "" && e.skipRootResources {
		key := filepath.Clean(dir) + "\x00" + filepath.Clean(packageRoot)
		if cached, ok := e.cachedDir(key); ok {
			return cached
		}
		return e.parseRootDirForModules(ctx, dir, packageRoot)
	}
	return e.parseDirIn(ctx, dir, packageRoot, fsys)
}

// parseDir returns the parsed module directory, shared by all evaluator forks.
func (e *Evaluator) parseDir(ctx context.Context, dir, packageRoot string) dirParse {
	return e.parseDirIn(ctx, dir, packageRoot, e.fsys)
}

// dirKey keys a parsed directory by the view it is read through.
func dirKey(dir, packageRoot string, fsys vfs.FS) string {
	key := filepath.Clean(dir) + "\x00" + filepath.Clean(packageRoot)
	if view := vfs.ViewID(fsys); view != "" {
		key += "\x00" + view
	}
	return key
}

func (e *Evaluator) parseDirIn(ctx context.Context, dir, packageRoot string, fsys vfs.FS) dirParse {
	key := dirKey(dir, packageRoot, fsys)

	if e.used != nil && !e.used[key] {
		e.used[key] = true
		e.parseMu.Lock()
		e.pins[key]++
		e.parseMu.Unlock()
	}
	if dp, ok := e.cachedDir(key); ok {
		return dp
	}
	if done := e.startParse(key); done != nil {
		defer done()
	} else if dp, ok := e.cachedDir(key); ok {
		return dp
	}

	bodies, sources, unparsed, err := parseDir(ctx, dir, packageRoot, e.mergeAllow, fsys, nil)
	dp := dirParse{bodies: bodies, sources: sources, unparsed: unparsed, err: err}
	if err == nil {
		dp.bodies, dp.overrides, dp.configOverrides = resolveOverrides(ctx, bodies, sources)
		if len(dp.overrides) > 0 {
			dp.declarations = make(map[*hclsyntax.Body]*hclsyntax.Body, len(dp.overrides))
			for _, override := range dp.overrides {
				dp.declarations[override.Effective.Body] = override.Declaration.Body
			}
		}
		bodies = dp.bodies
		dp.trace(e.tracer)
		dp.varDecls, dp.localExprs, dp.modules, dp.resources, dp.outputs = collectBlocks(bodies)
		dp.resourceTypes = declaredResourceTypes(dp.resources)
		dp.locals = newLocalGraph(dp.localExprs, dp.resourceTypes, collectDataBlocks(bodies))
		dp.static = newDirStatic(&dp)
	}

	e.parseMu.Lock()
	e.dirCache[key] = dp
	e.parseMu.Unlock()
	return dp
}

// startParse registers that e parses the directory of key and returns what
// ends it, or waits for the fork that parses it and returns nil.
func (e *Evaluator) startParse(key string) (done func()) {
	e.parseMu.Lock()
	if e.parsing == nil {
		e.parsing = make(map[string]chan struct{})
	}
	if wait, ok := e.parsing[key]; ok {
		e.parseMu.Unlock()
		<-wait
		return nil
	}
	ch := make(chan struct{})
	e.parsing[key] = ch
	e.parseMu.Unlock()
	return func() {
		e.parseMu.Lock()
		delete(e.parsing, key)
		e.parseMu.Unlock()
		close(ch)
	}
}

// cachedDir returns the parsed directory of key, if any, with the operations
// of e's tracer, or none: a fork given another tracer reads the files e
// parsed, which it must not evaluate concurrently with e or another fork.
func (e *Evaluator) cachedDir(key string) (dirParse, bool) {
	e.parseMu.Lock()
	defer e.parseMu.Unlock()
	dp, ok := e.dirCache[key]
	if ok && dp.err == nil && !sameSyntax(dp.tracer, e.tracer) {
		dp.trace(e.tracer)
		e.dirCache[key] = dp
	}
	return dp, ok
}

// SyntaxKeyer is a tracer whose operations and unchosen branches are those of
// any tracer of the same non-empty key, whatever else it gives: the
// evaluators of such tracers share the syntax they trace, which a tracer
// otherwise rewrites for itself alone (see dirParse.trace).
type SyntaxKeyer interface {
	SyntaxKey() string
}

// sameSyntax reports whether the syntax a traced holds is the syntax t
// would trace.
func sameSyntax(traced, t Tracer) bool {
	if traced == t {
		return true
	}
	a, ok := traced.(SyntaxKeyer)
	b, ok2 := t.(SyntaxKeyer)
	return ok && ok2 && a.SyntaxKey() != "" && a.SyntaxKey() == b.SyntaxKey()
}

// ForkRoot is Fork for the evaluation of one root module among those of a
// scan, which share e's parse cache: the roots that call a module parse it
// once. Their tracers, which a fork sets, must share their syntax
// (SyntaxKeyer) for them to run concurrently, and UnparsedFiles and
// RedeclaresVariable read the directories the fork reached alone, as do
// those of its own forks.
func (e *Evaluator) ForkRoot() *Evaluator {
	f := e.Fork()
	f.used = map[string]bool{}
	return f
}

// ForgetParsedRoot drops from the cache e shares the parses of dir, the root
// e, an evaluator of ForkRoot, evaluated, through any view: other roots
// rarely call a root, and one that does parses it again. Call it once the
// evaluations of the root that read its files are done.
func (e *Evaluator) ForgetParsedRoot(dir string) {
	abs, err := e.fsys.Abs(dir)
	if err != nil {
		abs = dir
	}
	prefix := filepath.Clean(abs) + "\x00"
	e.parseMu.Lock()
	defer e.parseMu.Unlock()
	for key := range e.used {
		if strings.HasPrefix(key, prefix) {
			delete(e.dirCache, key)
		}
	}
}

// Unpin releases the parses e, an evaluator of ForkRoot or a fork of one,
// used: ForgetParsedDirs may drop them once no other evaluator uses them.
// Call it once, when e's evaluations and what reads its parses are done.
func (e *Evaluator) Unpin() {
	e.parseMu.Lock()
	defer e.parseMu.Unlock()
	for key := range e.used {
		e.pins[key]--
		if e.pins[key] <= 0 {
			delete(e.pins, key)
		}
	}
}

// ForgetParsedDirs drops from the cache e shares the parses of dirs, through
// any view, but those an evaluator still uses (Unpin): call it for the
// directories no remaining root reaches. One reached again is parsed again.
func (e *Evaluator) ForgetParsedDirs(dirs map[string]bool) {
	e.parseMu.Lock()
	defer e.parseMu.Unlock()
	for key := range e.dirCache {
		dir, _, _ := strings.Cut(key, "\x00")
		if dirs[dir] && e.pins[key] == 0 {
			delete(e.dirCache, key)
		}
	}
}

// Fork returns an evaluator that can evaluate other roots concurrently with e.
// It shares e's settings and its parse and path caches; its evaluation cache
// and skipped directories are its own.
func (e *Evaluator) Fork() *Evaluator {
	// A fork of a root's evaluator reads the directories it reaches alone, as
	// the root's evaluator does.
	var used map[string]bool
	if e.used != nil {
		used = map[string]bool{}
	}
	return &Evaluator{
		funcs:              e.funcs,
		fsys:               e.fsys,
		moduleViews:        e.moduleViews,
		explicitRootVars:   e.explicitRootVars,
		cache:              make(map[evalCacheKey]*evalCacheEntry),
		remoteResolver:     e.remoteResolver,
		notEvaluatedDirs:   make(map[string]bool),
		parseMu:            e.parseMu,
		dirCache:           e.dirCache,
		parsing:            e.parsing,
		pins:               e.pins,
		used:               used,
		static:             newStaticReads(),
		funcFS:             e.funcFS,
		viewFuncFS:         e.viewFuncFS,
		mergeAllow:         e.mergeAllow,
		trackInstances:     e.trackInstances,
		skipRootResources:  e.skipRootResources,
		rootResourceFilter: e.rootResourceFilter,
		decoder:            e.decoder,
		maxInstances:       e.maxInstances,
		tracer:             e.tracer,
	}
}

// SetExplicitRootVars supplies the scan's highest-precedence inputs for roots.
// A non-nil map disables per-file selections even when it is empty. The map
// is read-only and shared by evaluator forks.
func (e *Evaluator) SetExplicitRootVars(inputs map[string]cty.Value) {
	// The input digest distinguishes different values. An explicit empty file
	// can keep the same values but change whether file directives apply.
	if (e.explicitRootVars == nil) != (inputs == nil) && len(e.cache) != 0 {
		e.ReleaseEvalCache()
	}
	e.explicitRootVars = inputs
}

// SetSkipRootResources skips evaluating root-level resources and outputs when
// the root has no effective overrides. Resources referenced by module calls,
// locals, or data blocks are still pre-injected before child evaluation.
func (e *Evaluator) SetSkipRootResources(skip bool) { e.skipRootResources = skip }

// UnparsedFiles returns the configuration files that the evaluations of e and
// of its forks skipped, since they could not be read or parsed, sorted. It
// reads the parse cache, so it is empty after ReleaseCaches.
func (e *Evaluator) UnparsedFiles() []string {
	e.parseMu.Lock()
	defer e.parseMu.Unlock()
	var files []string
	for key := range e.parsedKeys() {
		files = append(files, e.dirCache[key].unparsed...)
	}
	sort.Strings(files)
	return slices.Compact(files)
}

// parsedKeys yields the keys of the directories of e's parse cache that e's
// evaluations reached: those it used, for a fork of ForkRoot, whose cache
// holds those of every root of a scan, and all of them otherwise. The caller
// holds parseMu.
func (e *Evaluator) parsedKeys() iter.Seq[string] {
	return func(yield func(string) bool) {
		if e.used == nil {
			for key := range e.dirCache {
				if !yield(key) {
					return
				}
			}
			return
		}
		for key := range e.used {
			if _, ok := e.dirCache[key]; ok && !yield(key) {
				return
			}
		}
	}
}

// countUnresolved counts a module call whose evaluation failed with err, or
// whose source resolved to no directory (err nil), as unresolved, when e has
// a decoder, unless the module was skipped, which NotEvaluatedDirs records,
// or the evaluation was canceled.
func (e *Evaluator) countUnresolved(ctx context.Context, err error) {
	if e.decoder != nil && !errors.Is(err, ErrModuleNotEvaluated) && ctx.Err() == nil {
		e.unresolvedCalls++
	}
}

// UnresolvedCalls is the number of module calls the evaluations of e, with a
// decoder, dropped since their source resolved to no directory it could read:
// a remote module the resolver has no copy of, or a local directory that is
// missing, unreadable or a symbolic link loop. A call whose count or for_each
// is known to give no instance is not one.
func (e *Evaluator) UnresolvedCalls() int { return e.unresolvedCalls }

// RedeclaresVariable reports whether a configuration file, of the evaluations
// of e and of its forks, declares a variable a file of its directory read
// before it already declares, which Terraform refuses. The override files are
// merged into the bodies it reads, so an override file is not one. It reads
// the parse cache, so it is false after ReleaseCaches.
func (e *Evaluator) RedeclaresVariable() bool {
	e.parseMu.Lock()
	defer e.parseMu.Unlock()
	for key := range e.parsedKeys() {
		seen := map[string]bool{}
		for _, body := range e.dirCache[key].bodies {
			for _, block := range body.Blocks {
				if block.Type != blockTypeVariable || len(block.Labels) != 1 {
					continue
				}
				if seen[block.Labels[0]] {
					return true
				}
				seen[block.Labels[0]] = true
			}
		}
	}
	return false
}

// SensitiveMark is the mark of a value read from a variable declared
// sensitive, as Terraform marks it. An evaluator with a decoder marks the value
// of each root and module variable declared sensitive with it, which cty
// carries into every value computed from it.
const SensitiveMark = "sensitive"

// SetMaxInstances bounds the instances of resource, data and module blocks an
// evaluation expands to n, over all the instances of the modules that declare
// them, a block whose count or for_each is unknown being one. The check comes
// before the instances are built, so a hostile count costs nothing; below the
// limit, every instance is evaluated. A block or module call whose instances
// are more than the limit has left is one instance with an unknown key,
// marked OverBudget, which counts one. Once not even one fits, the evaluation
// fails with a *resolver.BudgetExceededError. An instance evaluated again, by
// a data block read again or a pre-pass, counts once. n <= 0, the default,
// sets no limit. Forks inherit it. The evaluation cache is not reused under a
// limit, since a reused evaluation would not count its instances.
func (e *Evaluator) SetMaxInstances(n int) { e.maxInstances = n }

// admission is what the instance limit admits of the instances of a block.
type admission int

const (
	// admitAll admits every instance.
	admitAll admission = iota
	// admitOne admits one instance with an unknown key, marked OverBudget, in
	// place of instances past the limit.
	admitOne
	// admitNone admits nothing: the evaluation is past the limit.
	admitNone
)

// admit counts n more instances against the instance limit, or one in their
// place when n is more than the limit has left. Once not even one fits, it
// records the error EvaluateModule returns and admits nothing more.
func (e *Evaluator) admit(n int) admission {
	if e.maxInstances <= 0 {
		return admitAll
	}
	if e.overLimit == nil {
		left := e.maxInstances - e.expanded
		switch {
		case n <= left:
			e.expanded += n
			return admitAll
		case left > 0:
			e.expanded++
			return admitOne
		}
		e.overLimit = &resolver.BudgetExceededError{
			Gate: "evaluate", Limit: "instances", Maximum: int64(e.maxInstances), Measured: int64(e.expanded) + int64(n),
		}
	}
	return admitNone
}

// SetResourceDecoder makes evaluations decode each resource and data instance
// with d, into ResolvedResource.Decoded, and mark the sensitive variables
// (SensitiveMark). Forks inherit it.
func (e *Evaluator) SetResourceDecoder(d ResourceDecoder) { e.decoder = d }

// SetTrackModuleInstances makes evaluations record the module calls they
// evaluate, for TakeModuleInstances. Forks inherit the setting.
func (e *Evaluator) SetTrackModuleInstances(track bool) { e.trackInstances = track }

// ResolvedModuleCall holds the evaluated non-meta input arguments of a root
// module call block so retained uninstantiated/registry module calls still
// expose resolved variable and local values to call-site rules. Disabled marks
// calls that expanded to zero instances (e.g. count = 0) so they are removed.
type ResolvedModuleCall struct {
	Name      string
	DefinedIn string
	Body      *hclsyntax.Body
	Attrs     map[string]interface{}
	Disabled  bool
}

// TakeRootModuleCalls returns the evaluated root module call arguments from
// the last EvaluateModule and forgets them.
func (e *Evaluator) TakeRootModuleCalls() []ResolvedModuleCall {
	calls := e.rootModuleCalls
	e.rootModuleCalls = nil
	return calls
}

// FallbackFileInput is one Terraform configuration file passed to
// EvaluateDirFallbackFiles.
type FallbackFileInput struct {
	Path string
	Src  []byte
}

// DeclaredBlock identifies a resource or data declaration in a file,
// independent of how many instances count/for_each expands it into.
type DeclaredBlock struct {
	File string
	Data bool
	Type string
	Name string
}

// FallbackFileResult holds the per-file evaluation outcome returned by
// EvaluateDirFallbackFiles.
type FallbackFileResult struct {
	Path      string
	Declared  []DeclaredBlock
	Resources []ResolvedResource
	Providers []*ProviderConfig
	Calls     []ResolvedModuleCall
}

type parsedFallbackFile struct {
	path       string
	src        []byte
	body       *hclsyntax.Body
	varDecls   map[string]variableDecl
	localExprs map[string]hclsyntax.Expression
	modules    []*hclsyntax.Block
	resources  []*hclsyntax.Block
	dataBlocks []*hclsyntax.Block
	outputs    map[string]hclsyntax.Expression
}

// EvaluateDirFallbackFiles evaluates each Terraform configuration file in dir
// independently when directory-wide root projection cannot safely run (for
// example because sibling files declare duplicate resource addresses or a
// module cycle aborted directory evaluation). Non-duplicate variable and local
// declarations across the directory are shared into every file's scope so
// sibling variables.tf / locals.tf continue to resolve, while each file's own
// declarations take precedence and resource/data projection stays isolated per
// file.
func (e *Evaluator) EvaluateDirFallbackFiles(
	ctx context.Context,
	dir string,
	files []FallbackFileInput,
	inputs map[string]cty.Value,
) []FallbackFileResult {
	parsed, sharedVars, sharedLocals := parseFallbackFiles(files)
	results := make([]FallbackFileResult, 0, len(parsed))
	for i := range parsed {
		results = append(results, e.evaluateFallbackFile(ctx, dir, &parsed[i], sharedVars, sharedLocals, inputs))
	}
	return results
}

func parseFallbackFiles(
	files []FallbackFileInput,
) (parsed []parsedFallbackFile, sharedVars map[string]variableDecl, sharedLocals map[string]hclsyntax.Expression) {
	parsed = make([]parsedFallbackFile, 0, len(files))
	varCounts := make(map[string]int)
	localCounts := make(map[string]int)
	for _, f := range files {
		body, ok := parseConfigBody(f.Src, f.Path)
		if !ok || body == nil {
			continue
		}
		bodies := []*hclsyntax.Body{body}
		vd, le, mods, res, outs := collectBlocks(bodies)
		db := collectDataBlocks(bodies)
		for name := range vd {
			varCounts[name]++
		}
		for name := range le {
			localCounts[name]++
		}
		parsed = append(parsed, parsedFallbackFile{
			path: f.Path, src: f.Src, body: body,
			varDecls: vd, localExprs: le, modules: mods,
			resources: res, dataBlocks: db, outputs: outs,
		})
	}
	sharedVars = make(map[string]variableDecl)
	sharedLocals = make(map[string]hclsyntax.Expression)
	for i := range parsed {
		for name, decl := range parsed[i].varDecls {
			if varCounts[name] == 1 {
				sharedVars[name] = decl
			}
		}
		for name, expr := range parsed[i].localExprs {
			if localCounts[name] == 1 {
				sharedLocals[name] = expr
			}
		}
	}
	return parsed, sharedVars, sharedLocals
}

// EvaluateDirRootShallow evaluates only root provider blocks and root module
// call arguments in dir using the normal override-aware directory parser
// (without scheduling resource/data blocks or expanding local child modules).
// Used on the no-target fast path so provider-only roots and unresolved remote
// calls still resolve variables, locals, and overrides without expanding
// untargeted monorepos.
func (e *Evaluator) EvaluateDirRootShallow(
	ctx context.Context,
	dir string,
	inputs map[string]cty.Value,
) (providers []*ProviderConfig, calls []ResolvedModuleCall) {
	parsed := e.parseDir(ctx, dir, "")
	if parsed.err != nil {
		return nil, nil
	}
	if !hasProviderBlocks(parsed.bodies) && len(parsed.modules) == 0 {
		return nil, nil
	}
	scope := e.newModuleScope(ctx, dir, dir, &parsed, inputs, e.fsys)
	e.loadRootFileInputs(ctx, &parsed, inputs, scope)
	evalCtx := scope.evalCtx
	if shallowBlocksReadData(&parsed) {
		data := newModuleData(e, &parsed, "", nil, scope.fileInputs)
		data.refresh(ctx, evalCtx)
	}
	if hasProviderBlocks(parsed.bodies) {
		providers = e.evalRawFileProviderBlocks(ctx, parsed.bodies, evalCtx, scope)
	}
	if len(parsed.modules) > 0 {
		calls = e.evalRootModuleCalls(ctx, parsed.modules, scope, evalCtx)
	}
	return providers, calls
}

// shallowBlocksReadData reports whether any root provider or module block in
// parsed reads a `data.*` block directly or through a transitive data-reading
// local, reusing parsed.locals.dataLocals computed once per directory parse.
func shallowBlocksReadData(parsed *dirParse) bool {
	if parsed == nil || parsed.locals == nil || len(parsed.locals.dataBlocks) == 0 {
		return false
	}
	for _, mb := range parsed.modules {
		if bodyReadsData(mb.Body, parsed.locals.dataLocals) {
			return true
		}
	}
	for _, body := range parsed.bodies {
		for _, blk := range body.Blocks {
			if blk.Type == tfaddress.KindProvider && bodyReadsData(blk.Body, parsed.locals.dataLocals) {
				return true
			}
		}
	}
	return false
}

func bodyReadsData(body *hclsyntax.Body, dataLocals map[string]bool) bool {
	for _, trav := range terraform.BodyTraversals(body) {
		switch trav.RootName() {
		case blockTypeData:
			return true
		case tfaddress.KindLocal:
			if name, ok := terraform.LocalTraversalName(trav); ok && dataLocals[name] {
				return true
			}
		}
	}
	return false
}

func (e *Evaluator) evaluateFallbackFile(
	ctx context.Context,
	dir string,
	pf *parsedFallbackFile,
	sharedVars map[string]variableDecl,
	sharedLocals map[string]hclsyntax.Expression,
	inputs map[string]cty.Value,
) FallbackFileResult {
	mergedVars := maps.Clone(sharedVars)
	maps.Copy(mergedVars, pf.varDecls)
	mergedLocals := maps.Clone(sharedLocals)
	maps.Copy(mergedLocals, pf.localExprs)

	dp := dirParse{
		bodies:     []*hclsyntax.Body{pf.body},
		sources:    map[string][]byte{pf.path: pf.src},
		varDecls:   mergedVars,
		localExprs: mergedLocals,
		modules:    pf.modules,
		resources:  pf.resources,
		outputs:    pf.outputs,
	}
	dp.resourceTypes = declaredResourceTypes(dp.resources)
	dp.locals = newLocalGraph(dp.localExprs, dp.resourceTypes, pf.dataBlocks)
	dp.static = newDirStatic(&dp)

	scope := e.newModuleScope(ctx, dir, dir, &dp, inputs, e.fsys)
	e.loadRootFileInputs(ctx, &dp, inputs, scope)
	evalCtx := scope.evalCtx
	data := newModuleData(e, &dp, "", nil, scope.fileInputs)
	data.refresh(ctx, evalCtx)

	resources := e.scheduleResources(ctx, pf.resources, scope, evalCtx, data, "", nil, nil)
	scope.Local = evalCtx.Variables["local"]
	for j := range resources {
		resources[j].Scope = scope
	}
	resources = append(resources, data.resolved(scope)...)

	providers := e.evalRawFileProviderBlocks(ctx, dp.bodies, evalCtx, scope)
	var calls []ResolvedModuleCall
	if len(pf.modules) > 0 {
		calls = e.evalRootModuleCalls(ctx, pf.modules, scope, evalCtx)
	}

	return FallbackFileResult{
		Path:      pf.path,
		Declared:  declaredBlocksOf(pf.resources, pf.dataBlocks),
		Resources: resources,
		Providers: providers,
		Calls:     calls,
	}
}

func declaredBlocksOf(resources, dataBlocks []*hclsyntax.Block) []DeclaredBlock {
	declared := make([]DeclaredBlock, 0, len(resources)+len(dataBlocks))
	for _, b := range resources {
		if len(b.Labels) >= 2 {
			declared = append(declared, DeclaredBlock{
				File: b.DefRange().Filename,
				Type: b.Labels[0],
				Name: b.Labels[1],
			})
		}
	}
	for _, b := range dataBlocks {
		if len(b.Labels) >= 2 {
			declared = append(declared, DeclaredBlock{
				File: b.DefRange().Filename,
				Data: true,
				Type: b.Labels[0],
				Name: b.Labels[1],
			})
		}
	}
	return declared
}

// ResourceDeclarations returns the effective resource and data declarations in
// dir using the evaluator's parse cache. After successful root evaluation, this
// also accounts for declarations that expanded to zero instances. Files skipped
// by the parser contribute no declarations. Call before ForgetRootParse.
func (e *Evaluator) ResourceDeclarations(ctx context.Context, dir string) []*hclsyntax.Block {
	parsed := e.parseDir(ctx, dir, "")
	return append(slices.Clone(parsed.resources), collectDataBlocks(parsed.bodies)...)
}

// ParsedBodies returns the bodies of the configuration files of the module in
// dir from e's parse cache, which its evaluations then read, override files
// merged into those they override, and nil when dir cannot be listed. A body
// is shared: the caller must not change it.
func (e *Evaluator) ParsedBodies(ctx context.Context, dir string) []*hclsyntax.Body {
	return e.parseDir(ctx, dir, "").bodies
}

// Declarations returns the variable, output and module blocks of dir, its
// override files merged into those they override.
func (e *Evaluator) Declarations(ctx context.Context, dir string) []*hclsyntax.Block {
	parsed := e.parseDir(ctx, dir, "")
	var out []*hclsyntax.Block
	for _, body := range parsed.bodies {
		for _, block := range body.Blocks {
			if (block.Type == blockTypeVariable || block.Type == blockTypeOutput) && len(block.Labels) == 1 {
				out = append(out, block)
			}
		}
	}
	return append(out, parsed.modules...)
}

// CallDir returns the directory of the module the module call block of the
// module in dir calls, as an evaluation resolves it, whatever its count or
// for_each, and false when it does not resolve.
func (e *Evaluator) CallDir(ctx context.Context, dir string, block *hclsyntax.Block) (string, bool) {
	call, ok := e.resolveModuleCall(ctx, e.fsys, block, &hcl.EvalContext{Functions: e.funcs}, dir, "")
	return call.dir, ok
}

// VariableDefault returns the default of the variable block body as Terraform
// reads it, converted to the variable's type with the defaults of its optional
// attributes, unknown when it does not evaluate, and false when it has none.
func (e *Evaluator) VariableDefault(body *hclsyntax.Body) (cty.Value, bool) {
	decl := newVariableDecl(body)
	if decl.def == nil {
		return cty.NilVal, false
	}
	def, diags := decl.def.Value(&hcl.EvalContext{Functions: e.funcs})
	if diags.HasErrors() {
		return cty.DynamicVal, true
	}
	return decl.conform(def), true
}

// DataBlockEvaluations reports how many data block expansions ran, counting
// only evaluations the eval cache could not avoid.
func (e *Evaluator) DataBlockEvaluations() int { return e.dataBlockEvals }

// TakeNotEvaluatedDirs returns the directories skipped since the last call and
// forgets them.
func (e *Evaluator) TakeNotEvaluatedDirs() []string {
	dirs := e.NotEvaluatedDirs()
	e.notEvaluatedDirs = make(map[string]bool)
	return dirs
}

// TakeModuleInstances returns the module calls the last EvaluateModule
// evaluated, nothing when it failed, and forgets them.
func (e *Evaluator) TakeModuleInstances() []ModuleInstance {
	instances := slices.Clone(e.instances)
	chains := chainMaterializer{}
	for i := range instances {
		instances[i].CallChain = chains.materialize(instances[i].chain)
		instances[i].chain = nil
	}
	e.instances = nil
	return instances
}

// recordModuleInstance notes an evaluated call when instances are tracked. The
// chain is shared with the call's resources and must not be modified.
func (e *Evaluator) recordModuleInstance(dir, addr string, chain *callChain) {
	if e.trackInstances {
		e.appendInstances([]ModuleInstance{{Dir: dir, ModuleAddress: addr, chain: chain}})
	}
}

// Cached ranges may share the append-only instance buffer. If an evaluation
// abandons a suffix, fork before reuse to protect its snapshots. Pre-passes use
// separate buffers so this never copies their caller's accumulated siblings.
func (e *Evaluator) appendInstances(instances []ModuleInstance) {
	if len(instances) == 0 {
		return
	}
	if len(e.instances) < e.instanceWatermark {
		e.instances = slices.Clone(e.instances)
		e.instanceWatermark = len(e.instances)
	}
	e.instances = append(e.instances, instances...)
}

// AddNotEvaluatedDirs records directories another evaluator skipped.
func (e *Evaluator) AddNotEvaluatedDirs(dirs []string) {
	for _, dir := range dirs {
		e.notEvaluatedDirs[dir] = true
	}
}

// ForgetRootParse drops the parsed files of dir once it has been evaluated as a
// root module. The parse cache pays off for modules many roots call; a root is
// evaluated once, so keeping its files only holds memory until the scan ends.
// Anything that reaches dir again parses it again.
func (e *Evaluator) ForgetRootParse(dir string) {
	abs, err := e.fsys.Abs(dir)
	if err != nil {
		abs = filepath.Clean(dir)
	}
	key := filepath.Clean(abs) + "\x00" + filepath.Clean("")
	e.parseMu.Lock()
	delete(e.dirCache, key)
	e.parseMu.Unlock()
}

// SetModuleViews makes module calls read their directory through the
// filesystem views returns (nil keeps the evaluator's own). It applies to
// module calls, not to roots, and forks inherit it. Set it before evaluating.
func (e *Evaluator) SetModuleViews(views ModuleViews) { e.moduleViews = views }

// moduleFS is the filesystem the module call at addr reads dir through.
func (e *Evaluator) moduleFS(rootDir, addr, dir string) vfs.FS {
	if e.moduleViews != nil && addr != "" {
		if fsys := e.moduleViews(rootDir, addr, dir); fsys != nil {
			return fsys
		}
	}
	return e.fsys
}

// viewScanFS returns the Terraform filesystem functions' FS for a view.
func (e *Evaluator) viewScanFS(fsys vfs.FS) *tffunctions.ScanFS {
	view := vfs.ViewID(fsys)
	if view == vfs.ViewID(e.fsys) {
		return e.funcFS
	}
	e.parseMu.Lock()
	defer e.parseMu.Unlock()
	if s, ok := e.viewFuncFS[view]; ok {
		return s
	}
	s := tffunctions.NewScanFS(fsys)
	e.viewFuncFS[view] = s
	return s
}

func (e *Evaluator) SetRemoteResolver(r RemoteResolver) {
	e.remoteResolver = r
}

// SetMergeAllow restricts OpenTofu twin-shadowing to inventory paths.
func (e *Evaluator) SetMergeAllow(allow map[string]struct{}) {
	e.mergeAllow = allow
}

func (e *Evaluator) ReleaseCaches() {
	e.ReleaseEvalCache()
	e.parseMu.Lock()
	e.dirCache = make(map[string]dirParse)
	e.parseMu.Unlock()
	e.funcFS = tffunctions.NewScanFS(e.fsys)
	e.viewFuncFS = make(map[string]*tffunctions.ScanFS)
}

// ReleaseEvalCache drops memoized module evaluations while keeping parsed HCL
// bodies. The key includes rootDir, so a later root does not reuse them, and
// each entry holds its subtree. The parse cache is keyed by directory alone
// and is kept.
func (e *Evaluator) ReleaseEvalCache() {
	e.cache = make(map[evalCacheKey]*evalCacheEntry)
	e.keyMemo = keyMemo{}
	e.contexts = nil
	e.ReleaseLocalMemo()
	e.localReads = nil
	e.static = newStaticReads()
}

// ReleaseLocalMemo drops expression values shared across module instances.
func (e *Evaluator) ReleaseLocalMemo() {
	e.localMemo = nil
}

// LocalMemoSize, KeyMemoSize and EvalCacheSize report what a root left retained.
func (e *Evaluator) LocalMemoSize() int { return len(e.localMemo) }

// KeyMemoSize reports collections retained so their digests stay valid.
func (e *Evaluator) KeyMemoSize() int { return len(e.keyMemo.entries) }

// EvalCacheSize reports memoized module evaluations.
func (e *Evaluator) EvalCacheSize() int { return len(e.cache) }

// EvaluateModule evaluates the module rooted at dir with the given inputs and
// returns all resources materialized by this module and its nested modules.
// visitedChildDirs contains every child directory that was successfully evaluated
// as a module (i.e. dirs that should be suppressed from standalone scanning).
func (e *Evaluator) EvaluateModule(
	ctx context.Context,
	dir string,
	inputs map[string]cty.Value,
) (resources []ResolvedResource, outputs map[string]cty.Value, visitedChildDirs map[string]bool, err error) {
	ctx = pathutil.WithResolvedPathCache(ctx)
	// fsys.Abs, not filepath.Abs: a content-push FS keeps the pushed path shape,
	// and resolving against the process CWD would break key matching against
	// the pushed file set. DiskFS.Abs is filepath.Abs, so the CLI is unchanged.
	abs, absErr := e.fsys.Abs(dir)
	if absErr != nil {
		contextLogger := logger.FromContext(ctx)
		contextLogger.Warn().Err(absErr).Msgf("tfeval: resolving module dir %s failed, falling back to Clean", dir)
		abs = filepath.Clean(dir)
	}
	visiting := map[string]bool{}
	allVisited := &directorySet{}
	e.instances = nil
	e.instanceWatermark = 0
	e.rootModuleCalls = nil
	e.rootFileProviders = nil
	e.expanded, e.overLimit = 0, nil
	tree, outputs, err := e.evaluateChain(ctx, abs, abs, "", inputs, "", nil, visiting, allVisited)
	resources = materializeResources(tree.flatten(ctx))
	visitedChildDirs = map[string]bool{}
	allVisited.copyInto(visitedChildDirs)
	if err == nil {
		// A canceled or timed-out scan may have stopped mid-expansion. Do not
		// return that partial tree as a completed evaluation.
		err = ctx.Err()
	}
	if err == nil {
		err = e.overLimit
	}
	if err != nil {
		e.instances = nil
	}
	return resources, outputs, visitedChildDirs, err
}

// evaluateChain is the recursive worker; visiting tracks physical directory identities for cycle
// detection; allVisited accumulates every child dir successfully evaluated as a module.
func (e *Evaluator) evaluateChain(
	ctx context.Context,
	dir, rootDir string,
	packageRoot string,
	inputs map[string]cty.Value,
	addr string,
	chain *callChain,
	visiting map[string]bool,
	allVisited *directorySet,
) (*resourceTree, map[string]cty.Value, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if e.evaluation == nil {
		e.evaluation = &evaluationRun{}
		defer func() { e.evaluation = nil }()
	}
	run := e.evaluation
	effects := run.beginEffects()
	effects.expandedAt = e.expanded
	defer run.finishEffects(effects, e.notEvaluatedDirs, true)

	fsys := e.moduleFS(rootDir, addr, dir)
	identity, err := e.moduleDirectoryIdentity(ctx, fsys, dir)
	if err != nil {
		return nil, nil, err
	}
	effects.recordDecision(identity, visiting[identity])
	if visiting[identity] {
		contextLogger := logger.FromContext(ctx)
		contextLogger.Warn().Msgf("tfeval: module cycle detected at %s, stopping recursion", dir)
		return nil, nil, e.skipEvaluation(dir)
	}

	// A canceled scan skips the cache: hashing a large input collection is
	// not worth finishing when the evaluation is about to stop.
	inputsKey, inputsKeyOK := e.keyMemo.inputsKey(ctx, inputs)
	canSkipRoot := addr == "" && e.skipRootResources
	cacheKey := e.evaluationKey(dir, rootDir, packageRoot, fsys, inputsKey, addr)
	if resources, outputs, hit := e.reuseCachedEvaluation(ctx, &cacheKey, inputsKeyOK, addr, chain, visiting, allVisited); hit {
		return resources, outputs, nil
	}

	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if entry := run.partialResult(ctx, &cacheKey, inputs, visiting); entry != nil && e.countReuse(entry) {
		resources, outputs := e.restoreCachedEvaluation(entry, addr, chain, allVisited)
		return resources, outputs, nil
	}

	visiting[identity] = true
	defer delete(visiting, identity)
	instancesBefore := len(e.instances)

	// The cache needs this subtree's complete footprint, including directories
	// another sibling already visited. Keep the caller's coverage independent.
	subtreeVisited := &directorySet{}
	defer allVisited.include(subtreeVisited)

	parsed := e.parseDirForChain(ctx, dir, packageRoot, addr, fsys)
	if parsed.err != nil {
		return nil, nil, parsed.err
	}
	moduleBlocks, resourceBlocks := parsed.modules, parsed.resources
	scope := e.newModuleScope(ctx, dir, rootDir, &parsed, inputs, fsys)
	if addr == "" {
		e.loadRootFileInputs(ctx, &parsed, inputs, scope)
	}
	evalCtx := scope.evalCtx
	data := newModuleData(e, &parsed, addr, chain, scope.fileInputs)
	// Module-call preparation retains its existing data view. Without calls,
	// resources and data are resolved together by the dependency schedule.
	if len(moduleBlocks) > 0 {
		data.refresh(ctx, evalCtx)
	}

	e.preinjectResourceRefs(ctx, resourceBlocks, moduleBlocks, scope, evalCtx, data, addr, chain)

	reads := parsed.static.siblings
	e.applySiblingModulePrepass(
		ctx, moduleBlocks, reads, evalCtx, scope, data, dir, rootDir, packageRoot, addr, chain, visiting,
	)

	childResources, moduleOutputs := e.evaluateLocalModuleBlocks(
		ctx, moduleBlocks, reads, evalCtx, scope, data, dir, rootDir, packageRoot, addr, chain, visiting, subtreeVisited,
	)

	if canSkipRoot && len(parsed.overrides) == 0 {
		tree, err := e.finishSkippedRootEvaluation(ctx, &parsed, addr, evalCtx, scope, data, moduleOutputs, instancesBefore, childResources)
		return tree, nil, err
	}

	return e.finalizeChainEvaluation(
		ctx, &parsed, resourceBlocks, childResources, moduleOutputs, scope, evalCtx, data,
		&cacheKey, inputsKeyOK, inputs, effects, subtreeVisited, instancesBefore, addr, chain,
	)
}

func (e *Evaluator) finishSkippedRootEvaluation(
	ctx context.Context,
	parsed *dirParse,
	addr string,
	evalCtx *hcl.EvalContext,
	scope *ModuleScope,
	data *moduleData,
	moduleOutputs map[string]cty.Value,
	instancesBefore int,
	childResources []*resourceTree,
) (*resourceTree, error) {
	if addr == "" && hasProviderBlocks(parsed.bodies) {
		e.applyModuleOutputs(ctx, evalCtx, scope, data, moduleOutputs)
		e.rootFileProviders = e.evalRawFileProviderBlocks(ctx, parsed.bodies, evalCtx, scope)
	}
	if err := ctx.Err(); err != nil {
		e.instances = e.instances[:instancesBefore]
		return nil, err
	}
	return moduleResourceTree(nil, childResources), nil
}

func (e *Evaluator) finalizeChainEvaluation(
	ctx context.Context,
	parsed *dirParse,
	resourceBlocks []*hclsyntax.Block,
	childResources []*resourceTree,
	moduleOutputs map[string]cty.Value,
	scope *ModuleScope,
	evalCtx *hcl.EvalContext,
	data *moduleData,
	cacheKey *evalCacheKey,
	inputsKeyOK bool,
	inputs map[string]cty.Value,
	effects *evaluationEffects,
	subtreeVisited *directorySet,
	instancesBefore int,
	addr string,
	chain *callChain,
) (*resourceTree, map[string]cty.Value, error) {
	e.applyModuleOutputs(ctx, evalCtx, scope, data, moduleOutputs)

	pruning := newRootPruning(parsed, scope, addr, e.rootResourceFilter)
	rootResources := e.scheduleResources(
		ctx, resourceBlocks, scope, evalCtx, data, addr, chain, pruning,
	)

	scope.Local = evalCtx.Variables["local"]
	if addr == "" && hasProviderBlocks(parsed.bodies) {
		e.rootFileProviders = e.evalRawFileProviderBlocks(ctx, parsed.bodies, evalCtx, scope)
	}
	for i := range rootResources {
		rootResources[i].Scope = scope
	}
	rootResources = append(rootResources, data.resolved(scope)...)
	attachDeclarationBodies(rootResources, parsed.declarations)
	resources := moduleResourceTree(rootResources, childResources)

	outputs := make(map[string]cty.Value, len(parsed.outputs))
	for name, expr := range parsed.outputs {
		outputs[name] = e.evalExpr(expr, evalCtx)
	}
	if addr == "" && len(parsed.modules) > 0 {
		e.rootModuleCalls = e.evalRootModuleCalls(ctx, parsed.modules, scope, evalCtx)
	}

	// A canceled or timed-out scan may have stopped mid-expansion. Do not
	// memoize that partial tree: a later EvaluateModule on the same Evaluator
	// would reuse it as a complete result.
	if err := ctx.Err(); err != nil {
		e.instances = e.instances[:instancesBefore]
		return nil, nil, err
	}

	e.cacheEvaluation(
		cacheKey, inputsKeyOK, inputs, effects, resources,
		e.instances[instancesBefore:], outputs, subtreeVisited, addr, chain,
	)

	return resources, outputs, nil
}

// applyModuleOutputs installs the module.* outputs of the module calls and
// refreshes what reads them.
func (e *Evaluator) applyModuleOutputs(
	ctx context.Context,
	evalCtx *hcl.EvalContext,
	scope *ModuleScope,
	data *moduleData,
	moduleOutputs map[string]cty.Value,
) {
	e.installModuleOutputs(ctx, evalCtx, scope, data, moduleOutputs)
}

// installModuleOutputs publishes module.* and refreshes what reads it: first
// the locals reading module outputs, then the data blocks. That locals-before-
// data ordering is load-bearing. Republishing the module.* value the data was
// already refreshed against skips the refresh: nothing data reads changed.
func (e *Evaluator) installModuleOutputs(
	ctx context.Context,
	evalCtx *hcl.EvalContext,
	scope *ModuleScope,
	data *moduleData,
	moduleOutputs map[string]cty.Value,
) {
	if len(moduleOutputs) == 0 {
		return
	}
	value := cty.ObjectVal(moduleOutputs)
	evalCtx.Variables["module"] = value
	evalCtx.Variables["local"] = e.resolveLocalsIncremental(scope, evalCtx, false, true)
	if !data.readsModules() || data.refreshedWithModule(value) {
		return
	}
	data.refresh(ctx, evalCtx)
}

// moduleDirectoryIdentity is used only for ancestry, not for evaluation keys or
// source paths: aliases can have distinct path.module and reporting provenance.
// Only the real disk resolves physical links; in-memory and overlay-only
// directories keep their cleaned path. It is read through the module's view.
func (e *Evaluator) moduleDirectoryIdentity(ctx context.Context, fsys vfs.FS, dir string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	return vfs.RealPathWith(fsys, dir, func(p string) (string, error) {
		return pathutil.EvalSymlinksCached(ctx, p)
	})
}

func (e *Evaluator) reuseCachedEvaluation(
	ctx context.Context,
	key *evalCacheKey,
	inputsKeyOK bool,
	addr string,
	chain *callChain,
	visiting map[string]bool,
	allVisited *directorySet,
) (resources *resourceTree, outputs map[string]cty.Value, hit bool) {
	if !inputsKeyOK {
		return nil, nil, false
	}
	entry, ok := e.cache[*key]
	if !ok {
		return nil, nil, false
	}
	// A complete result from another ancestry must not bypass the same cycle
	// check a fresh traversal would apply to one of its descendants.
	if !entry.compatible(ctx, visiting) || !e.countReuse(entry) {
		return nil, nil, false
	}
	if addr == "" && len(entry.rootFileProviders) > 0 {
		e.rootFileProviders = entry.rootFileProviders
	}
	resources, outputs = e.restoreCachedEvaluation(entry, addr, chain, allVisited)
	return resources, outputs, true
}

// evaluationKey is the cache key of the evaluation of the module in dir, read
// through fsys, with inputs of key inputs, at the call addr.
func (e *Evaluator) evaluationKey(dir, rootDir, packageRoot string, fsys vfs.FS, inputs inputsDigest, addr string) evalCacheKey {
	key := evalCacheKey{
		dir:         dir,
		rootDir:     rootDir,
		packageRoot: packageRoot,
		view:        vfs.ViewID(fsys),
		inputs:      inputs,
		canSkipRoot: addr == "" && e.skipRootResources,
		filtered:    addr == "" && e.rootResourceFilter != nil,
	}
	if e.tracer != nil {
		key.addr = addr
	}
	return key
}

// countReuse counts the instances entry expanded, when its evaluation is
// reused, against the instance limit, and reports whether they are within
// it: an evaluation that would go past the limit is evaluated again, which
// gives the error of the limit where it is reached.
func (e *Evaluator) countReuse(entry *evalCacheEntry) bool {
	if e.maxInstances <= 0 {
		return true
	}
	if e.overLimit != nil || e.expanded+entry.expanded > e.maxInstances {
		return false
	}
	e.expanded += entry.expanded
	return true
}

func (e *Evaluator) restoreCachedEvaluation(
	entry *evalCacheEntry,
	addr string,
	chain *callChain,
	allVisited *directorySet,
) (resources *resourceTree, outputs map[string]cty.Value) {
	e.evaluation.effects.entered.include(entry.enteredIdentities)
	e.evaluation.effects.blocked.include(entry.blockedIdentities)
	allVisited.include(entry.visitedDirs)
	for _, stopped := range entry.stoppedDirs {
		e.evaluation.recordStop(stopped, e.notEvaluatedDirs)
	}
	rebased := chainRebaser{entry.baseChain: chain}
	e.appendInstances(entry.rebaseInstances(addr, chain, rebased))
	return entry.rebase(addr, chain), entry.outputs
}

func (e *Evaluator) preinjectResourceRefs(
	ctx context.Context,
	resourceBlocks, moduleBlocks []*hclsyntax.Block,
	scope *ModuleScope,
	evalCtx *hcl.EvalContext,
	data *moduleData,
	addr string,
	chain *callChain,
) {
	if len(resourceBlocks) == 0 || len(moduleBlocks) == 0 || !scope.static.needsResourcePreinject {
		return
	}
	// The schedule expands and decodes the same instances again, and counts
	// them then.
	expanded := e.expanded
	e.speculative++
	resources := e.evalResourceBlocks(ctx, resourceBlocks, evalCtx, addr, chain, scope.fileInputs)
	e.speculative--
	e.expanded = expanded
	injected := injectResourceRefs(evalCtx, resources, scope.static.resourceAttrs, e.tracer)
	if injectEmptyResourceRefs(evalCtx, resourceBlocks, resources, scope.Locals) {
		injected = true
	}
	evalCtx.Variables["local"] = e.resolveLocalsIncremental(scope, evalCtx, injected, false)
	if data.readsOwnResources() {
		data.refresh(ctx, evalCtx)
	}
}

// injectEmptyResourceRefs publishes Terraform's empty collection values
// (cty.EmptyTupleVal for count = 0, cty.EmptyObjectVal for for_each = {}) into
// evalCtx for declared resources whose count/for_each is already settled from
// inputs/static locals (independent of module outputs, data sources, or other
// resources) and emitted zero instances during preinjection.
func injectEmptyResourceRefs(
	evalCtx *hcl.EvalContext,
	blocks []*hclsyntax.Block,
	emitted []ResolvedResource,
	locals map[string]hclsyntax.Expression,
) bool {
	hasEmitted := emittedResourceBaseKeys(emitted)
	empties := collectEmptyResourceCollections(blocks, hasEmitted, locals)
	if len(empties) == 0 {
		return false
	}
	changed := false
	for typ, addMap := range empties {
		merged := existingObjectAttrs(evalCtx.Variables[typ], len(addMap))
		for name, val := range addMap {
			if _, exists := merged[name]; !exists {
				merged[name] = val
				changed = true
			}
		}
		evalCtx.Variables[typ] = cty.ObjectVal(merged)
	}
	return changed
}

func emittedResourceBaseKeys(emitted []ResolvedResource) map[string]bool {
	out := make(map[string]bool, len(emitted))
	for i := range emitted {
		if !emitted[i].Data {
			out[emitted[i].Type+"."+ResourceBaseName(emitted[i].Name)] = true
		}
	}
	return out
}

func collectEmptyResourceCollections(
	blocks []*hclsyntax.Block,
	hasEmitted map[string]bool,
	locals map[string]hclsyntax.Expression,
) map[string]map[string]cty.Value {
	empties := make(map[string]map[string]cty.Value)
	for _, b := range blocks {
		if len(b.Labels) < 2 {
			continue
		}
		typ, name := b.Labels[0], b.Labels[1]
		if hasEmitted[typ+"."+name] {
			continue
		}
		emptyVal, ok := settledEmptyCollection(b, locals)
		if !ok {
			continue
		}
		if empties[typ] == nil {
			empties[typ] = make(map[string]cty.Value)
		}
		empties[typ][name] = emptyVal
	}
	return empties
}

func settledEmptyCollection(b *hclsyntax.Block, locals map[string]hclsyntax.Expression) (cty.Value, bool) {
	if attr, hasCount := b.Body.Attributes[metaArgCount]; hasCount {
		if isStaticMetaExpr(attr.Expr, locals, nil) {
			return cty.EmptyTupleVal, true
		}
		return cty.NilVal, false
	}
	if attr, hasForEach := b.Body.Attributes[metaArgForEach]; hasForEach {
		if isStaticMetaExpr(attr.Expr, locals, nil) {
			return cty.EmptyObjectVal, true
		}
	}
	return cty.NilVal, false
}

// isStaticMetaExpr reports whether expr depends solely on var.*, path.*,
// terraform.*, and locals that themselves have no module/data/resource
// dependencies — guaranteeing its zero-instance result cannot flip after
// child modules and the final resource schedule run.
func isStaticMetaExpr(expr hcl.Expression, locals map[string]hclsyntax.Expression, visiting map[string]bool) bool {
	if expr == nil {
		return false
	}
	for _, trav := range expr.Variables() {
		switch trav.RootName() {
		case rootVar, "path", tfaddress.KindTerraform:
			continue
		case tfaddress.KindLocal:
			if len(locals) == 0 || len(trav) < 2 {
				return false
			}
			attr, ok := trav[1].(hcl.TraverseAttr)
			if !ok {
				return false
			}
			localExpr, exists := locals[attr.Name]
			if !exists || visiting[attr.Name] {
				return false
			}
			if visiting == nil {
				visiting = make(map[string]bool)
			}
			visiting[attr.Name] = true
			ok = isStaticMetaExpr(localExpr, locals, visiting)
			delete(visiting, attr.Name)
			if !ok {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func existingObjectAttrs(v cty.Value, extraCap int) map[string]cty.Value {
	out := make(map[string]cty.Value, extraCap)
	if v != cty.NilVal && v.IsKnown() && !v.IsNull() && v.Type().IsObjectType() {
		for k, attr := range v.AsValueMap() {
			out[k] = attr
		}
	}
	return out
}

func (e *Evaluator) cacheEvaluation(
	key *evalCacheKey,
	inputsKeyOK bool,
	inputs map[string]cty.Value,
	effects *evaluationEffects,
	resources *resourceTree,
	instances []ModuleInstance,
	outputs map[string]cty.Value,
	subtreeVisited *directorySet,
	addr string,
	chain *callChain,
) {
	if len(effects.stops) == 0 && !inputsKeyOK || e.speculative > 0 && e.decoder != nil {
		return
	}

	stoppedDirs := make([]string, 0, len(effects.stops))
	for stopped := range effects.stops {
		stoppedDirs = append(stoppedDirs, stopped)
	}
	entry := &evalCacheEntry{
		resources: resources, instances: instances[:len(instances):len(instances)], outputs: outputs,
		visitedDirs: subtreeVisited, stoppedDirs: stoppedDirs, baseAddr: addr, baseChain: chain,
	}
	if addr == "" {
		entry.rootFileProviders = e.rootFileProviders
	}
	e.instanceWatermark = max(e.instanceWatermark, len(e.instances))
	entry.enteredIdentities = effects.entered
	entry.blockedIdentities = effects.blocked
	entry.expanded = e.expanded - effects.expandedAt
	if len(stoppedDirs) > 0 || entry.hasExternalStops() {
		e.evaluation.rememberPartial(key, inputs, entry)
		return
	}
	e.cache[*key] = entry
}

func (e *Evaluator) applySiblingModulePrepass(
	ctx context.Context,
	moduleBlocks []*hclsyntax.Block,
	reads []siblingReads,
	evalCtx *hcl.EvalContext,
	scope *ModuleScope,
	data *moduleData,
	dir, rootDir, packageRoot, addr string,
	chain *callChain,
	visiting map[string]bool,
) {
	if len(moduleBlocks) <= 1 || scope.static.moduleOrder != nil {
		return
	}
	prelimOutputs := e.preliminaryModuleOutputs(
		ctx, moduleBlocks, reads, evalCtx, scope, dir, rootDir, packageRoot, addr, chain, visiting,
	)
	e.installModuleOutputs(ctx, evalCtx, scope, data, prelimOutputs)
}

func (e *Evaluator) evaluateLocalModuleBlocks(
	ctx context.Context,
	moduleBlocks []*hclsyntax.Block,
	reads []siblingReads,
	evalCtx *hcl.EvalContext,
	scope *ModuleScope,
	data *moduleData,
	dir, rootDir, packageRoot, addr string,
	chain *callChain,
	visiting map[string]bool,
	allVisited *directorySet,
) (childResources []*resourceTree, moduleOutputs map[string]cty.Value) {
	contextLogger := logger.FromContext(ctx)

	// Seed with the pre-pass values already in evalCtx so that forward dependencies
	// (module B referencing module C where C appears later in file order) survive the
	// first iteration's evalCtx.Variables["module"] update.
	moduleOutputs = publishedModuleOutputs(evalCtx)
	if len(moduleBlocks) == 0 {
		return nil, moduleOutputs
	}

	// Data reading module outputs is refreshed on every publication, so it
	// keeps being published after every call.
	var siblings *siblingOutputs
	if !data.readsModules() {
		siblings = &siblingOutputs{
			e: e, ctx: ctx, evalCtx: evalCtx, scope: scope, data: data, outputs: moduleOutputs,
		}
	}
	order := scope.static.moduleOrder
	results := newModuleCallResources[*resourceTree](order)
	for position := range moduleBlocks {
		blockIndex := position
		if order != nil {
			blockIndex = order[position]
		}
		mb := moduleBlocks[blockIndex]
		callCtx := evalCtx
		if siblings != nil {
			callCtx = siblings.contextFor(&reads[blockIndex])
		}
		call, plan, ok := e.expandCall(ctx, scope.fsys, mb, callCtx, dir, packageRoot)
		if !ok {
			results.finish(blockIndex)
			e.publishNotEvaluated(mb.Labels[0], moduleOutputs, siblings)
			continue
		}
		site := call.site(scope)
		// Do not pre-size to plan.Len(): an uncapped count panics before cancel.
		outs := make([]cty.Value, 0)
		for i := range plan.Len() {
			if ctx.Err() != nil {
				break
			}
			instance := plan.At(i)
			modInputs := e.evalBody(ctx, mb.Body, instance.ctx, reservedModuleAttrs)
			childAddr := instance.address(addr, call.label)
			instanceSite := site
			instanceSite.InstanceKey = instance.key
			if instance.unknownKey {
				instanceSite.InstanceKey = cty.DynamicVal
			}
			instanceSite.Invalid, instanceSite.OverBudget = instance.invalid, instance.overBudget
			childChain := chain.append(&instanceSite)
			instancesBefore := len(e.instances)

			childRes, childOuts, cErr := e.evaluateChain(
				ctx, call.dir, rootDir, call.packageRoot, modInputs, childAddr,
				childChain, visiting, allVisited,
			)
			if cErr != nil {
				if isReportableModuleEvalError(cErr) {
					contextLogger.Warn().Msgf("tfeval: failed to evaluate module %q at %s: %v", call.label, call.dir, cErr)
				}
				e.countUnresolved(ctx, cErr)
				// Deliberately not added to allVisited: the module was not resolved, so
				// it must keep being scanned where it is written.
				e.instances = e.instances[:instancesBefore]
				// What stopped this instance — a cycle or a directory
				// that does not resolve — is the same for every instance of the
				// call. The loop stops instead of redoing the same failing work
				// once per instance; the un-evaluated instances stay unknown in
				// the call's outputs.
				outs = append(outs, cty.NilVal)
				break
			}
			e.recordModuleInstance(call.dir, childAddr, childChain)
			allVisited.add(call.dir)
			if childRes != nil {
				results.add(blockIndex, []*resourceTree{childRes})
			}
			outs = append(outs, objectOrEmpty(childOuts))
		}
		results.finish(blockIndex)
		if value, ok := moduleOutputsValue(plan, outs); ok {
			if siblings != nil {
				siblings.set(call.label, value)
				continue
			}
			moduleOutputs[call.label] = value
			e.installSiblingModuleOutputs(ctx, evalCtx, scope, data, moduleOutputs)
		}
	}
	return results.values(), moduleOutputs
}

// publishNotEvaluated publishes the outputs of the call label, which is not
// evaluated, as unknown for an evaluator with a decoder: what a decoded block
// reads of it is unknown, as Terraform plans the outputs of a module it has
// not applied, not a reference to nothing, which would reject the block.
func (e *Evaluator) publishNotEvaluated(label string, moduleOutputs map[string]cty.Value, siblings *siblingOutputs) {
	if e.decoder == nil || moduleOutputs[label] != cty.NilVal {
		return
	}
	if siblings != nil {
		siblings.set(label, cty.DynamicVal)
		return
	}
	moduleOutputs[label] = cty.DynamicVal
}

// noteCycles warns, once per directory, about the cycles among the locals and
// the data blocks reading their own result, which evaluation reads as unknown.
func (e *Evaluator) noteCycles(ctx context.Context, dir string, locals *localGraph) {
	if len(locals.cycles) == 0 && len(locals.cyclicData) == 0 {
		return
	}
	if _, seen := e.cycleWarned.LoadOrStore(dir, true); seen {
		return
	}
	contextLogger := logger.FromContext(ctx)
	for _, cycle := range locals.cycles {
		contextLogger.Warn().Strs("locals", cycle).
			Msgf("tfeval: cycle among locals at %s; the locals are read as unknown", dir)
	}
	if len(locals.cyclicData) == 0 {
		return
	}
	names := make([]string, 0, len(locals.cyclicData))
	for b := range locals.cyclicData {
		names = append(names, terraform.DataKey(b.Labels[0], b.Labels[1]))
	}
	slices.Sort(names)
	contextLogger.Warn().Strs("data_blocks", names).
		Msgf("tfeval: data reference cycle at %s; the blocks are read as unknown", dir)
}

// publishedModuleOutputs returns the module outputs evalCtx already publishes
// as module.*, by call name.
func publishedModuleOutputs(evalCtx *hcl.EvalContext) map[string]cty.Value {
	out := map[string]cty.Value{}
	existing, ok := evalCtx.Variables["module"]
	if !ok || !existing.IsKnown() || existing.IsNull() || !existing.Type().IsObjectType() {
		return out
	}
	for it := existing.ElementIterator(); it.Next(); {
		k, v := it.Element()
		if name, ok := ctyutil.ConcreteString(k); ok {
			out[name] = v
		}
	}
	return out
}

// installSiblingModuleOutputs publishes module.* for later siblings and
// refreshes locals and data that read those outputs.
func (e *Evaluator) installSiblingModuleOutputs(
	ctx context.Context,
	evalCtx *hcl.EvalContext,
	scope *ModuleScope,
	data *moduleData,
	moduleOutputs map[string]cty.Value,
) {
	e.installModuleOutputs(ctx, evalCtx, scope, data, moduleOutputs)
}

// isReportableModuleEvalError excludes a missing local source, which the module
// parser already reports, and a canceled or expired context, which a scan
// cancellation raises for every call still in flight.
func isReportableModuleEvalError(err error) bool {
	return !errors.Is(err, ErrModuleNotEvaluated) && !errors.Is(err, fs.ErrNotExist) &&
		!errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded)
}

// resolveModuleDir resolves a call's source; a local source is looked up
// through the caller's filesystem (its view, if any).
func (e *Evaluator) resolveModuleDir(
	ctx context.Context, fsys vfs.FS, callerDir, packageRoot, source, version, callerFile, moduleName string,
) (dir, childPackageRoot string, ok bool) {
	if fsys == nil {
		fsys = e.fsys
	}
	if tfmodules.LooksLikeLocalModuleSource(source) {
		if packageRoot == "" {
			dir, _, err := tfmodules.LocalModuleDirWithContext(ctx, fsys, callerDir, source)
			return dir, "", err == nil
		}
		localDir := resolveLocalDir(callerDir, source)
		confined, resolveErr := resolver.ResolvePathWithinRoot(ctx, packageRoot, localDir)
		return confined, packageRoot, resolveErr == nil
	}
	if e.remoteResolver != nil {
		return e.remoteResolver(source, version, callerFile, moduleName)
	}
	return "", "", false
}

// declaredResourceTypes returns the resource types a module declares, the
// variables injecting its resources can change.
func declaredResourceTypes(resourceBlocks []*hclsyntax.Block) map[string]struct{} {
	types := make(map[string]struct{}, len(resourceBlocks))
	for _, rb := range resourceBlocks {
		if len(rb.Labels) >= 2 {
			types[rb.Labels[0]] = struct{}{}
		}
	}
	return types
}

func bodyReadsResource(body *hclsyntax.Body, types map[string]struct{}) bool {
	for _, attr := range body.Attributes {
		if readsResource(attr.Expr, types) {
			return true
		}
	}
	for _, block := range body.Blocks {
		if bodyReadsResource(block.Body, types) {
			return true
		}
	}
	return false
}

func readsResource(expr hclsyntax.Expression, types map[string]struct{}) bool {
	if len(types) == 0 {
		return false
	}
	for _, traversal := range expr.Variables() {
		if _, ok := types[traversal.RootName()]; ok {
			return true
		}
	}
	return false
}

// evalResourceBlocks evaluates resource blocks (count/for_each expanded when known).
func (e *Evaluator) evalResourceBlocks(
	ctx context.Context,
	resourceBlocks []*hclsyntax.Block,
	evalCtx *hcl.EvalContext,
	addr string,
	chain *callChain,
	inputs *fileInputs,
) []ResolvedResource {
	resources := make([]ResolvedResource, 0, len(resourceBlocks))
	for _, rb := range resourceBlocks {
		resources = append(resources, e.expandBlock(ctx, rb, evalCtx, addr, chain, false, inputs.forBody(rb.Body))...)
	}
	return resources
}

// expandBlock emits zero, one, or N instances of a resource or data block;
// known count/for_each get count.index / each.* in a child context; unknown
// expansion uses one placeholder instance.
func (e *Evaluator) expandBlock(
	ctx context.Context,
	rb *hclsyntax.Block,
	evalCtx *hcl.EvalContext,
	addr string,
	chain *callChain,
	data bool,
	inputs *fileInputs,
) []ResolvedResource {
	if len(rb.Labels) < 2 {
		return nil
	}
	typeName, resName := rb.Labels[0], rb.Labels[1]

	// Attributes that ignore each/count evaluate identically in every instance.
	memo := newInvariantMemo()
	memo.static = e.static
	views := e.fileViews(ctx, evalCtx, rb.Body, inputs)
	// A body that reads neither count nor each decodes alike in each instance,
	// so its instances share one decoded value.
	var shared any
	share := e.decoder != nil && !e.static.readsCountOrEach(rb.Body)

	makeOne := func(name string, child *hcl.EvalContext) ResolvedResource {
		// Only attribution of module resources and data evaluation read the
		// iteration, so the resource instances of the root module do not keep it.
		var iteration map[string]cty.Value
		if child != evalCtx && (addr != "" || data) {
			iteration = child.Variables
		}
		state := &bodyState{memo: memo, dynamic: &dynamicRecorder{}}
		state.setFileInputs(views)
		attrs := e.evalBodyWith(ctx, rb.Body, child, nil, state)
		decoded := shared
		if e.decoder != nil && decoded == nil && e.speculative == 0 {
			decoded = e.decoder(rb, views.context(child, rb.TypeRange.Filename))
			if share {
				shared = decoded
			}
		}
		return ResolvedResource{
			Decoded:       decoded,
			Type:          typeName,
			Name:          name,
			Attributes:    attrs,
			DynamicCounts: state.dynamic.counts,
			documentScope: state.document,
			Body:          rb.Body,
			Iteration:     iteration,
			DefinedIn:     rb.TypeRange.Filename,
			DefLine:       rb.TypeRange.Start.Line,
			DefEndLine:    rb.Range().End.Line,
			DefColumn:     rb.TypeRange.Start.Column,
			DefEndColumn:  rb.Range().End.Column,
			ModuleAddress: addr,
			chain:         chain,
			Data:          data,
		}
	}

	if out, ok := e.expandCountInstances(ctx, rb, resName, evalCtx, makeOne, views); ok {
		return out
	}
	if out, ok := e.expandForEachInstances(ctx, rb, resName, evalCtx, makeOne, views); ok {
		return out
	}
	if e.admit(1) == admitNone {
		return nil
	}
	return []ResolvedResource{makeOne(resName, evalCtx)}
}

func (e *Evaluator) expandCountInstances(
	ctx context.Context,
	rb *hclsyntax.Block,
	resName string,
	evalCtx *hcl.EvalContext,
	makeOne func(string, *hcl.EvalContext) ResolvedResource,
	inputs *fileViews,
) ([]ResolvedResource, bool) {
	countAttr := rb.Body.Attributes["count"]
	if countAttr == nil {
		return nil, false
	}
	cv, diags := countAttr.Expr.Value(inputs.context(evalCtx, countAttr.SrcRange.Filename))
	n, read := e.readCount(cv, diags)
	switch read {
	case countIgnored:
		return nil, false
	case countUnknown, countInvalid:
		if e.admit(1) == admitNone {
			return nil, true
		}
		resource := unknownCountResource(resName, evalCtx, makeOne)
		resource.Invalid = read == countInvalid
		return []ResolvedResource{resource}, true
	}
	if n <= 0 {
		return nil, true
	}
	switch e.admit(n) {
	case admitNone:
		return nil, true
	case admitOne:
		resource := unknownCountResource(resName, evalCtx, makeOne)
		resource.OverBudget = true
		return []ResolvedResource{resource}, true
	}
	// Grown with append, never sized from n: an uncapped count from an
	// untrusted repository must not allocate before the scan can stop.
	out := make([]ResolvedResource, 0)
	for i := 0; i < n; i++ {
		if ctx.Err() != nil {
			break
		}
		child := evalCtx.NewChild()
		child.Variables = map[string]cty.Value{
			"count": cty.ObjectVal(map[string]cty.Value{
				"index": cty.NumberIntVal(int64(i)),
			}),
		}
		resource := makeOne(fmt.Sprintf("%s[%d]", resName, i), child)
		resource.InstanceKey = cty.NumberIntVal(int64(i))
		out = append(out, resource)
	}
	return out, true
}

// countRead is how readCount read a count.
type countRead int

const (
	countKnown countRead = iota
	countUnknown
	// countInvalid is a count Terraform refuses.
	countInvalid
	// countIgnored is a count an evaluator without a decoder expands as if
	// the block had none: a number that is not a whole number in int's range.
	countIgnored
)

// readCount reads cv, the value of a count whose evaluation gave diags. An
// evaluator with a decoder reads it as Terraform does: a count derived from a
// sensitive value is read, one of another type is converted to a number, and
// one that is not a whole number in the range of int, or is negative, is
// refused.
func (e *Evaluator) readCount(cv cty.Value, diags hcl.Diagnostics) (int, countRead) {
	strict := e.decoder != nil
	if strict {
		cv, _ = cv.Unmark()
		if converted, err := convert.Convert(cv, cty.Number); err == nil {
			cv = converted
		}
	}
	switch {
	case diags.HasErrors():
		return 0, countInvalid
	case !cv.IsKnown():
		return 0, countUnknown
	case cv.IsNull() || cv.Type() != cty.Number:
		return 0, countInvalid
	}
	var n int
	if err := gocty.FromCtyValue(cv, &n); err != nil || strict && n < 0 {
		if !strict {
			return 0, countIgnored
		}
		return 0, countInvalid
	}
	return n, countKnown
}

// unknownCountResource is the one instance of a block whose count is unknown,
// invalid or past the instance limit.
func unknownCountResource(
	resName string,
	evalCtx *hcl.EvalContext,
	makeOne func(string, *hcl.EvalContext) ResolvedResource,
) ResolvedResource {
	child := evalCtx.NewChild()
	child.Variables = map[string]cty.Value{
		"count": cty.ObjectVal(map[string]cty.Value{
			"index": cty.UnknownVal(cty.Number),
		}),
	}
	resource := makeOne(resName, child)
	resource.InstanceKey = cty.DynamicVal
	return resource
}

func (e *Evaluator) expandForEachInstances(
	ctx context.Context,
	rb *hclsyntax.Block,
	resName string,
	evalCtx *hcl.EvalContext,
	makeOne func(string, *hcl.EvalContext) ResolvedResource,
	inputs *fileViews,
) ([]ResolvedResource, bool) {
	feAttr := rb.Body.Attributes["for_each"]
	if feAttr == nil {
		return nil, false
	}
	fv, diags := feAttr.Expr.Value(inputs.context(evalCtx, feAttr.SrcRange.Filename))
	invalid := diags.HasErrors() || invalidForEach(fv)
	// The marks of a Tracer go on each.key and each.value of every instance.
	var marks cty.ValueMarks
	if !invalid {
		fv, marks = fv.Unmark()
	}
	// Only an evaluator with a decoder refuses a for_each Terraform refuses
	// that tfeval can expand, such as a set of numbers.
	if invalid && e.decoder != nil || diags.HasErrors() || !isForEachCollection(fv) {
		if e.admit(1) == admitNone {
			return nil, true
		}
		resource := unknownForEachResource(resName, evalCtx, makeOne)
		resource.Invalid = invalid
		return []ResolvedResource{resource}, true
	}
	if fv.LengthInt() == 0 {
		return nil, true
	}
	switch e.admit(fv.LengthInt()) {
	case admitNone:
		return nil, true
	case admitOne:
		resource := unknownForEachResource(resName, evalCtx, makeOne)
		resource.OverBudget = true
		return []ResolvedResource{resource}, true
	}
	return e.expandKnownForEachResources(ctx, fv, marks, resName, evalCtx, makeOne), true
}

func unknownForEachResource(
	resName string,
	evalCtx *hcl.EvalContext,
	makeOne func(string, *hcl.EvalContext) ResolvedResource,
) ResolvedResource {
	child := evalCtx.NewChild()
	child.Variables = map[string]cty.Value{
		"each": cty.ObjectVal(map[string]cty.Value{
			"key":   cty.UnknownVal(cty.String),
			"value": cty.UnknownVal(cty.DynamicPseudoType),
		}),
	}
	resource := makeOne(resName, child)
	resource.InstanceKey = cty.DynamicVal
	return resource
}

func (e *Evaluator) expandKnownForEachResources(
	ctx context.Context,
	fv cty.Value,
	marks cty.ValueMarks,
	resName string,
	evalCtx *hcl.EvalContext,
	makeOne func(string, *hcl.EvalContext) ResolvedResource,
) []ResolvedResource {
	if ctx.Err() != nil {
		return nil
	}
	// Grown with append, never sized from the collection: an uncapped for_each
	// from an untrusted repository must not allocate before the scan can stop.
	out := make([]ResolvedResource, 0)
	for it := fv.ElementIterator(); it.Next(); {
		if ctx.Err() != nil {
			break
		}
		k, kv := it.Element()
		keyStr := "__"
		if s, ok := ctyutil.ConcreteString(k); ok {
			keyStr = s
		}
		out = append(out, makeForEachResource(resName, keyStr, k, kv, marks, evalCtx, makeOne))
	}
	return out
}

func makeForEachResource(
	resName, keyStr string,
	key, value cty.Value,
	marks cty.ValueMarks,
	evalCtx *hcl.EvalContext,
	makeOne func(string, *hcl.EvalContext) ResolvedResource,
) ResolvedResource {
	child := evalCtx.NewChild()
	child.Variables = map[string]cty.Value{
		"each": cty.ObjectVal(map[string]cty.Value{
			"key":   key.WithMarks(marks),
			"value": value.WithMarks(marks),
		}),
	}
	res := makeOne(fmt.Sprintf("%s[%q]", resName, keyStr), child)
	res.InstanceKey = key
	if fe, ok := res.Attributes[metaArgForEach]; ok {
		res.Attributes[metaArgForEach] = instanceForEach(fe, keyStr, value)
	}
	return res
}

// instanceForEach narrows a resource's evaluated for_each to the element of one
// instance, as the instance sees it in Terraform: each instance kept the whole
// collection, so instance documents grew with the square of the instance count.
// Rules that read for_each only test that it is non-empty or walk the values
// each.value can take, which for one instance is its own value.
func instanceForEach(fe cty.Value, key string, value cty.Value) cty.Value {
	if !fe.IsKnown() || fe.IsNull() || fe.IsMarked() {
		return fe
	}
	ty := fe.Type()
	switch {
	case ty.IsMapType():
		return cty.MapVal(map[string]cty.Value{key: value})
	case ty.IsObjectType():
		return cty.ObjectVal(map[string]cty.Value{key: value})
	case ty.IsSetType():
		return cty.SetVal([]cty.Value{value})
	}
	return fe
}

// injectResourceRefs sets evalCtx.Variables[type][name] from resources, the
// attributes of each through tracer when it is not nil; returns true if changed.
// Count-expanded resources are exposed as ordered tuples so that x[0].attr resolves correctly;
// for_each-expanded resources as keyed objects so that x["k"].attr resolves correctly.
func injectResourceRefs(evalCtx *hcl.EvalContext, resources []ResolvedResource, referenced map[string][]string,
	tracer Tracer) bool {
	type instBucket struct {
		keys     []string
		attrs    []map[string]cty.Value
		isCount  bool
		expanded bool // true when any instance has brackets (count or for_each)
	}
	byType := make(map[string]map[string]*instBucket)
	for i := range resources {
		r := &resources[i]
		base, key, isCount, expanded := parseResourceInstanceKey(r.Name)
		if byType[r.Type] == nil {
			byType[r.Type] = make(map[string]*instBucket)
		}
		b := byType[r.Type][base]
		if b == nil {
			b = &instBucket{isCount: isCount, expanded: expanded}
			byType[r.Type][base] = b
		} else if expanded {
			b.expanded = true
		}
		b.keys = append(b.keys, key)
		attrs := withReferencedResourceAttrs(referenceAttributes(r.Attributes), referenced[r.Type+"."+base])
		if tracer != nil {
			attrs = tracer.Attributes(r, attrs)
		}
		b.attrs = append(b.attrs, attrs)
	}
	if len(byType) == 0 {
		return false
	}
	progress := false
	for typeName, nameMap := range byType {
		typeAttrs := make(map[string]cty.Value, len(nameMap))
		for baseName, b := range nameMap {
			typeAttrs[baseName] = buildInstanceCtyVal(b.keys, b.attrs, b.isCount, b.expanded)
		}
		newVal := cty.ObjectVal(typeAttrs)
		if existing, ok := evalCtx.Variables[typeName]; !ok || !equalValues(existing, newVal) {
			evalCtx.Variables[typeName] = newVal
			progress = true
		}
	}
	return progress
}

// Resource meta-arguments that expand a block into instances.
const (
	metaArgCount   = "count"
	metaArgForEach = "for_each"
)

// referenceAttributes drops the count and for_each meta-arguments, which
// Terraform does not expose on a resource instance. Every instance of a block
// carries the whole for_each collection, so keeping it made the reference value
// grow with the square of the instance count and comparing it, on every
// reference pass, sort each copy.
func referenceAttributes(attrs map[string]cty.Value) map[string]cty.Value {
	_, hasCount := attrs[metaArgCount]
	_, hasForEach := attrs[metaArgForEach]
	if !hasCount && !hasForEach {
		return attrs
	}
	out := make(map[string]cty.Value, len(attrs))
	for name, v := range attrs {
		if name != metaArgCount && name != metaArgForEach {
			out[name] = v
		}
	}
	return out
}

// buildInstanceCtyVal converts grouped resource instances into the cty value used for ref injection.
// Non-expanded resources become plain objects. Count resources become ordered tuples (x[0]).
// For_each resources become keyed objects (x["key"]), including the empty-string key case.
func buildInstanceCtyVal(keys []string, attrsSlice []map[string]cty.Value, isCount, expanded bool) cty.Value {
	if !expanded {
		// Plain (non-indexed) resource: expose as a simple attribute object.
		return objectOrEmpty(attrsSlice[0])
	}
	if isCount {
		type indexed struct {
			i     int
			attrs map[string]cty.Value
		}
		items := make([]indexed, len(keys))
		for i, k := range keys {
			n, _ := strconv.Atoi(k)
			items[i] = indexed{n, attrsSlice[i]}
		}
		sort.Slice(items, func(i, j int) bool { return items[i].i < items[j].i })
		elems := make([]cty.Value, len(items))
		for i, item := range items {
			elems[i] = objectOrEmpty(item.attrs)
		}
		return cty.TupleVal(elems)
	}
	// for_each: expose as object keyed by string keys so x["key"].attr resolves.
	// Empty-string keys ("") are valid Terraform for_each keys and are kept.
	kvs := make(map[string]cty.Value, len(keys))
	for i, k := range keys {
		kvs[k] = objectOrEmpty(attrsSlice[i])
	}
	if len(kvs) == 0 {
		return cty.EmptyObjectVal
	}
	return cty.ObjectVal(kvs)
}

// resolveVariables binds inputs to variables, falling back to the default then
// unknown, and conforms the value to the variable's type. A null input to a
// non-nullable variable takes the default, as in Terraform. Undeclared inputs
// are preserved only when allowUndeclared is true (root .tfvars compatibility);
// child module calls bind strictly to declared variables.
func (e *Evaluator) resolveVariables(
	varDecls map[string]variableDecl,
	inputs map[string]cty.Value,
	allowUndeclared bool,
) map[string]cty.Value {
	out := make(map[string]cty.Value, len(varDecls))
	for name, decl := range varDecls {
		v, ok := inputs[name]
		if ok && decl.nonNullable && v.IsNull() {
			ok = false
		}
		switch {
		case ok:
			v = decl.conform(v)
		case decl.def == nil:
			v = cty.UnknownVal(cty.DynamicPseudoType)
		default:
			def, diags := decl.def.Value(&hcl.EvalContext{Functions: e.funcs})
			if diags.HasErrors() {
				v = cty.UnknownVal(cty.DynamicPseudoType)
			} else {
				v = decl.conform(def)
			}
		}
		if e.decoder != nil && decl.sensitive {
			v = v.Mark(SensitiveMark)
		}
		if e.tracer != nil {
			v = e.tracer.Variable(v)
		}
		out[name] = v
	}
	if allowUndeclared {
		for name, v := range inputs {
			if _, declared := out[name]; !declared {
				out[name] = v
			}
		}
	}
	return out
}

func (e *Evaluator) evalRootModuleCalls(
	ctx context.Context,
	moduleBlocks []*hclsyntax.Block,
	scope *ModuleScope,
	evalCtx *hcl.EvalContext,
) []ResolvedModuleCall {
	out := make([]ResolvedModuleCall, 0, len(moduleBlocks))
	for _, block := range moduleBlocks {
		if len(block.Labels) != 1 || block.Body == nil {
			continue
		}
		views := e.fileViews(ctx, evalCtx, block.Body, scope.fileInputs)
		blockCtx := views.context(evalCtx, block.Body.SrcRange.Filename)
		if plan := moduleInstances(ctx, block, blockCtx); plan.Len() == 0 {
			out = append(out, ResolvedModuleCall{
				Name:      block.Labels[0],
				DefinedIn: block.TypeRange.Filename,
				Body:      block.Body,
				Disabled:  true,
			})
			continue
		}
		// When override.tf specifies source, project variable-backed arguments
		// onto that override document so base source and override args never mix.
		definedIn := block.TypeRange.Filename
		if srcAttr := block.Body.Attributes[metaArgSource]; srcAttr != nil && srcAttr.SrcRange.Filename != "" {
			definedIn = srcAttr.SrcRange.Filename
		}
		attrs := make(map[string]cty.Value, len(block.Body.Attributes))
		for name, attr := range block.Body.Attributes {
			if isModuleMetaAttr(name) || len(attr.Expr.Variables()) == 0 {
				continue
			}
			v := e.evalExpr(attr.Expr, blockCtx)
			if v != cty.NilVal {
				attrs[name] = v
			}
		}
		if len(attrs) == 0 {
			continue
		}
		state := &bodyState{}
		state.setFileInputs(views)
		r := &ResolvedResource{
			Attributes:    attrs,
			Body:          block.Body,
			Scope:         scope,
			documentScope: state.document,
			DefinedIn:     definedIn,
		}
		doc := AttributesToDocumentWithContext(ctx, r)
		if len(doc) == 0 {
			continue
		}
		out = append(out, ResolvedModuleCall{
			Name:      block.Labels[0],
			DefinedIn: definedIn,
			Body:      block.Body,
			Attrs:     doc,
		})
	}
	return out
}

const (
	metaArgSource    = "source"
	metaArgVersion   = "version"
	metaArgProviders = "providers"
)

func isModuleMetaAttr(name string) bool {
	switch name {
	case metaArgSource, metaArgVersion, metaArgCount, metaArgForEach, metaArgDependsOn, metaArgProviders:
		return true
	default:
		return false
	}
}

// resolveLocalsIncremental resolves the module's locals into local.*, reusing
// what an earlier resolution of the same module evaluation produced for the
// locals that read nothing that changed since. A local is re-evaluated when
// it reads the module's resources and they were re-injected, when it reads
// module outputs and they changed, or when it reads data, which the data
// refresh re-resolves out of band; everything else is a pure function of the
// module inputs and the locals reused before it, so its value cannot have
// changed. The classification is transitive, so a local reading one that is
// re-evaluated is re-evaluated after it, once, in dependency order.
func (e *Evaluator) resolveLocalsIncremental(
	scope *ModuleScope,
	base *hcl.EvalContext,
	resourcesChanged, modulesChanged bool,
) cty.Value {
	g := scope.localGraph
	members := g.order
	if scope.localCache == nil {
		scope.localCache = make(map[string]cty.Value, len(g.names))
	} else {
		members = make([]int, 0, len(g.order))
		for _, v := range g.order {
			deps := g.deps[v]
			// Data-reading locals are never reused: the data refresh re-resolves
			// them out of band, so the cache may hold a value older than data.*.
			if deps.data || (resourcesChanged && deps.resources) || (modulesChanged && deps.modules) {
				members = append(members, v)
			}
		}
	}
	e.resolveLocals(g, base, scope.localCache, members)
	return objectOrEmpty(scope.localCache)
}

// evalBody evaluates an HCL body into the shape produced by the Terraform parser.
// It passes no body state, so it never expands dynamic blocks: they are kept
// as written.
func (e *Evaluator) evalBody(
	ctx context.Context,
	body *hclsyntax.Body,
	evalCtx *hcl.EvalContext,
	skip map[string]bool,
) map[string]cty.Value {
	return e.evalBodyWith(ctx, body, evalCtx, skip, nil)
}

// bodyState carries what evaluating a resource body shares across its nested
// blocks: the memo of expressions that ignore the iteration, and how many
// blocks each dynamic block generated.
type bodyState struct {
	document *documentScope
	memo     *invariantMemo
	dynamic  *dynamicRecorder
	files    *fileViews
	// iterators are the iterator names of the dynamic blocks enclosing the body
	// being evaluated; expressions reading one of them vary between blocks.
	iterators []string
}

func (st *bodyState) setFileInputs(inputs *fileViews) {
	if inputs != nil {
		st.files = inputs
		st.document = &documentScope{files: inputs.views}
	}
}

type dynamicRecorder struct {
	counts DynamicCounts
}

// withoutMemo shares the dynamic counts but not the memo, for the as-written
// body of a dynamic block that is not expanded: it reads an iterator that
// nothing binds there, which is no reason to reuse its value elsewhere.
func (st *bodyState) withoutMemo() *bodyState {
	if st == nil {
		return nil
	}
	return &bodyState{dynamic: st.dynamic, document: st.document}
}

// inDynamic is the state for the content of a dynamic block binding iterator.
func (st *bodyState) inDynamic(iterator string, document *documentScope) *bodyState {
	if st == nil {
		return nil
	}
	names := make([]string, len(st.iterators), len(st.iterators)+1)
	copy(names, st.iterators)
	return &bodyState{memo: st.memo, dynamic: st.dynamic, document: document, iterators: append(names, iterator)}
}

func (e *Evaluator) evalBodyWith(
	ctx context.Context,
	body *hclsyntax.Body,
	evalCtx *hcl.EvalContext,
	skip map[string]bool,
	st *bodyState,
) map[string]cty.Value {
	out := make(map[string]cty.Value, len(body.Attributes)+len(body.Blocks))

	for name, attr := range body.Attributes {
		if skip[name] {
			continue
		}
		scoped := evalCtx
		if st != nil {
			scoped = st.files.context(evalCtx, attr.SrcRange.Filename)
		}
		out[name] = e.evalExprMemo(attr.Expr, scoped, st)
	}

	blocks := nestedBlocks{out: out}
	for _, b := range body.Blocks {
		if ctx.Err() != nil {
			break
		}
		if st != nil && dynamicblock.Is(b) {
			e.addDynamicBlocks(ctx, &blocks, b, st.files.context(evalCtx, b.TypeRange.Filename), st)
			continue
		}
		path := append([]string{b.Type}, b.Labels...)
		blocks.add(path, objectOrEmpty(e.evalBodyWith(ctx, b.Body, evalCtx, nil, st)))
	}
	blocks.flushAll()
	return out
}

// nestedBlocks adds the nested blocks of one body to out as addNestedBlock
// does, but collects the blocks of a repeated unlabeled type and builds their
// tuple once: rebuilding it per block made a body with n such blocks (written
// or generated by dynamic blocks) cost n^2.
type nestedBlocks struct {
	out map[string]cty.Value
	// pending holds, per key, the elements of the tuple out[key] will be set
	// to; out[key] is stale while the key is pending.
	pending map[string][]cty.Value
}

func (n *nestedBlocks) add(path []string, value cty.Value) {
	key := path[0]
	if len(path) > 1 {
		n.flush(key)
		addNestedBlock(n.out, path, value)
		return
	}
	if list, ok := n.pending[key]; ok {
		n.pending[key] = append(list, value)
		return
	}
	current, ok := n.out[key]
	if !ok {
		n.out[key] = value
		return
	}
	if n.pending == nil {
		n.pending = make(map[string][]cty.Value)
	}
	if current.Type().IsTupleType() {
		n.pending[key] = append(current.AsValueSlice(), value)
	} else {
		n.pending[key] = []cty.Value{current, value}
	}
}

func (n *nestedBlocks) flush(key string) {
	if list, ok := n.pending[key]; ok {
		n.out[key] = cty.TupleVal(list)
		delete(n.pending, key)
	}
}

func (n *nestedBlocks) flushAll() {
	for key := range n.pending {
		n.flush(key)
	}
}

// invariantMemo reuses the value of expressions that do not read each, count or
// a dynamic block's iterator across the instances of one resource block and the
// blocks its dynamic blocks generate, which share a parent context.
type invariantMemo struct {
	values map[hclsyntax.Expression]cty.Value
	varies map[hclsyntax.Expression]bool
	static *staticReads
}

func newInvariantMemo() *invariantMemo {
	return &invariantMemo{
		values: make(map[hclsyntax.Expression]cty.Value),
		varies: make(map[hclsyntax.Expression]bool),
	}
}

// readsCountOrEach reports whether an expression of body, or of a block in
// it, reads count or each.
func (s *staticReads) readsCountOrEach(body *hclsyntax.Body) bool {
	for _, a := range body.Attributes {
		for _, t := range s.variables(a.Expr) {
			if root := t.RootName(); root == rootEach || root == metaArgCount {
				return true
			}
		}
	}
	return slices.ContainsFunc(body.Blocks, func(b *hclsyntax.Block) bool { return s.readsCountOrEach(b.Body) })
}

// readsIteration reports whether expr reads each, count, or the iterator of an
// enclosing dynamic block. An expression sits in one place of the body, so its
// enclosing iterators, and with them the answer, never change.
func (m *invariantMemo) readsIteration(expr hclsyntax.Expression, iterators []string) bool {
	if v, ok := m.varies[expr]; ok {
		return v
	}
	reads := false
	for _, t := range m.static.variables(expr) {
		root := t.RootName()
		if root == rootEach || root == metaArgCount || slices.Contains(iterators, root) {
			reads = true
			break
		}
	}
	m.varies[expr] = reads
	return reads
}

func (e *Evaluator) evalExprMemo(expr hclsyntax.Expression, ctx *hcl.EvalContext, st *bodyState) cty.Value {
	if st == nil || st.memo == nil || st.memo.readsIteration(expr, st.iterators) {
		return e.evalExpr(expr, ctx)
	}
	if v, ok := st.memo.values[expr]; ok {
		return v
	}
	// Preserve the object-length fast path before memo keys walk the inputs.
	v, ok := evalLength(expr, ctx)
	if !ok {
		v = e.memoizedValue(expr, ctx, e.evalExpr)
	}
	st.memo.values[expr] = v
	return v
}

func addNestedBlock(out map[string]cty.Value, path []string, value cty.Value) {
	key := path[0]
	if len(path) == 1 {
		if current, ok := out[key]; ok {
			if current.Type().IsTupleType() {
				out[key] = cty.TupleVal(append(current.AsValueSlice(), value))
			} else {
				out[key] = cty.TupleVal([]cty.Value{current, value})
			}
		} else {
			out[key] = value
		}
		return
	}

	nested := map[string]cty.Value{}
	if current, ok := out[key]; ok && current.Type().IsObjectType() {
		nested = current.AsValueMap()
	}
	addNestedBlock(nested, path[1:], value)
	out[key] = objectOrEmpty(nested)
}

// evalExpr evaluates an expression, returning unknown for what it cannot
// resolve.
func (e *Evaluator) evalExpr(expr hclsyntax.Expression, ctx *hcl.EvalContext) cty.Value {
	if v, ok := evalLength(expr, ctx); ok {
		return v
	}
	v, diags := expr.Value(ctx)
	if diags.HasErrors() {
		return partial.WithUnknownRefs(expr, ctx)
	}
	return v
}

// evalLength evaluates a one-argument length call once. Object length comes from
// the type, because calling the function walks the object to look for marks.
func evalLength(expr hclsyntax.Expression, ctx *hcl.EvalContext) (cty.Value, bool) {
	call, ok := expr.(*hclsyntax.FunctionCallExpr)
	if !ok || call.Name != "length" || call.ExpandFinal || len(call.Args) != 1 {
		return cty.NilVal, false
	}
	v, diags := call.Args[0].Value(ctx)
	if diags.HasErrors() {
		return partial.WithUnknownRefs(expr, ctx), true
	}
	if v.Type().IsObjectType() && !v.IsNull() {
		if !v.IsKnown() {
			return cty.UnknownVal(cty.Number), true
		}
		return cty.NumberIntVal(int64(len(v.Type().AttributeTypes()))), true
	}
	got, err := tffunctions.LengthFunc.Call([]cty.Value{v})
	if err != nil {
		return partial.WithUnknownRefs(expr, ctx), true
	}
	return got, true
}

// preliminaryModuleOutputs fills module.* for sibling refs. Its instance and
// cycle-stop effects are speculative and rolled back; memoized native results
// retain their own effects for publication if selected by the main pass.
func (e *Evaluator) preliminaryModuleOutputs(
	ctx context.Context,
	moduleBlocks []*hclsyntax.Block,
	reads []siblingReads,
	evalCtx *hcl.EvalContext,
	scope *ModuleScope,
	dir, rootDir, packageRoot, addr string,
	chain *callChain,
	visiting map[string]bool,
) map[string]cty.Value {
	// Speculative snapshots must never share an accumulated committed prefix.
	// Each pre-pass gets its own append-only buffer; cached ranges retain that
	// buffer, while nested pre-passes restore their caller's buffer on return.
	// The main pass expands the same instances again, and counts them then.
	instancesBefore, watermarkBefore, expandedBefore := e.instances, e.instanceWatermark, e.expanded
	e.instances, e.instanceWatermark = nil, 0
	effects := e.evaluation.beginEffects()
	defer func() {
		e.instances, e.instanceWatermark, e.expanded = instancesBefore, watermarkBefore, expandedBefore
		e.evaluation.finishEffects(effects, e.notEvaluatedDirs, false)
	}()

	out := map[string]cty.Value{}
	tmpVisiting := make(map[string]bool, len(visiting))
	for k, v := range visiting {
		tmpVisiting[k] = v
	}
	// Each call sees the outputs of the calls before it in this pre-pass, so
	// that its inputs resolve to the same values that the main evaluation loop
	// will compute — this keeps cache keys consistent. The pre-pass publishes
	// module.* only, so a call reading a few named outputs is given just those,
	// and module.* is rebuilt only for a call reading it as a whole or reading
	// as many outputs as it holds. The caller publishes the complete object
	// once the loop is done.
	stale := false
	for blockIndex, mb := range moduleBlocks {
		callCtx := evalCtx
		switch r := &reads[blockIndex]; {
		case len(out) == 0:
		case r.wholeModule || len(r.modules) >= len(out):
			if stale {
				evalCtx.Variables["module"] = cty.ObjectVal(out)
				stale = false
			}
		case len(r.modules) > 0:
			callCtx = evalCtx.NewChild()
			callCtx.Variables = map[string]cty.Value{blockTypeModule: namedObject(out, r.modules)}
		}
		if ctx.Err() != nil {
			return out
		}
		call, plan, ok := e.expandCall(ctx, scope.fsys, mb, callCtx, dir, packageRoot)
		if !ok {
			continue
		}
		site := call.site(scope)
		// Grown with append, never sized from plan.Len(): an uncapped count
		// panics in make before the loop can check the context.
		outs := make([]cty.Value, 0)
		for i := range plan.Len() {
			if ctx.Err() != nil {
				break
			}
			instance := plan.At(i)
			modInputs := e.evalBody(ctx, mb.Body, instance.ctx, reservedModuleAttrs)
			instanceSite := site
			instanceSite.InstanceKey = instance.key
			if instance.unknownKey {
				instanceSite.InstanceKey = cty.DynamicVal
			}
			instanceSite.Invalid, instanceSite.OverBudget = instance.invalid, instance.overBudget
			childChain := chain.append(&instanceSite)
			_, childOuts, err := e.evaluateChain(
				ctx, call.dir, rootDir, call.packageRoot, modInputs, instance.address(addr, call.label), childChain,
				tmpVisiting, &directorySet{},
			)
			if err == nil {
				outs = append(outs, objectOrEmpty(childOuts))
				continue
			}
			// The failure is the same for every instance of the call; the rest
			// of the outputs stay unknown.
			outs = append(outs, cty.NilVal)
			break
		}
		if value, ok := moduleOutputsValue(plan, outs); ok {
			out[call.label] = value
			stale = true
		}
	}
	return out
}
