package kustomize

import (
	"context"
	"errors"
	"io/fs"
	"path/filepath"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/DataDog/datadog-iac-scanner/pkg/logger"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
	"gopkg.in/yaml.v3"
	"sigs.k8s.io/kustomize/api/krusty"
	"sigs.k8s.io/kustomize/api/resmap"
	"sigs.k8s.io/kustomize/api/types"
)

const (
	// rootTimeout bounds one render. Run cannot be canceled: on expiry its
	// result is abandoned and the renderer stops rendering.
	rootTimeout = 30 * time.Second
	// PhaseTimeout bounds all the renders of a scan.
	PhaseTimeout = 60 * time.Second
)

// runLock serializes renders: krusty.Run resets process-wide OpenAPI state.
var runLock = &renderLock{changed: make(chan struct{})}

// renderLock is held by one render at a time. A render abandoned at its
// deadline keeps it until its run returns; the renders waiting for it, or
// arriving meanwhile, fail fast instead.
type renderLock struct {
	mu    sync.Mutex
	owner *lockOwner
	// changed is closed, and replaced, when the owner releases the lock or is
	// abandoned.
	changed chan struct{}
}

type lockOwner struct{ abandoned bool }

// acquire takes the lock, waiting for a live owner until ctx ends or
// deadline passes; an abandoned owner fails it at once. Both are checked
// before every grant, so a release does not win over an ended wait.
func (l *renderLock) acquire(ctx context.Context, deadline time.Time) *lockOwner {
	wait := time.NewTimer(time.Until(deadline))
	defer wait.Stop()
	for {
		if ctx.Err() != nil || time.Now().After(deadline) {
			return nil
		}
		l.mu.Lock()
		if l.owner == nil {
			l.owner = &lockOwner{}
			l.mu.Unlock()
			return l.owner
		}
		abandoned, changed := l.owner.abandoned, l.changed
		l.mu.Unlock()
		if abandoned {
			return nil
		}
		select {
		case <-changed:
		case <-ctx.Done():
			return nil
		case <-wait.C:
			return nil
		}
	}
}

// release frees the lock o holds.
func (l *renderLock) release(o *lockOwner) { l.change(o, func() { l.owner = nil }) }

// abandon marks o abandoned while it still holds the lock; once it released
// it, abandoning changes nothing, so a late abandonment never marks the next
// owner.
func (l *renderLock) abandon(o *lockOwner) { l.change(o, func() { o.abandoned = true }) }

func (l *renderLock) change(o *lockOwner, f func()) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.owner != o {
		return
	}
	f()
	close(l.changed)
	l.changed = make(chan struct{})
}

// RenderError tells why a root did not render. It carries only a category
// and a redacted detail: Kustomize error text may echo secret input and is
// dropped.
type RenderError struct {
	// Reason is the category (a Reason* constant); Detail the redacted
	// specifics, for diagnostics (see redactedDetail); Stack the stack of a
	// panic.
	Reason string
	Detail string
	Stack  []byte
}

func (e *RenderError) Error() string { return "kustomize render failed: " + e.Reason }

// Result is one rendered root.
type Result struct {
	Root string
	// Documents are the rendered resources, attributed to their source files.
	Documents []model.ResolvedHelm
	// Reads are the files the render consumed, sorted.
	Reads []string
	// LoadedDirs maps each kustomization read to the directories it was loaded
	// from, which differ from its own when it is a symlink.
	LoadedDirs map[string][]string
	// MappingFailures counts documents whose source document was not found;
	// Unmapped lists them.
	MappingFailures int
	Unmapped        []UnmappedObject
	// RunNs is the time krusty spent building the ResMap; MapNs the time
	// mapping and attribution took afterwards.
	RunNs, MapNs time.Duration
	// graphSteps counts the steps the load graph walks took.
	graphSteps int
	// inflated are the manifests of the charts the render inflated.
	inflated map[string][]byte
	// located is what the objects of the marked render carried, and marks
	// the markers it stamped (see markers); located is nil when it did not
	// complete.
	marks   *markers
	located *locations
}

// UnmappedObject is a rendered object not mapped to its source, by why: one
// of the Unmapped reasons, and the file it comes from, when the render read
// it. Its identity is not kept: a replacement may copy data into its kind,
// name, namespace or origin annotation, and a chart may template them from
// its values. Kind is kept only when a document of File declares it, or for a
// generated object, the built-in generator's kind.
type UnmappedObject struct {
	Reason, Kind, File string
}

// Reasons an object is not mapped to its source.
const (
	UnmappedNoOrigin       = "no_origin"
	UnmappedNoDocument     = "no_source_document"
	UnmappedNoEntry        = "generator_entry_not_matched"
	UnmappedSharedDocument = "source_shared_with_another_object"
)

// unmapped records that an object is not mapped to its source.
func (res *Result) unmapped(reason, kind, file string) {
	res.MappingFailures++
	res.Unmapped = append(res.Unmapped, UnmappedObject{Reason: reason, Kind: kind, File: file})
}

// Renderer renders the kustomizations of one scan. Its methods are safe for
// concurrent use; renders run one at a time.
type Renderer struct {
	fsys             vfs.FS
	confine          string
	cache            *sourceCache
	mu               sync.Mutex
	dead             bool
	safetyNetTripped bool
	deadline         time.Time
	docs             map[string][]sourceDoc
	nodes            map[string][]*yaml.Node
	timeout          time.Duration
	// stamps are the markers its renders share.
	stamps *stampRegistry
	// mapHook, set only by tests, runs before each rendered object is
	// mapped, with its rendered name: it stands in for a panic in mapping
	// that no known input causes.
	mapHook func(name string)
}

// NewRenderer returns a renderer reading through fsys, never outside confine.
// maxFileBytes is the size above which a file is refused unread.
func NewRenderer(fsys vfs.FS, confine string, maxFileBytes int64) *Renderer {
	if fsys == nil {
		fsys = vfs.Default()
	}
	if abs, err := fsys.Abs(confine); err == nil {
		confine = abs
	}
	if resolved, err := vfs.RealPath(fsys, confine); err == nil {
		confine = resolved
	}
	return &Renderer{
		fsys:    fsys,
		confine: filepath.Clean(confine),
		cache: &sourceCache{
			files:    map[string][]byte{},
			kusts:    map[string]*types.Kustomization{},
			maxFile:  maxFileBytes,
			resolved: map[string]string{},
		},
		deadline: time.Now().Add(PhaseTimeout),
		docs:     map[string][]sourceDoc{},
		nodes:    map[string][]*yaml.Node{},
		timeout:  rootTimeout,
		stamps:   newStampRegistry(),
	}
}

// BoundedRead returns a read function confined to the renderer root: paths
// outside it (symlinks resolved) are refused, only regular files are served,
// and the per-file and cumulative size budgets apply. The planner and the
// renderer's root preparation share it so no repository read bypasses the
// bounds and nothing can block before the render watchdog.
func (r *Renderer) BoundedRead() func(string) ([]byte, error) {
	a := &adapter{fsys: r.fsys, root: r.confine, cache: r.cache, reads: map[string]struct{}{}}
	return func(p string) ([]byte, error) {
		lookup, abs, ok := a.resolveBoth(p)
		if !ok {
			return nil, fs.ErrNotExist
		}
		return a.loadForPlan(abs, lookup)
	}
}

// Plan plans the roots among dirs within the renderer's phase budget, which
// planning shares with the renders. When the budget or ctx ends first it
// returns no roots and the error: nothing is rendered, everything is scanned
// as written. Only the budget tripping, not caller cancellation, trips the
// safety net.
func (r *Renderer) Plan(ctx context.Context, dirs, chartRoots []string) ([]PlannedRoot, error) {
	r.mu.Lock()
	phase := r.deadline
	r.mu.Unlock()
	planCtx, cancel := context.WithDeadline(ctx, phase)
	defer cancel()
	roots, err := Plan(planCtx, dirs, chartRoots, r.BoundedRead(), r.Canonical)
	if err != nil && ctx.Err() == nil {
		r.tripSafetyNet()
	}
	return roots, err
}

// Canonical returns the absolute, symlink-free form of p when it lies inside
// the confinement root, and whether it does. The planner uses it so a
// dependency reached through a symlink matches the directory discovered by
// its real path, and nothing outside the repository is ever matched or read.
func (r *Renderer) Canonical(p string) (string, bool) {
	a := &adapter{fsys: r.fsys, root: r.confine, cache: r.cache, reads: map[string]struct{}{}}
	return a.resolve(p)
}

// Source returns the original bytes of a file a render consumed.
func (r *Renderer) Source(path string) ([]byte, bool) {
	r.cache.mu.Lock()
	defer r.cache.mu.Unlock()
	b, ok := r.cache.files[path]
	return b, ok
}

// Kustomization returns the decoded kustomization file at path, if served.
func (r *Renderer) Kustomization(path string) (*types.Kustomization, bool) {
	r.cache.mu.Lock()
	defer r.cache.mu.Unlock()
	k, ok := r.cache.kusts[path]
	return k, ok && k != nil
}

// dropNodes drops the decoded documents of the render that ended.
func (r *Renderer) dropNodes() {
	r.mu.Lock()
	r.nodes = map[string][]*yaml.Node{}
	r.mu.Unlock()
}

// Release drops the cached source bytes.
func (r *Renderer) Release() {
	r.cache.mu.Lock()
	r.cache.files = map[string][]byte{}
	r.cache.inflated, r.cache.inflatedFiles = nil, nil
	r.cache.mu.Unlock()
	r.mu.Lock()
	r.docs = map[string][]sourceDoc{}
	r.nodes = map[string][]*yaml.Node{}
	r.mu.Unlock()
}

// SafetyNetTripped reports whether any render exceeded its root or phase
// deadline. Caller cancellation, ordinary render errors, and a render rejected
// because another renderer's abandoned lock owner held the process-wide lock
// do not trip it. It remains true for the lifetime of the renderer once tripped.
func (r *Renderer) SafetyNetTripped() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.safetyNetTripped
}

func (r *Renderer) tripSafetyNet() {
	r.mu.Lock()
	r.safetyNetTripped = true
	r.mu.Unlock()
}

type runOutcome struct {
	m   resmap.ResMap
	a   *adapter
	err error
	// prepErr fails the root before Kustomize runs; root and kustFile are the
	// confined root and its kustomization file.
	prepErr        error
	root, kustFile string
	runNs          time.Duration
}

// prepareAndRun resolves and prepares root, then runs Kustomize on it.
func (r *Renderer) prepareAndRun(ctx context.Context, a *adapter, root string, deadline time.Time) runOutcome {
	abs, ok := resolveRoot(a, root)
	if !ok {
		return runOutcome{prepErr: &RenderError{Reason: ReasonValidation}}
	}
	if a.marks == nil {
		// Planned here, under the render's watchdog: planning reads the tree.
		a.marks = newMarkers(r.stamps, r.planAlone(ctx, abs, deadline))
	}
	kustFile, err := r.prepareRoot(a, abs, deadline)
	if err != nil {
		return runOutcome{prepErr: err}
	}
	if ctx.Err() != nil || time.Now().After(deadline) {
		return runOutcome{prepErr: &RenderError{Reason: ReasonTimeout}}
	}
	start := time.Now()
	out := run(a, abs)
	out.root, out.kustFile, out.runNs = abs, kustFile, time.Since(start)
	return out
}

// Render renders the kustomization directory root. plan is the root as the
// planner planned it with its siblings; nil plans it alone. A root the plan
// skips renders unstamped: no object is mapped to a document. One
// remaining-budget deadline covers preparation, execution and mapping: a
// root started near the phase deadline gets only what is left of it, and scan
// cancellation aborts the render.
func (r *Renderer) Render(ctx context.Context, root string, plan *PlannedRoot) (*Result, error) {
	if ctx.Err() != nil {
		return nil, &RenderError{Reason: ReasonTimeout}
	}

	owner, phase := r.acquireRenderLock(ctx)
	if owner == nil {
		return nil, &RenderError{Reason: ReasonTimeout}
	}
	// One absolute deadline covers preparation, execution and mapping, from
	// when the render holds the lock: a root started near the phase deadline
	// gets only what is left of it.
	budget := time.Until(phase)
	if budget > r.timeout {
		budget = r.timeout
	}
	deadline := time.Now().Add(budget)
	// The adapter's own context ends with the root's deadline, so a render that
	// was abandoned starts no more charts; the render's other checks keep ctx.
	adapterCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	// What rules see is what Kustomize renders from the repository's files.
	a := r.newAdapter(adapterCtx, newMarkers(r.stamps, nil))
	out, err := r.runUntilDeadline(ctx, owner, a, root, deadline)
	if err != nil {
		return nil, err
	}
	return r.completeRender(ctx, a, &out, r.locate(ctx, adapterCtx, root, plan, &out, deadline), deadline)
}

// locate renders root again with markers and reads where its objects came
// from; nil when that render does not complete. It only ever adds lines:
// markers may change what Kustomize builds, so its objects are never scanned.
// It has half of what is left of the root's budget, waiting for the lock and
// reading the markers included, so the other half maps the render rules see.
// Running out is no render timeout: the run, which cannot be canceled, keeps
// the lock until it returns and later roots wait for it, so the renderer
// keeps rendering. Its reads fail once its context ends, so it returns soon.
func (r *Renderer) locate(ctx, adapterCtx context.Context, root string, plan *PlannedRoot, plain *runOutcome,
	deadline time.Time) *locations {
	if plain.prepErr != nil || plain.err != nil || plan != nil && plan.Skip != "" || r.isDead() {
		return nil
	}
	deadline = time.Now().Add(time.Until(deadline) / 2)
	adapterCtx, cancel := context.WithDeadline(adapterCtx, deadline)
	defer cancel()
	owner := runLock.acquire(ctx, deadline)
	if owner == nil {
		return nil
	}
	var marks *markers
	if plan != nil {
		marks = newMarkers(r.stamps, plan)
	}
	a := r.newAdapter(adapterCtx, marks)
	// Reading the markers is watched with the run: an object near the
	// deadline never takes from the time left to map.
	done := make(chan *locations, 1)
	go func() {
		out := r.prepareAndRun(ctx, a, root, deadline)
		runLock.release(owner)
		if out.prepErr != nil || out.err != nil || a.marks.off {
			done <- nil
			return
		}
		done <- newLocations(a.marks, out.m, deadline)
	}()
	timer := time.NewTimer(time.Until(deadline))
	defer timer.Stop()
	select {
	case located := <-done:
		return located
	case <-timer.C:
		return nil
	case <-ctx.Done():
		runLock.abandon(owner)
		r.kill()
		return nil
	}
}

func (r *Renderer) isDead() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.dead
}

func (r *Renderer) newAdapter(ctx context.Context, marks *markers) *adapter {
	return &adapter{fsys: r.fsys, root: r.confine, cache: r.cache, reads: map[string]struct{}{}, ctx: ctx, marks: marks}
}

// planAlone plans root alone, for a render that was not planned with its
// siblings; nil when the plan ends early.
func (r *Renderer) planAlone(ctx context.Context, root string, deadline time.Time) *PlannedRoot {
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	roots, err := Plan(ctx, []string{root}, nil, r.BoundedRead(), r.Canonical)
	if err != nil || len(roots) != 1 {
		return nil
	}
	return &roots[0]
}

func (r *Renderer) acquireRenderLock(ctx context.Context) (*lockOwner, time.Time) {
	r.mu.Lock()
	phase := r.deadline
	phaseExpired := time.Now().After(phase)
	dead := r.dead || phaseExpired
	if phaseExpired && ctx.Err() == nil {
		r.safetyNetTripped = true
	}
	r.mu.Unlock()
	if dead {
		return nil, phase
	}
	owner := runLock.acquire(ctx, phase)
	if owner == nil && ctx.Err() == nil && time.Now().After(phase) {
		r.tripSafetyNet()
	}
	return owner, phase
}

func (r *Renderer) runUntilDeadline(
	ctx context.Context,
	owner *lockOwner,
	a *adapter,
	root string,
	deadline time.Time,
) (runOutcome, error) {
	done := make(chan runOutcome, 1)
	go func() {
		out := r.prepareAndRun(ctx, a, root, deadline)
		runLock.release(owner)
		done <- out
	}()
	// The absolute root deadline bounds preparation and execution alike.
	timer := time.NewTimer(time.Until(deadline))
	defer timer.Stop()
	select {
	case out := <-done:
		return out, nil
	case <-timer.C:
		runLock.abandon(owner)
		// Cancellation takes precedence when both select signals are ready.
		r.recordDeadlineTimeout(ctx, &RenderError{Reason: ReasonTimeout})
		r.kill()
	case <-ctx.Done():
		runLock.abandon(owner)
		r.kill()
	}
	return runOutcome{}, &RenderError{Reason: ReasonTimeout}
}

func (r *Renderer) completeRender(
	ctx context.Context,
	a *adapter,
	out *runOutcome,
	located *locations,
	deadline time.Time,
) (*Result, error) {
	if out.prepErr != nil {
		r.recordDeadlineTimeout(ctx, out.prepErr)
		return nil, out.prepErr
	}
	if out.err != nil {
		reason := a.reason
		switch {
		case reason != "":
		case a.listsMissingFile():
			reason = ReasonMissingFile
		default:
			reason = ReasonRenderError
		}
		if reason == ReasonTimeout {
			r.recordDeadlineTimeout(ctx, &RenderError{Reason: reason})
		}
		return nil, &RenderError{Reason: reason, Detail: redactedDetail(out.err)}
	}
	res := &Result{Root: out.root, Reads: sortedKeys(a.reads), LoadedDirs: a.loaded, RunNs: out.runNs, inflated: a.virtual,
		marks: a.marks, located: located}
	if located != nil {
		res.marks = located.marks
	}
	mapStart := time.Now()
	// The documents decoded for the objects of one render are not kept for the next.
	defer r.dropNodes()
	if err := r.mapRecovered(ctx, res, out.m, out.kustFile, deadline); err != nil {
		// Abandon the result so its files fall back to the raw scan; past the
		// phase deadline or once the scan is canceled, stop rendering.
		if isTimeout(err) {
			r.recordDeadlineTimeout(ctx, err)
			r.kill()
		}
		return nil, err
	}
	res.MapNs = time.Since(mapStart)
	return res, nil
}

// mapRecovered maps the objects of a render, failing the root instead of the
// scan when mapping panics: it feeds repository input to Kustomize's resource
// map, JSON patch decoding and kyaml. The render lock is already released, and
// every cache mapping fills is written whole or not at all.
func (r *Renderer) mapRecovered(ctx context.Context, res *Result, m resmap.ResMap, rootKust string,
	deadline time.Time) (err error) {
	defer func() {
		if p := recover(); p != nil {
			err = &RenderError{Reason: ReasonPanic, Detail: panicDetail(p), Stack: debug.Stack()}
		}
	}()
	return r.mapResources(ctx, res, m, rootKust, deadline)
}

func (r *Renderer) recordDeadlineTimeout(ctx context.Context, err error) {
	if ctx.Err() == nil && isTimeout(err) {
		r.tripSafetyNet()
	}
}

func isTimeout(err error) bool {
	var re *RenderError
	return errors.As(err, &re) && re.Reason == ReasonTimeout
}

// resolveRoot confines root and checks Kustomize reads it as a directory.
// Kustomize parses the root as a git URL before it consults the adapter: a
// relative root (MemFS keeps paths as pushed) must be plain and local.
func resolveRoot(a *adapter, root string) (string, bool) {
	abs, ok := a.resolve(root)
	local := filepath.IsAbs(abs) || strings.HasPrefix(filepath.ToSlash(abs), "/") || isPlainLocalPath(abs)
	return abs, ok && local
}

func (r *Renderer) kill() {
	r.mu.Lock()
	r.dead = true
	r.mu.Unlock()
}

// prepareRoot loads and validates the root kustomization and builds the copy
// served in its place, with origin annotations enabled. The probe goes through
// the confined resolve: a symlinked root kustomization pointing outside is
// never stat-ed, let alone read.
func (r *Renderer) prepareRoot(a *adapter, root string, deadline time.Time) (string, error) {
	if time.Now().After(deadline) {
		return "", &RenderError{Reason: ReasonTimeout}
	}
	var kustFile, kustLookup string
	for _, n := range KustomizationFileNames {
		lookup, abs, _, ok := a.statAt(filepath.Join(root, n))
		if !ok {
			continue
		}
		if kustFile != "" {
			return "", &RenderError{Reason: ReasonRenderError}
		}
		kustFile, kustLookup = abs, lookup
	}
	if kustFile == "" {
		return "", &RenderError{Reason: ReasonMissingFile}
	}
	content, err := a.load(kustFile, kustLookup, true)
	if err != nil {
		reason := a.reason
		if reason == "" {
			reason = ReasonMissingFile
		}
		return "", &RenderError{Reason: reason}
	}
	a.rootDir = root
	a.recordLoadedDir(kustFile, root)
	if content, err = a.inflate(kustFile, content); err != nil {
		reason := a.reason
		if reason == "" {
			reason = ReasonRenderError
		}
		return "", &RenderError{Reason: reason}
	}
	cp := withOriginAnnotations(content)
	if cp == nil {
		return "", &RenderError{Reason: ReasonValidation}
	}
	if k, ok := a.cache.kustomization(kustFile); ok {
		cp = a.marks.stampGenerators(kustFile, k, cp)
	}
	a.rootKust, a.rootCopy = kustFile, cp
	return kustFile, nil
}

func run(a *adapter, root string) (out runOutcome) {
	out.a = a
	// Kustomize logs var values through the standard logger (refvar); they may
	// be secrets. Its direct stderr writes are constant deprecation notices.
	defer logger.SilenceStdLog()()
	defer func() {
		if p := recover(); p != nil {
			out.m, out.err = nil, errors.New("kustomize panicked")
		}
	}()
	opts := krusty.MakeDefaultOptions()
	opts.LoadRestrictions = types.LoadRestrictionsNone
	opts.PluginConfig = types.DisabledPluginConfig()
	out.m, out.err = krusty.MakeKustomizer(opts).Run(a, root)
	return out
}

func sortedKeys(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
