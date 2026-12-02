package kustomize

import (
	"context"
	"errors"
	"io/fs"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/DataDog/datadog-iac-scanner/pkg/logger"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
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

// RenderError tells why a root did not render. It carries only a category:
// Kustomize error text may echo secret input and is dropped.
type RenderError struct{ Reason string }

func (e *RenderError) Error() string { return "kustomize render failed: " + e.Reason }

// Result is one rendered root.
type Result struct {
	Root string
	// Documents are the rendered resources, attributed to their source files.
	Documents []model.ResolvedHelm
	// Reads are the files the render consumed, sorted.
	Reads []string
	// Requested are the paths the render asked for as it spelled them, which
	// differ from Reads where it went through a symlink.
	Requested []string
	// RequestedDirs are the directories it looked into, as it spelled them.
	RequestedDirs []string
	// LoadedDirs maps each kustomization read to the directories it was loaded
	// from, which differ from its own when it is a symlink.
	LoadedDirs map[string][]string
	// MappingFailures counts documents whose source document was not found.
	MappingFailures int
	// RunNs is the time krusty spent building the ResMap; MapNs the time
	// mapping and attribution took afterwards.
	RunNs, MapNs time.Duration
	// graphSteps counts the steps the load graph walks took.
	graphSteps int
}

// Renderer renders the kustomizations of one scan. Its methods are safe for
// concurrent use; renders run one at a time.
type Renderer struct {
	fsys    vfs.FS
	confine string
	cache   *sourceCache
	mu      sync.Mutex
	// renderMu keeps one render, from preparation to mapping, from another's:
	// a render of a deployed directory shows its amended kustomization to the
	// mapping through amended.
	renderMu         sync.Mutex
	dead             bool
	safetyNetTripped bool
	deadline         time.Time
	docs             map[string][]sourceDoc
	timeout          time.Duration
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
		timeout:  rootTimeout,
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

// DiscoveryRead returns a reader with BoundedRead's limits for the files that
// say what is deployed: declarations, override and ignore files. They are
// never served to a build, so they are not kept in the shared cache and are
// charged to a budget of their own: discovery cannot take the room a render
// needs.
func (r *Renderer) DiscoveryRead() func(string) ([]byte, error) {
	a := &adapter{fsys: r.fsys, root: r.confine, cache: r.cache, reads: map[string]struct{}{}}
	return func(p string) ([]byte, error) {
		lookup, abs, ok := a.resolveBoth(p)
		if !ok {
			return nil, fs.ErrNotExist
		}
		return a.loadForDiscovery(abs, lookup)
	}
}

// Exists reports whether p exists inside the confinement root.
func (r *Renderer) Exists(p string) bool {
	a := &adapter{fsys: r.fsys, root: r.confine, cache: r.cache, reads: map[string]struct{}{}}
	_, info, ok := a.stat(p)
	return ok && info != nil
}

// Glob matches a pattern in its last element inside the confinement root.
func (r *Renderer) Glob(pattern string) ([]string, error) {
	a := &adapter{fsys: r.fsys, root: r.confine, cache: r.cache, reads: map[string]struct{}{}}
	return a.Glob(pattern)
}

// ListDir lists a directory inside the confinement root.
func (r *Renderer) ListDir(p string) ([]fs.DirEntry, error) {
	a := &adapter{fsys: r.fsys, root: r.confine, cache: r.cache, reads: map[string]struct{}{}}
	lookup, _, ok := a.resolveBoth(p)
	if !ok {
		return nil, fs.ErrNotExist
	}
	return r.fsys.ReadDir(lookup)
}

// Plan plans the roots among dirs within the renderer's phase budget, which
// planning shares with the renders. When the budget or ctx ends first it
// returns no roots and the error: nothing is rendered, everything is scanned
// as written. Only the budget tripping, not caller cancellation, trips the
// safety net.
func (r *Renderer) Plan(ctx context.Context, dirs, chartRoots []string,
	find func(files RepoFiles, plain func(string) bool) []Deployment, artifact *FluxArtifact) ([]PlannedRoot, error) {
	r.mu.Lock()
	phase := r.deadline
	r.mu.Unlock()
	planCtx, cancel := context.WithDeadline(ctx, phase)
	defer cancel()
	var deployed *Deployed
	if find != nil {
		// The artifact goes in with the files, so the planner bounds the walks
		// discovery starts by discovery's share of the budget.
		deployed = &Deployed{Find: find, Files: RepoFiles{Read: r.DiscoveryRead(), Exists: r.Exists, Glob: r.Glob, Artifact: artifact}}
	}
	roots, err := Plan(planCtx, dirs, chartRoots, deployed, r.BoundedRead(), r.Canonical)
	if err != nil && ctx.Err() == nil {
		r.tripSafetyNet()
	}
	return roots, err
}

// PhaseDeadline is when the render phase, planning included, ends.
func (r *Renderer) PhaseDeadline() time.Time {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.deadline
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

// Kustomization returns the decoded kustomization file at path, if served. The
// root of a deployed directory is the one its render was served: with the
// deployment's edits applied.
func (r *Renderer) Kustomization(path string) (*types.Kustomization, bool) {
	r.cache.mu.Lock()
	defer r.cache.mu.Unlock()
	if k, ok := r.cache.amended[path]; ok {
		return k, true
	}
	k, ok := r.cache.kusts[path]
	return k, ok && k != nil
}

// Release drops the cached source bytes.
func (r *Renderer) Release() {
	r.cache.mu.Lock()
	r.cache.files = map[string][]byte{}
	r.cache.mu.Unlock()
	r.mu.Lock()
	r.docs = map[string][]sourceDoc{}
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
	kustFile, err := r.prepareRoot(a, abs, deadline)
	if err != nil {
		return runOutcome{prepErr: err}
	}
	if ctx.Err() != nil || time.Now().After(deadline) {
		return runOutcome{prepErr: &RenderError{Reason: ReasonTimeout}}
	}
	start := time.Now()
	out := run(a, abs)
	if out.err == nil && a.edits != nil {
		out.m, out.err = a.edits.applyAfterBuild(out.m)
	}
	out.root, out.kustFile, out.runNs = abs, kustFile, time.Since(start)
	return out
}

// Render renders the kustomization directory root. closure carries the plan's
// verified per-directory affixes; nil falls back to deriving them from the
// render graph. One remaining-budget deadline covers preparation, execution
// and mapping: a root started near the phase deadline gets only what is left
// of it, and scan cancellation aborts the render.
func (r *Renderer) Render(ctx context.Context, root string, closure map[string]Affixes) (*Result, error) {
	return r.render(ctx, root, closure, nil, nil)
}

// RenderDeployed renders the kustomization directory root as an Argo CD
// Application or a Flux Kustomization deploys it: with its kustomization
// amended by edits. closure must be the plan of that amended kustomization.
// hidden, when set, is the view of the repository the tool builds from: a path
// it reports is absent for the build, as a file a Flux artifact leaves out is.
func (r *Renderer) RenderDeployed(ctx context.Context, root string, closure map[string]Affixes, edits *Edits,
	hidden func(path string, isDir bool) bool) (*Result, error) {
	return r.render(ctx, root, closure, edits, hidden)
}

func (r *Renderer) render(ctx context.Context, root string, closure map[string]Affixes, edits *Edits,
	hidden func(path string, isDir bool) bool) (*Result, error) {
	r.renderMu.Lock()
	defer r.renderMu.Unlock()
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
	a := &adapter{fsys: r.fsys, root: r.confine, cache: r.cache, reads: map[string]struct{}{}, edits: edits, hidden: hidden}
	out, err := r.runUntilDeadline(ctx, owner, a, root, deadline)
	if err != nil {
		return nil, err
	}
	if a.rootAmended != nil {
		r.cache.mu.Lock()
		r.cache.amended = map[string]*types.Kustomization{a.rootKust: a.rootAmended}
		r.cache.mu.Unlock()
		defer func() {
			r.cache.mu.Lock()
			r.cache.amended = nil
			r.cache.mu.Unlock()
		}()
	}
	return r.completeRender(ctx, a, &out, closure, deadline)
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
	closure map[string]Affixes,
	deadline time.Time,
) (*Result, error) {
	if out.prepErr != nil {
		r.recordDeadlineTimeout(ctx, out.prepErr)
		return nil, out.prepErr
	}
	if out.err != nil {
		reason := a.reason
		if reason == "" {
			reason = ReasonRenderError
		}
		if reason == ReasonTimeout {
			r.recordDeadlineTimeout(ctx, &RenderError{Reason: reason})
		}
		return nil, &RenderError{Reason: reason}
	}
	res := &Result{
		Root: out.root, Reads: sortedKeys(a.reads), Requested: sortedKeys(a.asked), RequestedDirs: sortedKeys(a.askedDirs),
		LoadedDirs: a.loaded, RunNs: out.runNs,
	}
	mapStart := time.Now()
	if err := r.mapResources(ctx, res, out.m, out.kustFile, closure, deadline); err != nil {
		// Abandon the result so its files fall back to the raw scan; past the
		// phase deadline or once the scan is canceled, stop rendering.
		if isTimeout(err) {
			r.recordDeadlineTimeout(ctx, err)
			r.kill()
		}
		return nil, err
	}
	if a.edits != nil {
		for i := range res.Documents {
			if k := res.Documents[i].Kustomize; k != nil {
				k.Writers = a.edits.writtenAfterBuild(k.Writers)
			}
		}
	}
	res.MapNs = time.Since(mapStart)
	return res, nil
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
	// The kustomization on disk is validated unless the tool builds another
	// one in its place, which is validated instead: Flux's generator drops what
	// it does not know of the one on disk.
	replaced := a.edits != nil && len(a.edits.Kustomization) > 0
	content, err := a.load(kustFile, kustLookup, !replaced)
	if err != nil {
		reason := a.reason
		if reason == "" {
			reason = ReasonMissingFile
		}
		return "", &RenderError{Reason: reason}
	}
	if replaced {
		// The kustomization the tool builds is served in place of the one
		// on disk, held to the same rules.
		amended, err := a.edits.kustomization()
		if err != nil || validateKustomization(amended) != nil {
			return "", &RenderError{Reason: ReasonValidation}
		}
		content = a.edits.Kustomization
		a.rootAmended = amended
	}
	cp := withOriginAnnotations(content)
	if cp == nil {
		return "", &RenderError{Reason: ReasonValidation}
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
	if a.edits != nil && a.edits.RootOnly {
		opts.LoadRestrictions = types.LoadRestrictionsRootOnly
	}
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
