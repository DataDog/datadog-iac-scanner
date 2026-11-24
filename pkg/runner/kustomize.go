package runner

import (
	"context"
	"errors"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/DataDog/datadog-iac-scanner/internal/scanstate"
	"github.com/DataDog/datadog-iac-scanner/pkg/engine/provider"
	"github.com/DataDog/datadog-iac-scanner/pkg/logger"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/resolver/kustomize"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
)

type kustomizeRenderer interface {
	BoundedRead() func(string) ([]byte, error)
	Canonical(string) (string, bool)
	Render(context.Context, string) (*kustomize.Result, error)
	SafetyNetTripped() bool
	Release()
}

var newKustomizeRenderer = func(fsys vfs.FS, confine string, maxFileBytes int64) kustomizeRenderer {
	return kustomize.NewRenderer(fsys, confine, maxFileBytes)
}

// renderKustomizeRoots renders the top-level kustomizations of a disk scan,
// stores their documents for the Kubernetes parsers and returns files without
// those the successful renders consumed. Anything not rendered is scanned raw.
//
// Roots render and store one after the other; Kustomize serializes
// Run anyway, and storing per root keeps one root's documents in memory.
func renderKustomizeRoots(ctx context.Context, settings *provider.KustomizeSettings, chartRoots []string,
	services []*Service, files []provider.InventoryFile, scanID string,
	openAPIResolveReferences bool, maxResolverDepth int) []provider.InventoryFile {
	if settings == nil || len(settings.Roots) == 0 {
		return files
	}
	k8s := kubernetesServices(services)
	if len(k8s) == 0 {
		return files
	}
	contextLogger := logger.FromContext(ctx)
	start := time.Now()
	phaseCtx, cancel := context.WithTimeout(ctx, kustomize.PhaseTimeout)
	defer cancel()

	listed, dirs, charts, repo, err := kustomizeInputPaths(phaseCtx, settings, chartRoots, files)
	if err != nil {
		markKustomizePlanningTimeout(ctx, phaseCtx)
		if kustomizePhaseTimedOut(ctx, phaseCtx) {
			contextLogger.Warn().Msg("Kustomize planning deadline exceeded; files remain scanned as written")
		}
		return files
	}
	renderer := newKustomizeRenderer(vfs.Default(), repo, settings.MaxFileBytes)
	defer renderer.Release()
	// The planner reads through the renderer's confined, regular-file-only,
	// bounded reader and canonicalizes every path through it: no repository
	// read bypasses the render's bounds and nothing outside is matched.
	plan, err := kustomize.PlanContext(phaseCtx, dirs, charts, renderer.BoundedRead(), renderer.Canonical)
	if err != nil {
		markKustomizePlanningTimeout(ctx, phaseCtx)
		if kustomizePhaseTimedOut(ctx, phaseCtx) {
			contextLogger.Warn().Msg("Kustomize planning deadline exceeded; files remain scanned as written")
		}
		return files
	}

	consumed := map[string]struct{}{}
	reasons := map[string]int{}
	stats := kustomizeStats{}
	planDone := time.Now()
	for _, root := range plan {
		if phaseCtx.Err() != nil {
			markKustomizePlanningTimeout(ctx, phaseCtx)
			break
		}
		rel := renderRootPath(repo, root.Dir)
		renderStart := time.Now()
		res, resFiles, reads, skip := renderPlannedRoot(phaseCtx, renderer, root, rel, listed, settings.Scope)
		stats.renderNs += time.Since(renderStart)
		if skip != "" {
			reasons[skip]++
			contextLogger.Debug().Msgf("Kustomize root '%s' not rendered: %s", rel, skip)
			continue
		}
		stats.rendered++
		stats.mappingFailures += res.MappingFailures
		stats.runNs += res.RunNs
		stats.mapNs += res.MapNs
		if !storeRenderedKustomizeRoot(ctx, phaseCtx, rel, services, k8s, listed, consumed,
			resFiles, reads, scanID, openAPIResolveReferences, maxResolverDepth, &stats) {
			markKustomizePlanningTimeout(ctx, phaseCtx)
			break
		}
	}
	markKustomizePlanningTimeout(ctx, phaseCtx)
	safetyNetTripped := renderer.SafetyNetTripped() ||
		kustomizePhaseTimedOut(ctx, phaseCtx)
	for _, s := range k8s {
		s.kustomizeSources = nil
		s.recordKustomizeSafetyNet(ctx, safetyNetTripped)
	}
	logKustomizeSummary(ctx, stats.rendered, stats.docs, stats.mappingFailures,
		reasons, safetyNetTripped, time.Since(start), stats.runNs, stats.mapNs, stats.storeNs, planDone.Sub(start))

	return withoutConsumedFiles(files, consumed)
}

func storeRenderedKustomizeRoot(ctx, phaseCtx context.Context, rel string, services, k8s []*Service,
	listed map[string]string, consumed map[string]struct{}, files model.ResolvedFiles, reads []string,
	scanID string, openAPIResolveReferences bool, maxResolverDepth int, stats *kustomizeStats) bool {
	if phaseCtx.Err() != nil {
		return false
	}
	// Once a root rendered within its budget, finish filtering and storing it
	// under the scan context, then consume its complete read set. A phase
	// timeout must not leave a partly stored root paired with raw inputs.
	if filter := k8s[0].RenderedFileFilter; filter != nil {
		files = withoutExcludedFiles(ctx, filter, rel, files)
	}
	stats.docs += len(files.File)
	storeStart := time.Now()
	for _, service := range k8s {
		service.storeResolvedFiles(ctx, files, model.KindKUSTOMIZE, scanID, openAPIResolveReferences, maxResolverDepth)
	}
	stats.storeNs += time.Since(storeStart)
	for _, path := range reads {
		if kustomize.IsKustomizationFile(filepath.Base(path)) ||
			isKubernetesPlatform(sharedFilePlatform(services, listed[path])) {
			consumed[path] = struct{}{}
		}
	}
	return true
}

func markKustomizePlanningTimeout(parent, phase context.Context) {
	if kustomizePhaseTimedOut(parent, phase) {
		scanstate.MarkKustomizeSafetyNet(phase)
	}
}

func kustomizePhaseTimedOut(parent, phase context.Context) bool {
	return phase.Err() == context.DeadlineExceeded && parent.Err() == nil
}

// kustomizeStats aggregates the per-root counters of a render phase.
type kustomizeStats struct {
	rendered, docs, mappingFailures int
	renderNs, storeNs, runNs, mapNs time.Duration
}

// kustomizeInputPaths maps every scanned file and root to its absolute path.
func kustomizeInputPaths(ctx context.Context, settings *provider.KustomizeSettings, chartRoots []string,
	files []provider.InventoryFile) (listed map[string]string, dirs, charts []string, repo string, err error) {
	listed = make(map[string]string, len(files))
	for _, f := range files {
		if err := ctx.Err(); err != nil {
			return nil, nil, nil, "", err
		}
		listed[absPath(f.Path)] = f.Path
	}
	for _, d := range settings.Roots {
		if err := ctx.Err(); err != nil {
			return nil, nil, nil, "", err
		}
		dirs = append(dirs, absPath(d))
	}
	for _, c := range chartRoots {
		if err := ctx.Err(); err != nil {
			return nil, nil, nil, "", err
		}
		charts = append(charts, absPath(c))
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, nil, "", err
	}
	return listed, dirs, charts, absPath(settings.RepoPath), nil
}

// renderPlannedRoot renders one planned root and returns its stored files plus
// the files the render read; skip is the reason the root was not rendered.
func renderPlannedRoot(ctx context.Context, renderer kustomizeRenderer, root kustomize.PlannedRoot, rel string,
	listed map[string]string, scope *provider.PathFilter) (res kustomize.Result, files model.ResolvedFiles, reads []string, skip string) {
	if root.Skip != "" {
		return kustomize.Result{}, model.ResolvedFiles{}, nil, root.Skip
	}
	r, err := renderer.Render(ctx, root.Dir)
	if err != nil {
		var re *kustomize.RenderError
		reason := kustomize.ReasonRenderError
		if errors.As(err, &re) {
			reason = re.Reason
		}
		return kustomize.Result{}, model.ResolvedFiles{}, nil, reason
	}
	res = *r
	files = rootFileList(&res, rel, listed, scope)
	return res, files, r.Reads, ""
}

// rootFileList turns a rendered result into the resolved files stored for the
// Kubernetes services, rewriting paths to their listed names. A document whose
// source file is out of the scan scope (gitignored, excluded, or outside
// only) is dropped: the raw scan would never scan it. A source merely absent
// from the inventory for extension reasons stays — the inventory skips
// extensionless files, the scan scope does not.
func rootFileList(res *kustomize.Result, rel string, listed map[string]string, scope *provider.PathFilter) model.ResolvedFiles {
	resFiles := model.ResolvedFiles{File: make([]model.ResolvedHelm, 0, len(res.Documents))}
	for i := range res.Documents {
		d := &res.Documents[i]
		d.Kustomize.RenderRoot = rel
		p, listedPath := listed[d.FileName]
		known := *d
		if listedPath {
			known.FileName = p
		}
		if scope != nil && scope.ExcludesAny(known.KnownPaths()...) {
			continue
		}
		if listedPath {
			d.FileName = p
		}
		resFiles.File = append(resFiles.File, *d)
	}
	return resFiles
}

// withoutConsumedFiles drops the inventory files read by a successful render.
func withoutConsumedFiles(files []provider.InventoryFile, consumed map[string]struct{}) []provider.InventoryFile {
	if len(consumed) == 0 {
		return files
	}
	kept := files[:0]
	for _, f := range files {
		if _, ok := consumed[absPath(f.Path)]; !ok {
			kept = append(kept, f)
		}
	}
	return kept
}

func kubernetesServices(services []*Service) []*Service {
	var out []*Service
	for _, s := range services {
		if s.Parser.Parsers.GetKind() == model.KindYAML && containsPlatformFold(s.Parser.Platform, "kubernetes") {
			out = append(out, s)
		}
	}
	return out
}

func isKubernetesPlatform(platform string) bool {
	return strings.EqualFold(platform, "kubernetes") || strings.EqualFold(platform, "knative")
}

func absPath(p string) string {
	if abs, err := filepath.Abs(p); err == nil {
		p = abs
	}
	if resolved, err := filepath.EvalSymlinks(p); err == nil {
		return resolved
	}
	return filepath.Clean(p)
}

// renderRootPath is dir relative to repo, slash-separated, "." for repo.
func renderRootPath(repo, dir string) string {
	rel, err := filepath.Rel(repo, dir)
	if err != nil {
		return filepath.ToSlash(dir)
	}
	return filepath.ToSlash(rel)
}

func logKustomizeSummary(ctx context.Context, rendered, docs, mappingFailures int,
	reasons map[string]int, safetyNetTripped bool, took, runNs, mapNs, storeNs, planNs time.Duration) {
	contextLogger := logger.FromContext(ctx)
	keys := make([]string, 0, len(reasons))
	for k := range reasons {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	ev := contextLogger.Info().Int("roots_rendered", rendered).Int("documents", docs).
		Int("mapping_failures", mappingFailures).
		Int64("render_ms", took.Milliseconds()).
		Int64("plan_ms", planNs.Milliseconds()).
		Int64("krusty_ms", runNs.Milliseconds()).
		Int64("mapping_ms", mapNs.Milliseconds()).
		Int64("store_ms", storeNs.Milliseconds())
	for _, k := range keys {
		ev = ev.Int("skipped_"+k, reasons[k])
	}
	ev.Msg("Kustomize roots rendered")
	if safetyNetTripped {
		contextLogger.Warn().Msg("Kustomize rendering safety net tripped; some roots are scanned as written")
	} else if n := reasons[kustomize.ReasonRenderError] + reasons[kustomize.ReasonTimeout]; n > 0 {
		contextLogger.Warn().Msgf("%d Kustomize roots could not be rendered; their files are scanned as written", n)
	}
}
