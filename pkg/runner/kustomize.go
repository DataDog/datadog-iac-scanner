package runner

import (
	"context"
	"errors"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/DataDog/datadog-iac-scanner/pkg/engine/provider"
	"github.com/DataDog/datadog-iac-scanner/pkg/logger"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/resolver/kustomize"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
)

// renderKustomizeRoots renders the top-level kustomizations of a disk scan,
// stores their documents for the Kubernetes parsers and returns files without
// those the successful renders consumed. Anything not rendered is scanned raw.
//
// A root that is not rendered, because it failed, exceeded its time budget or
// the phase's, is scanned as written and its findings are not bound to a
// render root. A scan that times out on a root therefore reports different
// identities for the same objects than one that finishes: failing closed to the
// raw scan keeps coverage, and the identity differs by design.
//
// Roots render and store one after the other; Kustomize serializes
// Run anyway, and storing per root keeps one root's documents in memory.
func renderKustomizeRoots(ctx context.Context, settings *provider.KustomizeSettings, chartRoots []string,
	services []*Service, files []provider.InventoryFile, scanID string,
	maxResolverDepth int) []provider.InventoryFile {
	if settings == nil || len(settings.Roots) == 0 {
		return files
	}
	k8s := kubernetesServices(services)
	if len(k8s) == 0 {
		return files
	}
	contextLogger := logger.FromContext(ctx)
	start := time.Now()

	listed, dirs, charts, repo := kustomizeInputPaths(settings, chartRoots, files)
	renderer := kustomize.NewRenderer(vfs.Default(), repo, settings.MaxFileBytes)
	defer renderer.Release()
	// The planner reads through the renderer's confined, regular-file-only,
	// bounded reader and canonicalizes every path through it: no repository
	// read bypasses the render's bounds and nothing outside is matched.
	// The Flux artifact's ignore files are read within the phase budget, the
	// first time a Flux deployment needs them.
	phaseCtx, cancelPhase := context.WithDeadline(ctx, renderer.PhaseDeadline())
	defer cancelPhase()
	artifact := kustomize.NewFluxArtifact(phaseCtx, repo, renderer.Canonical, renderer.DiscoveryRead(), renderer.ListDir)
	deployed := func(files kustomize.RepoFiles, plain func(string) bool) []kustomize.Deployment {
		return kustomize.Deployments(repo, settings.DeployedCandidates, settings.RepoURL, files, plain)
	}
	plan, planErr := renderer.Plan(ctx, dirs, charts, deployed, artifact)
	if planErr != nil {
		contextLogger.Debug().Msgf("Kustomize planning stopped, scanning as written: %v", planErr)
	}

	consumed := newConsumption()
	reasons := map[string]int{}
	stats := kustomizeStats{}
	planDone := time.Now()
	labels := renderRootLabels(repo, plan)
	// The directories whose own root rendered: their deployments planned as
	// fallbacks are not rendered. A directory's own root comes first.
	renderedDirs := map[string]bool{}
	for i := range plan {
		root := &plan[i]
		rel := labels[i]
		if root.Fallback && renderedDirs[root.Dir] {
			continue
		}
		renderStart := time.Now()
		res, resFiles, reads, skip := renderPlannedRoot(ctx, renderer, root, rel, listed, settings.Scope, artifact)
		stats.renderNs += time.Since(renderStart)
		if skip != "" {
			reasons[skip]++
			contextLogger.Debug().Msgf("Kustomize root '%s' not rendered: %s", rel, skip)
			consumed.unrendered(root)
			continue
		}
		if root.Deployed == nil {
			renderedDirs[root.Dir] = true
		}
		stats.rendered++
		stats.mappingFailures += res.MappingFailures
		stats.runNs += res.RunNs
		stats.mapNs += res.MapNs
		if f := k8s[0].RenderedFileFilter; f != nil {
			// The same scope rule as the root's own: a document answers to its
			// render root as well as to its sources.
			kept := resFiles.File[:0]
			for i := range resFiles.File {
				if !f.ExcludesAny(resFiles.File[i].KnownPaths()...) {
					kept = append(kept, resFiles.File[i])
				}
			}
			resFiles.File = kept
		}
		stats.docs += len(resFiles.File)
		storeStart := time.Now()
		for _, s := range k8s {
			s.storeResolvedFiles(ctx, resFiles, model.KindKUSTOMIZE, scanID, maxResolverDepth)
		}
		stats.storeNs += time.Since(storeStart)
		consumed.rendered(services, listed, renderer.GeneratorInputs(reads, res.LoadedDirs), reads, res.Documents, resFiles.File)
	}
	safetyNetTripped := renderer.SafetyNetTripped()
	for _, s := range k8s {
		s.kustomizeSources = nil
		s.recordKustomizeSafetyNet(ctx, safetyNetTripped)
	}
	logKustomizeSummary(ctx, stats.rendered, stats.docs, stats.mappingFailures,
		reasons, safetyNetTripped, time.Since(start), stats.runNs, stats.mapNs, stats.storeNs, planDone.Sub(start))

	return consumed.without(files)
}

// kustomizeStats aggregates the per-root counters of a render phase.
type kustomizeStats struct {
	rendered, docs, mappingFailures int
	renderNs, storeNs, runNs, mapNs time.Duration
}

// kustomizeInputPaths maps every scanned file and root to its absolute path.
func kustomizeInputPaths(settings *provider.KustomizeSettings, chartRoots []string,
	files []provider.InventoryFile) (listed map[string]string, dirs, charts []string, repo string) {
	listed = make(map[string]string, len(files))
	for _, f := range files {
		listed[absPath(f.Path)] = f.Path
	}
	for _, d := range settings.Roots {
		dirs = append(dirs, absPath(d))
	}
	for _, c := range chartRoots {
		charts = append(charts, absPath(c))
	}
	return listed, dirs, charts, absPath(settings.RepoPath)
}

// renderPlannedRoot renders one planned root and returns its stored files plus
// the files the render read; skip is the reason the root was not rendered.
// A Flux deployment is built from its source's artifact: what the artifact
// lacks is absent for the build, as it is for kustomize-controller.
func renderPlannedRoot(ctx context.Context, renderer *kustomize.Renderer, root *kustomize.PlannedRoot, rel string,
	listed map[string]string, scope *provider.PathFilter, artifact *kustomize.FluxArtifact) (res kustomize.Result,
	files model.ResolvedFiles, reads []string, skip string) {
	if root.Skip != "" {
		return kustomize.Result{}, model.ResolvedFiles{}, nil, root.Skip
	}
	var r *kustomize.Result
	var err error
	if root.Deployed != nil {
		var hidden func(string, bool) bool
		if root.Deployed.Flux {
			hidden = artifact.Hidden(root.Deployed.SourceIgnore)
		}
		r, err = renderer.RenderDeployed(ctx, root.Dir, root.Closure, &root.Deployed.Edits, hidden)
	} else {
		r, err = renderer.Render(ctx, root.Dir, root.Closure)
	}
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

// renderRootLabels names the planned roots in the results: the directory, with
// the declaration that deploys it when that changes what the directory builds,
// as the same directory may be a root of its own too. Two roots never share a
// label, which is the identity of their documents in storage: roots a
// declaring file name leaves alike are told apart by the declaring object, then
// by the object's place in its file.
func renderRootLabels(repo string, plan []kustomize.PlannedRoot) []string {
	labels := make([]string, len(plan))
	count := func(level int) map[string]int {
		counts := map[string]int{}
		for i := range plan {
			counts[renderRootLabel(repo, &plan[i], level)]++
		}
		return counts
	}
	counts := []map[string]int{count(0), count(1)}
	for i := range plan {
		root := &plan[i]
		labels[i] = renderRootLabel(repo, root, len(counts))
		for level, c := range counts {
			if c[renderRootLabel(repo, root, level)] == 1 {
				labels[i] = renderRootLabel(repo, root, level)
				break
			}
		}
	}
	return labels
}

// renderRootLabel is the label of a root at a level of detail: 0 names the
// declaring file, 1 adds the declaring object, 2 the object's place in its file.
func renderRootLabel(repo string, root *kustomize.PlannedRoot, level int) string {
	rel := renderRootPath(repo, root.Dir)
	d := root.Deployed
	if d == nil || (level == 0 && d.Edits.IsZero()) {
		return rel
	}
	by := renderRootPath(repo, d.Declaration)
	if level >= 1 && d.Object != "" {
		by += ": " + d.Object
	}
	if level >= 2 {
		by += ", document " + strconv.Itoa(d.Document+1)
	}
	return rel + " (deployed by " + by + ")"
}

// rootPaths lists the render root with its kustomization, as the scan scope
// names them. A rendered document answers to them as well as to its sources in
// every path filter: under only-paths either one in scope keeps the document,
// and any of them excluded drops it, as for every file known by several paths.
func rootPaths(root string, k *model.KustomizeAttribution) []string {
	paths := []string{root}
	if k != nil && len(k.Chain) > 0 {
		rootKust := k.Chain[0]
		paths = append(paths, rootKust)
		// A kustomization that is a symlink is known by the path the scan was
		// pointed at as well as by the file it resolves to.
		for _, name := range kustomize.KustomizationFileNames {
			if lexical := filepath.Join(root, name); absPath(lexical) == rootKust && lexical != rootKust {
				paths = append(paths, lexical)
			}
		}
	}
	return paths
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
		d.Kustomize.SourcePaths = append(d.Kustomize.SourcePaths, rootPaths(res.Root, d.Kustomize)...)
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

// droppedSources returns the canonical source files that produced rendered
// documents of which none was stored, because scope or the rendered-file filter
// dropped them all. Such a file is left to the raw scan, which applies its own
// scope: consuming it would lose the coverage the render did not provide, as
// when an ignored symlink renders a target that is itself in scope. A read file
// that produced no document, like a patch, is not listed.
func droppedSources(produced, stored []model.ResolvedHelm) map[string]struct{} {
	canonical := map[string]string{}
	resolve := func(name string) string {
		if c, ok := canonical[name]; ok {
			return c
		}
		c := absPath(name)
		canonical[name] = c
		return c
	}
	kept := make(map[string]struct{}, len(stored))
	for i := range stored {
		kept[resolve(stored[i].FileName)] = struct{}{}
	}
	dropped := map[string]struct{}{}
	for i := range produced {
		p := resolve(produced[i].FileName)
		if _, ok := kept[p]; !ok {
			dropped[p] = struct{}{}
		}
	}
	return dropped
}

// consumption tracks which inventory files the renders replace in the raw scan.
type consumption struct {
	// read holds the files a successful render read and that stand for
	// themselves in it; delivered those of them a stored document came from.
	read, delivered map[string]struct{}
	// shared holds the directories of the roots that were not rendered, and
	// sharedFiles the manifests they list directly.
	shared, sharedFiles map[string]struct{}
}

func newConsumption() *consumption {
	return &consumption{
		read:        map[string]struct{}{},
		delivered:   map[string]struct{}{},
		shared:      map[string]struct{}{},
		sharedFiles: map[string]struct{}{},
	}
}

// unrendered records a root that was not rendered: what it reads stays in the
// raw scan unless a render delivered it.
func (c *consumption) unrendered(root *kustomize.PlannedRoot) {
	c.shared[absPath(root.Dir)] = struct{}{}
	for dir := range root.Closure {
		c.shared[absPath(dir)] = struct{}{}
	}
	for file := range root.Files {
		c.sharedFiles[absPath(file)] = struct{}{}
	}
}

// rendered records the files a successful render replaces: the kustomizations
// and the Kubernetes files it read, except those it drops by scope and those a
// generator embeds without any document of the render standing for them.
func (c *consumption) rendered(services []*Service, listed map[string]string, generated map[string]struct{},
	reads []string, produced, stored []model.ResolvedHelm) {
	dropped := droppedSources(produced, stored)
	embedded := sourceFiles(produced)
	delivered := sourceFiles(stored)
	for _, p := range reads {
		if _, ok := dropped[p]; ok {
			continue
		}
		if _, ok := generated[p]; ok {
			if _, ok := embedded[p]; !ok {
				continue
			}
		}
		if kustomize.IsKustomizationFile(filepath.Base(p)) || isKubernetesPlatform(sharedFilePlatform(services, listed[p])) {
			c.read[p] = struct{}{}
			if _, ok := delivered[p]; ok {
				c.delivered[p] = struct{}{}
			}
		}
	}
}

// without drops the files the renders replace. A file in a directory an
// unrendered root reaches is dropped only when a document of a render stands for
// it: otherwise that root has no render to fall back on, and a render that
// removed its objects or fields would hide what the scan without rendering
// reports.
func (c *consumption) without(files []provider.InventoryFile) []provider.InventoryFile {
	if len(c.read) == 0 {
		return files
	}
	kept := files[:0]
	for _, f := range files {
		p := absPath(f.Path)
		_, read := c.read[p]
		_, delivered := c.delivered[p]
		_, shared := c.shared[filepath.Dir(p)]
		if _, listed := c.sharedFiles[p]; listed {
			shared = true
		}
		if !read || shared && !delivered && !kustomize.IsKustomizationFile(filepath.Base(p)) {
			kept = append(kept, f)
		}
	}
	return kept
}

// sourceFiles returns the canonical source files of the rendered documents.
func sourceFiles(docs []model.ResolvedHelm) map[string]struct{} {
	out := make(map[string]struct{}, len(docs))
	for i := range docs {
		out[absPath(docs[i].FileName)] = struct{}{}
	}
	return out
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
