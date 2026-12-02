package runner

import (
	"context"
	"errors"
	"net/url"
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
	deployed := func(read func(string) ([]byte, error), plain func(string) bool) []kustomize.Deployment {
		return kustomize.Deployments(repo, settings.DeployedCandidates, settings.RepoURL, read, plain)
	}
	plan, planErr := renderer.Plan(ctx, dirs, charts, deployed)
	if planErr != nil {
		contextLogger.Debug().Msgf("Kustomize planning stopped, scanning as written: %v", planErr)
	}
	plan = orderSources(plan)
	sources := newApplicationSources(plan)

	var ignored func(string) bool
	if settings.SourceIgnored != nil {
		ignored = settings.SourceIgnored(renderer.BoundedRead())
	}
	consumed := newConsumption()
	reasons := map[string]int{}
	stats := kustomizeStats{}
	planDone := time.Now()
	labels := renderRootLabels(repo, plan)
	for i := range plan {
		root := &plan[i]
		rel := labels[i]
		renderStart := time.Now()
		sources.before(root)
		res, resFiles, reads, skip := renderPlannedRoot(ctx, renderer, root, rel, listed, settings, sources, ignored)
		stats.renderNs += time.Since(renderStart)
		if skip != "" {
			reasons[skip]++
			contextLogger.Debug().Msgf("Kustomize root '%s' not rendered: %s", rel, skip)
			consumed.unrendered(root)
			continue
		}
		sources.rendered(root, res.Documents)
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
// ignored tells which files a Flux artifact leaves out; a file the render read
// through a symlink is checked by the name it was asked for and by its target.
func renderPlannedRoot(ctx context.Context, renderer *kustomize.Renderer, root *kustomize.PlannedRoot, rel string,
	listed map[string]string, settings *provider.KustomizeSettings, sources *applicationSources,
	ignored func(string) bool) (res kustomize.Result,
	files model.ResolvedFiles, reads []string, skip string) {
	if root.Skip != "" {
		return kustomize.Result{}, model.ResolvedFiles{}, nil, root.Skip
	}
	var r *kustomize.Result
	var err error
	if root.Deployed != nil {
		r, err = renderer.RenderDeployed(ctx, root.Dir, root.Closure, &root.Deployed.Edits)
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
	if root.Deployed != nil && root.Deployed.Flux && (readsIgnored(ignored, res.Reads) || readsIgnored(ignored, res.Requested)) {
		return kustomize.Result{}, model.ResolvedFiles{}, nil, kustomize.ReasonSourceIgnored
	}
	if root.Deployed != nil && root.Deployed.App != "" {
		res.Documents = sources.keepUnoverridden(res.Documents, root.Deployed.App, root.Deployed.Namespace)
	}
	files = rootFileList(&res, rel, listed, settings.Scope)
	return res, files, r.Reads, ""
}

// readsIgnored reports whether a Flux artifact leaves out a file the render read.
func readsIgnored(ignored func(string) bool, reads []string) bool {
	if ignored == nil {
		return false
	}
	for _, p := range reads {
		if ignored(p) {
			return true
		}
	}
	return false
}

// renderRootLabels names the planned roots in the results: the directory, with
// the declaration that deploys it when that changes what the directory builds,
// as the same directory may be a root of its own too. Two roots never share a
// label, which is the identity of their documents in storage: roots a
// declaring file name leaves alike are told apart by the declaring object, then
// by the source of its Application.
func renderRootLabels(repo string, plan []kustomize.PlannedRoot) []string {
	labels := make([]string, len(plan))
	count := func(level int) map[string]int {
		counts := map[string]int{}
		for i := range plan {
			counts[renderRootLabel(repo, &plan[i], level)]++
		}
		return counts
	}
	level0 := count(0)
	level1 := count(1)
	for i := range plan {
		root := &plan[i]
		switch {
		case level0[renderRootLabel(repo, root, 0)] == 1:
			labels[i] = renderRootLabel(repo, root, 0)
		case level1[renderRootLabel(repo, root, 1)] == 1:
			labels[i] = renderRootLabel(repo, root, 1)
		default:
			labels[i] = renderRootLabel(repo, root, 2)
		}
	}
	return labels
}

// renderRootLabel is the label of a root at a level of detail: 0 names the
// declaring file, 1 adds the declaring object, 2 the source of the Application.
func renderRootLabel(repo string, root *kustomize.PlannedRoot, level int) string {
	rel := renderRootPath(repo, root.Dir)
	d := root.Deployed
	if d == nil || d.Edits.IsZero() {
		return rel
	}
	by := renderRootPath(repo, d.Declaration)
	if level >= 1 && d.Object != "" {
		by += ": " + d.Object
	}
	if level >= 2 && d.App != "" {
		by += ", source " + strconv.Itoa(d.Seq+1)
	}
	return rel + " (deployed by " + by + ")"
}

// orderSources renders the sources of one Application last to first, so that
// each source knows the objects of the later ones, which win. The plain roots
// come first and every other root keeps its order.
func orderSources(plan []kustomize.PlannedRoot) []kustomize.PlannedRoot {
	var ordered []kustomize.PlannedRoot
	apps := map[string][]kustomize.PlannedRoot{}
	var appOrder []string
	for _, root := range plan {
		if root.Deployed == nil {
			ordered = append(ordered, root)
		}
	}
	for _, root := range plan {
		switch {
		case root.Deployed == nil:
		case root.Deployed.App == "":
			ordered = append(ordered, root)
		default:
			if _, seen := apps[root.Deployed.App]; !seen {
				appOrder = append(appOrder, root.Deployed.App)
			}
			apps[root.Deployed.App] = append(apps[root.Deployed.App], root)
		}
	}
	for _, app := range appOrder {
		sources := apps[app]
		sort.SliceStable(sources, func(i, j int) bool { return sources[i].Deployed.Seq > sources[j].Deployed.Seq })
		ordered = append(ordered, sources...)
	}
	return ordered
}

// applicationSources settles which of the objects the sources of an Argo CD
// Application produce are deployed: it keeps the last of one identity, so each
// source learns the objects of the later ones before it is stored.
type applicationSources struct {
	// later holds, per Application, the objects the sources rendered so far
	// produce: they are the later ones.
	later map[string]map[string]struct{}
	// plain are the sources that are roots of the scan, rendered before any
	// deployed directory; their objects are recorded when they are rendered.
	plain map[string][]plainSource
	ids   map[string][]string
}

// plainSource is a source of an Application that is a root of the scan.
type plainSource struct {
	seq       int
	dir       string
	namespace string
}

func newApplicationSources(plan []kustomize.PlannedRoot) *applicationSources {
	a := &applicationSources{
		later: map[string]map[string]struct{}{},
		plain: map[string][]plainSource{},
		ids:   map[string][]string{},
	}
	for i := range plan {
		for j := range plan[i].Deploys {
			if d := &plan[i].Deploys[j]; d.App != "" {
				a.plain[d.App] = append(a.plain[d.App], plainSource{seq: d.Seq, dir: absPath(plan[i].Dir), namespace: d.Namespace})
			}
		}
	}
	return a
}

// before adds to the later objects of a deployed source's Application those
// of the sources that are roots of their own and come after it.
func (a *applicationSources) before(root *kustomize.PlannedRoot) {
	d := root.Deployed
	if d == nil || d.App == "" {
		return
	}
	seen := a.objects(d.App)
	for _, src := range a.plain[d.App] {
		if src.seq <= d.Seq {
			continue
		}
		for _, id := range a.ids[src.dir] {
			seen[deployedIn(id, src.namespace)] = struct{}{}
		}
	}
}

// rendered records what a root that is a source of an Application produced.
func (a *applicationSources) rendered(root *kustomize.PlannedRoot, docs []model.ResolvedHelm) {
	if len(root.Deploys) > 0 {
		a.ids[absPath(root.Dir)] = deployedIDs(docs)
	}
}

func (a *applicationSources) objects(app string) map[string]struct{} {
	if a.later[app] == nil {
		a.later[app] = map[string]struct{}{}
	}
	return a.later[app]
}

// deployedIDs lists the identities of the objects of rendered documents as they
// are deployed; an object without a name has none.
func deployedIDs(docs []model.ResolvedHelm) []string {
	ids := make([]string, 0, len(docs))
	for i := range docs {
		if docs[i].Kustomize != nil && docs[i].Kustomize.DeployedID != "" {
			ids = append(ids, docs[i].Kustomize.DeployedID)
		}
	}
	return ids
}

// deployedIn is an object identity as it is in an Application's destination
// namespace: an object that names no namespace is deployed there.
func deployedIn(id, namespace string) string {
	parts := strings.SplitN(id, "|", 3)
	if len(parts) == 3 && parts[1] == "" {
		parts[1] = url.PathEscape(namespace)
	}
	return strings.Join(parts, "|")
}

// keepUnoverridden drops the documents of a source whose object a later source
// of the same Application produces, then records what this source produced
// for the earlier ones. Objects are the ones Argo CD merges the sources by: as
// rendered, in the namespace they are deployed to.
func (a *applicationSources) keepUnoverridden(docs []model.ResolvedHelm, app, namespace string) []model.ResolvedHelm {
	seen := a.objects(app)
	kept := make([]model.ResolvedHelm, 0, len(docs))
	for i := range docs {
		id := ""
		if docs[i].Kustomize != nil && docs[i].Kustomize.DeployedID != "" {
			id = deployedIn(docs[i].Kustomize.DeployedID, namespace)
		}
		if _, overridden := seen[id]; id == "" || !overridden {
			kept = append(kept, docs[i])
		}
	}
	for _, id := range deployedIDs(docs) {
		seen[deployedIn(id, namespace)] = struct{}{}
	}
	return kept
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
