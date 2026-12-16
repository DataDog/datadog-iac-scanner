package runner

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"sort"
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
	plan, planErr := renderer.Plan(ctx, dirs, charts)
	if planErr != nil {
		contextLogger.Debug().Msgf("Kustomize planning stopped, scanning as written: %v", planErr)
	}

	consumed := newConsumption()
	reasons := map[string]int{}
	stats := kustomizeStats{}
	planDone := time.Now()
	for _, root := range plan {
		rel := renderRootPath(repo, root.Dir)
		renderStart := time.Now()
		res, resFiles, reads, skip, failure := renderPlannedRoot(ctx, renderer, root, rel, listed, settings.Scope)
		stats.renderNs += time.Since(renderStart)
		if skip != "" {
			reasons[skip]++
			logUnrendered(ctx, rel, skip, failure)
			consumed.unrendered(root)
			continue
		}
		stats.rendered++
		for _, u := range res.Unmapped {
			contextLogger.Debug().Str("root", rel).Str("reason", u.Reason).Msg("Kustomize object not mapped to its source")
		}
		setCallSiteCommands(ctx, k8s[0], renderer, res.Documents)
		setPatchSources(ctx, k8s[0], res.Documents, listed, settings.Scope, maxResolverDepth,
			func(file string) (string, bool) { return scanPath(settings.RepoPath, repo, file) })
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
		consumed.rendered(renderer.GeneratorInputs(reads, res.LoadedDirs), reads, res.Documents, resFiles.File)
	}
	safetyNetTripped := renderer.SafetyNetTripped()
	for _, s := range k8s {
		s.kustomizeSources = nil
		s.recordKustomizeSafetyNet(ctx, safetyNetTripped)
	}
	logKustomizeSummary(ctx, stats.rendered, stats.docs, stats.mappingFailures,
		reasons, safetyNetTripped, time.Since(start), stats.runNs, stats.mapNs, stats.storeNs, planDone.Sub(start))

	return consumed.without(files, services)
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
// the files the render read; skip is the reason the root was not rendered, and
// failure the render's error when it failed.
func renderPlannedRoot(ctx context.Context, renderer *kustomize.Renderer, root kustomize.PlannedRoot, rel string,
	listed map[string]string, scope *provider.PathFilter) (res kustomize.Result, files model.ResolvedFiles, reads []string,
	skip string, failure *kustomize.RenderError) {
	if root.Skip != "" {
		return kustomize.Result{}, model.ResolvedFiles{}, nil, root.Skip, nil
	}
	r, err := renderer.Render(ctx, root.Dir, root.Closure)
	if err != nil {
		failure = &kustomize.RenderError{Reason: kustomize.ReasonRenderError}
		errors.As(err, &failure)
		return kustomize.Result{}, model.ResolvedFiles{}, nil, failure.Reason, failure
	}
	res = *r
	files = rootFileList(&res, rel, listed, scope)
	return res, files, r.Reads, "", nil
}

// logUnrendered logs why a root was not rendered: at debug, with its redacted
// detail, but at warn for a panic, a defect of the mapping rather than of the
// repository, whose stack goes to debug.
func logUnrendered(ctx context.Context, rel, reason string, failure *kustomize.RenderError) {
	contextLogger := logger.FromContext(ctx)
	var detail string
	if failure != nil {
		detail = failure.Detail
	}
	if reason != kustomize.ReasonPanic {
		contextLogger.Debug().Str("detail", detail).Msgf("Kustomize root '%s' not rendered: %s", rel, reason)
		return
	}
	contextLogger.Warn().Str("root", rel).Str("reason", reason).Str("detail", detail).
		Msg("Kustomize root not rendered; its files are scanned as written")
	if failure != nil && len(failure.Stack) > 0 {
		contextLogger.Debug().Str("root", rel).Str("stack", string(failure.Stack)).Msg("Kustomize mapping panic")
	}
}

// setCallSiteCommands gives the documents reported in their root
// kustomization its dd-iac-scan commands, read once per root as the commands
// of a rendered document's source are.
func setCallSiteCommands(ctx context.Context, s *Service, renderer *kustomize.Renderer, docs []model.ResolvedHelm) {
	var commands model.CommentsCommands
	read := false
	for i := range docs {
		a := docs[i].Kustomize
		if a == nil || a.CallSite == nil || len(a.Chain) == 0 {
			continue
		}
		if !read {
			read = true
			if src, ok := renderer.Source(a.Chain[0]); ok {
				// A leading byte order mark would hide the first comment.
				commands = s.Parser.CommentsCommandsFromContent(ctx, strings.TrimPrefix(string(src), "\uFEFF"))
			}
		}
		a.CallSiteCommands = commands
	}
}

// setPatchSources names the files holding the patches of a render as the scan
// lists them, a kustomization holding inline patches by its path, with their
// dd-iac-scan comments, which then govern the findings reported on their
// lines. A file out of the scan's scope is left unnamed: its lines are not
// reported, as the raw scan would not report them either.
func setPatchSources(ctx context.Context, s *Service, docs []model.ResolvedHelm, listed map[string]string,
	scope *provider.PathFilter, maxResolverDepth int, scanName func(string) (string, bool)) {
	seen := map[*model.KustomizePatchSource]bool{}
	// The comments of a file are read once, whichever declarations name it.
	type fileComments struct {
		commands model.CommentsCommands
		ignore   []int
	}
	read := map[string]*fileComments{}
	for i := range docs {
		a := docs[i].Kustomize
		if a == nil || a.Patches == nil {
			continue
		}
		for file, src := range a.Patches.Sources {
			if seen[src] {
				continue
			}
			seen[src] = true
			// file is the path the patches were declared by, a link perhaps.
			canonical := absPath(file)
			name, ok := listed[canonical]
			if !ok {
				// A file the render read that is not listed: a kustomization, or
				// a file the inventory skips for its name, as it does for a
				// document of a render. The scan's scope still judges it.
				name, ok = scanName(canonical)
			}
			paths := []string{name, file, canonical}
			if linked, found := scanName(file); found {
				paths = append(paths, linked)
			}
			if !ok || scope != nil && scope.ExcludesAny(paths...) {
				continue
			}
			comments, done := read[canonical]
			if !done {
				content := []byte(strings.Join(src.Lines, "\n"))
				if ignore, err := s.patchIgnoreLines(ctx, name, content, maxResolverDepth); err == nil {
					comments = &fileComments{
						commands: s.Parser.CommentsCommandsFromContent(ctx, strings.TrimPrefix(string(content), "\uFEFF")),
						ignore:   ignore,
					}
				}
				read[canonical] = comments
			}
			if comments == nil {
				continue
			}
			src.Path = name
			src.Comments = &model.FileComments{
				Commands:    comments.commands,
				IgnoreLines: append(slices.Clone(comments.ignore), s.embeddedIgnoreLines(ctx, name, src.Embedded, maxResolverDepth)...),
			}
		}
	}
}

// scanPath names a file the render read, which is canonical, as the scan names
// its files: below the path it was pointed at (repoPath), where the reports
// resolve a name against it. A scan reached through a symlink would otherwise
// report the file outside the repository. It reports false for a file outside
// the repository (repo, canonical).
func scanPath(repoPath, repo, file string) (string, bool) {
	rel, err := filepath.Rel(repo, file)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", false
	}
	return filepath.Join(repoPath, rel), true
}

// embeddedIgnoreLines returns the ignore lines of the patches a file holds as
// text, which are not the holder's own comments: each is read from its patch,
// as it is, or put under a key so that a list of JSON patch operations is a
// document too, one line down. A patch read neither way is marked unread: its
// lines then give no location.
func (s *Service) embeddedIgnoreLines(ctx context.Context, name string, embedded []model.KustomizePatchText,
	maxResolverDepth int) []int {
	var ignore []int
	for i := range embedded {
		patch := &embedded[i]
		shift := 0
		lines, err := s.patchIgnoreLines(ctx, name, []byte(patch.Text), maxResolverDepth)
		if err != nil {
			wrapped := "patch:\n  " + strings.ReplaceAll(patch.Text, "\n", "\n  ")
			lines, err = s.patchIgnoreLines(ctx, name, []byte(wrapped), maxResolverDepth)
			shift = 1
		}
		if err != nil {
			patch.Unread = true
			continue
		}
		for _, line := range lines {
			ignore = append(ignore, patch.Offset+line-shift)
		}
	}
	return ignore
}

// patchIgnoreLines returns the ignore lines of a file holding patches, read as
// written: a patch is no Helm template, and the Helm preprocessing of rendered
// sources would blank what follows a stray "{{" in it, ignore comments too.
func (s *Service) patchIgnoreLines(ctx context.Context, name string, content []byte, maxResolverDepth int) ([]int, error) {
	parsed, err := s.parseResolvedFile(ctx, name, blankPlainComments(content), model.KindKUSTOMIZE, false, maxResolverDepth)
	if err != nil {
		return nil, err
	}
	return parsed.IgnoreLines, nil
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
// It records canonical files; whether an inventory entry naming one leaves the
// raw scan depends on that entry's own platform, so a link classified as
// another platform keeps its own scan.
type consumption struct {
	// read holds the files a successful render read and that stand for
	// themselves in it; delivered those of them a stored document came from.
	read, delivered map[string]struct{}
	// shared holds the directories of the roots that were not rendered, and
	// sharedFiles the manifests they list directly and the files they load as
	// patches, replacements or transformer configurations.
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
// raw scan unless a render delivered it. That includes its patches: a render
// of another root that read one reports only what it set there.
func (c *consumption) unrendered(root kustomize.PlannedRoot) {
	c.shared[absPath(root.Dir)] = struct{}{}
	for dir := range root.Closure {
		c.shared[absPath(dir)] = struct{}{}
	}
	for dir := range root.Undecoded {
		c.shared[absPath(dir)] = struct{}{}
	}
	for file := range root.Files {
		c.sharedFiles[absPath(file)] = struct{}{}
	}
	for file := range root.Fragments {
		c.sharedFiles[absPath(file)] = struct{}{}
	}
}

// rendered records the files a successful render replaces: the files it read,
// except those it drops by scope and those a generator embeds without any
// document of the render standing for them.
func (c *consumption) rendered(generated map[string]struct{}, reads []string, produced, stored []model.ResolvedHelm) {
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
		c.read[p] = struct{}{}
		if _, ok := delivered[p]; ok {
			c.delivered[p] = struct{}{}
		}
	}
}

// reachedUnrendered reports whether an unrendered root reaches the directory of
// p or lists p itself.
func (c *consumption) reachedUnrendered(p string) bool {
	return has(c.shared, filepath.Dir(p)) || has(c.sharedFiles, p)
}

// A file that stays in the raw scan while a render reports on it (a patch the
// render sets fields of, which an unrendered root also loads) can have a place
// reported by both: the scan reports it once, by the render
// (model.DropShadowedRawFindings).
//
// drops reports whether the raw scan leaves f, which is a Kubernetes file when
// kubernetes is set. A kustomization is dropped once a render read it. Another
// file is a manifest, so the raw scan reads it only when no render stands for
// it: a file a render read is dropped when a document of the render came from
// it, or when no unrendered root reaches it, since that root has no render to
// fall back on and a render that removed its objects or fields would hide what
// the scan without rendering reports.
func (c *consumption) drops(f provider.InventoryFile, kubernetes bool) bool {
	p := absPath(f.Path)
	if kustomize.IsKustomizationFile(filepath.Base(f.Path)) {
		return has(c.read, p)
	}
	if !kubernetes {
		return false
	}
	return has(c.read, p) && (has(c.delivered, p) || !c.reachedUnrendered(p))
}

// without drops the entries the renders replace (see drops). Each entry is
// judged by its own name and platform, given services, not by those of the
// file it links to: a link classified as another platform keeps its own scan.
func (c *consumption) without(files []provider.InventoryFile, services []*Service) []provider.InventoryFile {
	if len(c.read) == 0 {
		return files
	}
	kept := files[:0]
	for _, f := range files {
		if !c.drops(f, isKubernetesPlatform(sharedFilePlatform(services, f.Path))) {
			kept = append(kept, f)
		}
	}
	return kept
}

// has reports whether p is in set.
func has(set map[string]struct{}, p string) bool {
	_, ok := set[p]
	return ok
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
	} else if n := reasons[kustomize.ReasonRenderError] + reasons[kustomize.ReasonTimeout] +
		reasons[kustomize.ReasonPanic]; n > 0 {
		contextLogger.Warn().Msgf("%d Kustomize roots could not be rendered; their files are scanned as written", n)
	}
}
