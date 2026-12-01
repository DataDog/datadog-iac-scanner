package helm

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"hash"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/DataDog/datadog-iac-scanner/pkg/helminstall"
	"github.com/DataDog/datadog-iac-scanner/pkg/helmmarker"
	"github.com/DataDog/datadog-iac-scanner/pkg/logger"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
	"github.com/pkg/errors"
	"gopkg.in/yaml.v3"
	"helm.sh/helm/v3/pkg/chart"
	"helm.sh/helm/v3/pkg/chartutil"
	"helm.sh/helm/v3/pkg/release"
	"helm.sh/helm/v3/pkg/releaseutil"
)

// Resolver is an instance of the helm resolver. A nil fsys falls back to the
// real filesystem; the server passes the request's in-memory FS.
type Resolver struct {
	fsys       vfs.FS
	chartIndex *chartIndex
	// installations says how each chart is installed. Without one, it is
	// found from the charts alone (see helminstall): their dependencies and
	// their conventions.
	installations *helminstall.Index
	roots         []string
	indexOnce     sync.Once
}

// NewResolver builds a helm resolver reading chart files from fsys.
func NewResolver(fsys vfs.FS) *Resolver {
	return &Resolver{fsys: fsys}
}

// WithChartRoots lets missing chart dependencies be resolved from the other
// charts in the scan (see attachMissingDependencies).
func (r *Resolver) WithChartRoots(roots []string) *Resolver {
	r.roots = roots
	if len(roots) > 0 {
		r.chartIndex = newChartIndex(r.filesystem(), roots)
	}
	return r
}

// WithInstallations renders each chart as the installations idx found for it.
func (r *Resolver) WithInstallations(idx *helminstall.Index) *Resolver {
	r.installations = idx
	return r
}

// ReleaseCaches drops installation discovery state and loaded chart file
// caches once the prepare phase finishes rendering charts.
func (r *Resolver) ReleaseCaches() {
	if r == nil {
		return
	}
	r.installations = nil
	if r.chartIndex != nil {
		r.chartIndex.files.clear()
		r.chartIndex = nil
	}
}

// installationsOf returns the installations of the chart at filePath.
func (r *Resolver) installationsOf(ctx context.Context, filePath string) []helminstall.Installation {
	r.indexOnce.Do(func() {
		if r.installations == nil {
			r.installations = helminstall.Discover(ctx, r.filesystem(), &helminstall.Inputs{ChartRoots: r.roots})
		}
	})
	return r.installations.For(filePath)
}

// Unrendered returns what is known of the installation of the chart at
// filePath, which failed to render, for the names its templates write.
func (r *Resolver) Unrendered(ctx context.Context, filePath string) model.UnrenderedChart {
	out := model.UnrenderedChart{}
	if data, err := r.filesystem().ReadFile(filepath.Join(filepath.FromSlash(filePath), "Chart.yaml")); err == nil {
		var meta struct {
			Name string `yaml:"name"`
		}
		if yaml.Unmarshal(data, &meta) == nil {
			out.Chart = meta.Name
		}
	}
	// A release placeholder is no name to write in place of the template's.
	if installs := r.installationsOf(ctx, filePath); len(installs) > 0 && !strings.ContainsAny(installs[0].Release, "<>") {
		out.Release, out.Namespace = installs[0].Release, installs[0].Namespace
	}
	return out
}

// splitManifest keeps the information of the manifest splitted by source
type splitManifest struct {
	path                string
	position            int
	content             []byte
	original            []byte
	splitID             string
	sourceDocumentIndex int
	helmInvocations     model.HelmInvocations
	splitIDMap          map[int]interface{}
	isCRD               bool
	// realPath is where the source file lives when Helm names it after the
	// place a dependency was attached at, which is not a path of the scan.
	realPath string
	// archive is the packaged dependency the source file comes from.
	archive *packagedDependency
}

// dependenciesDirName is the chart subdirectory Helm loads subcharts from.
const dependenciesDirName = "charts"

// Resolve will render the passed helm chart and return its content ready for parsing
func (r *Resolver) Resolve(ctx context.Context, filePath string) (resolved model.ResolvedFiles, err error) {
	contextLogger := logger.FromContext(ctx)
	contextLogger.Debug().Msg("Resolving Helm files")
	// A panic is reported as an error, which the caller logs: an empty result
	// with no error would read as a chart that rendered to nothing, and its raw
	// templates would be withheld.
	defer func() {
		if p := recover(); p != nil {
			resolved, err = model.ResolvedFiles{}, fmt.Errorf("panic during resolve of %s: %v", filePath, p)
		}
	}()
	fsys := r.filesystem()
	out, err := r.renderInstallations(ctx, fsys, filePath)
	if err != nil {
		return model.ResolvedFiles{}, err
	}
	splits, loaded, excluded := out.splits, out.loaded, out.excluded
	// Pushed charts are addressed with "/" on every OS, so their resolved files
	// must be too; disk charts keep the OS separator.
	slashPaths := !vfs.IsDisk(fsys)
	// reportedPath is where a template's findings are reported: where Helm
	// really found it, or the place it has in the scan.
	reportedPath := func(key, realPath string) string {
		if realPath != "" {
			if slashPaths {
				return filepath.ToSlash(realPath)
			}
			return realPath
		}
		chartRelative, _ := chartRelativeFromSource(key)
		return resolvedChartFilePath(filePath, chartRelative, slashPaths)
	}
	var rfiles = model.ResolvedFiles{
		Excluded: excluded,
	}
	covered := map[string]bool{}
	for _, t := range loaded {
		if _, ok := chartRelativeFromSource(t.key); ok {
			if p := reportedPath(t.key, t.realPath); !covered[p] {
				covered[p] = true
				rfiles.Covered = append(rfiles.Covered, p)
			}
		}
	}
	contextLogger.Debug().Msgf("Processing %d helm manifest splits from chart '%s'", len(splits), filePath)
	archives := newArchiveLocations(fsys)
	for i := range splits {
		split := &splits[i]
		sourceKey := chartSourceKey(split.path)
		if _, ok := chartRelativeFromSource(sourceKey); !ok {
			continue
		}
		origpath := reportedPath(sourceKey, split.realPath)
		var source packagedSource
		if split.archive != nil {
			source = archives.of(split.archive, slashPaths)
		}
		rfiles.File = append(rfiles.File, model.ResolvedHelm{
			FileName:            origpath,
			ResolverRoot:        filePath,
			RenderedPath:        sourceKey,
			SplitPosition:       split.position,
			Reported:            source.reported,
			Archive:             source.archive,
			Content:             split.content,
			OriginalData:        split.original,
			SplitID:             split.splitID,
			SourceDocumentIndex: split.sourceDocumentIndex,
			HelmInvocations:     split.helmInvocations,
			IDInfo:              split.splitIDMap,
			IsCRD:               split.isCRD,
		})
	}
	contextLogger.Debug().Msgf("Successfully processed %d helm files from chart '%s'", len(rfiles.File), filePath)
	return rfiles, nil
}

// renderedInstallations is what rendering the installations of a chart gave.
type renderedInstallations struct {
	splits   []splitManifest
	loaded   []loadedTemplate
	excluded []string
}

type installationAccumulator struct {
	multiInstall bool
	out          renderedInstallations
	rendered     int
	missing      []string
	seenSplits   map[string]struct{}
	seenLoaded   map[loadedTemplate]struct{}
}

func newInstallationAccumulator(multiInstall bool) *installationAccumulator {
	return &installationAccumulator{
		multiInstall: multiInstall,
		seenSplits:   make(map[string]struct{}),
		seenLoaded:   make(map[loadedTemplate]struct{}),
	}
}

func (a *installationAccumulator) add(
	splits *[]splitManifest, loaded []loadedTemplate, excluded, instMissing []string,
) {
	a.rendered++
	for _, m := range instMissing {
		if !slices.Contains(a.missing, m) {
			a.missing = append(a.missing, m)
		}
	}
	if splits != nil {
		a.addSplits(*splits)
	}
	for _, lt := range loaded {
		if _, dup := a.seenLoaded[lt]; !dup {
			a.seenLoaded[lt] = struct{}{}
			a.out.loaded = append(a.out.loaded, lt)
		}
	}
	if a.out.excluded == nil {
		a.out.excluded = excluded
	}
}

func (a *installationAccumulator) addSplits(splits []splitManifest) {
	for i := range splits {
		sp := splits[i]
		if a.multiInstall {
			key := splitDedupKey(&sp)
			if _, dup := a.seenSplits[key]; dup {
				continue
			}
			a.seenSplits[key] = struct{}{}
		}
		a.out.splits = append(a.out.splits, sp)
	}
}

func resolveInstallationLayers(
	ctx context.Context, fsys vfs.FS, installs []helminstall.Installation,
) (vals []map[string]interface{}, fills [][]map[string]interface{}, anyReplace bool) {
	contextLogger := logger.FromContext(ctx)
	vals = make([]map[string]interface{}, len(installs))
	fills = make([][]map[string]interface{}, len(installs))
	for i := range installs {
		inst := &installs[i]
		if inst.ReplaceChartValues {
			anyReplace = true
		}
		vals[i], fills[i] = inst.Resolve(fsys, func(err error) {
			contextLogger.Debug().Msgf("Skipping values of the installation %s: %v", inst.String(), err)
		})
	}
	return vals, fills, anyReplace
}

// renderInstallations renders the chart at filePath as each of its
// installations. It fails when none renders.
func (r *Resolver) renderInstallations(ctx context.Context, fsys vfs.FS, filePath string) (renderedInstallations, error) {
	contextLogger := logger.FromContext(ctx)
	installs := r.installationsOf(ctx, filePath)
	defer r.chartIndex.loadedFiles().forget(filePath)

	var (
		resolvedVals  []map[string]interface{}
		resolvedFills [][]map[string]interface{}
		prep          *preparedChart
	)
	if len(installs) > 1 {
		var anyReplace bool
		resolvedVals, resolvedFills, anyReplace = resolveInstallationLayers(ctx, fsys, installs)
		if p, err := prepareChart(ctx, fsys, r.chartIndex, filePath, resolvedVals, anyReplace); err == nil {
			prep = p
		}
	}

	acc := newInstallationAccumulator(len(installs) > 1)
	var firstErr error
	prepFailures := 0
	for i := range installs {
		inst := &installs[i]
		if prep != nil {
			cloned := cloneChartForRender(prep.chart)
			vals := applyResolvedValues(cloned, resolvedVals[i], resolvedFills[i], inst.ReplaceChartValues)
			client := newClient(ctx)
			client.KubeVersion = prep.kubeVer
			if helmRelease, err := executeInstall(ctx, client, cloned, vals, inst); err == nil {
				contextLogger.Debug().Msgf("Rendered chart '%s' as %s", filePath, inst.String())
				splits, loaded := splitManifestYAMLWithCache(helmRelease, cloned, prep.sources, prep.locator, prep.idMaps)
				acc.add(splits, loaded, prep.excluded, prep.rewrote.missing)
				continue
			}
			prepFailures++
			if acc.rendered == 0 && prepFailures >= 2 {
				// rewritePlaceholders is incompatible with this chart; stop
				// paying a failing fast-path attempt before every fallback.
				prep = nil
			}
		}
		splits, loaded, excluded, instMissing, err := renderHelm(ctx, fsys, r.chartIndex, filePath, inst)
		if err != nil {
			contextLogger.Debug().Msgf("Could not render chart '%s' as %s: %v", filePath, inst.String(), err)
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		contextLogger.Debug().Msgf("Rendered chart '%s' as %s", filePath, inst.String())
		acc.add(splits, loaded, excluded, instMissing)
	}
	if acc.rendered == 0 {
		if firstErr == nil {
			firstErr = errors.New("no installation to render")
		}
		return acc.out, errors.Wrap(firstErr, "failed to render helm chart")
	}
	if len(acc.missing) > 0 {
		contextLogger.Debug().Msgf("Chart '%s' calls named templates no chart of the scan defines, rendered as placeholders: %s",
			filePath, strings.Join(acc.missing, ", "))
		// They may be in files the scan was not given, which an in-memory FS
		// requests, as for a chart that fails to render.
		if recorder, ok := fsys.(vfs.MissingRecorder); ok {
			recorder.RecordMissing(filePath)
		}
	}
	return acc.out, nil
}

// applyResolvedValues merges pre-resolved installation values with fill layers
// and JSON schema defaults for ch.
func applyResolvedValues(
	ch *chart.Chart, vals map[string]interface{}, fills []map[string]interface{}, replace bool,
) map[string]interface{} {
	if replace {
		ch.Values = map[string]interface{}{}
	}
	// Copy top-level/nested map so Helm's CoalesceValues cannot mutate the
	// pre-resolved map if fallback runs later.
	vals = cloneValueMap(vals)
	if vals == nil {
		vals = map[string]interface{}{}
	}
	if len(fills) == 0 && !hasSchema(ch) {
		return vals
	}
	coalesced, err := chartutil.CoalesceValues(ch, vals)
	if err != nil {
		return vals
	}
	for _, fill := range fills {
		missing := helminstall.Missing(coalesced, fill)
		vals = helminstall.MergeValues(vals, missing)
		coalesced = helminstall.MergeValues(coalesced, missing)
	}
	return helminstall.MergeValues(vals, requiredBySchema(ch, coalesced))
}

func splitDedupKey(sp *splitManifest) string {
	trimmed := bytes.TrimLeft(sp.content, "\n")
	if bytes.HasPrefix(trimmed, []byte("# Source: ")) {
		if end := bytes.IndexByte(trimmed, '\n'); end >= 0 {
			trimmed = trimmed[end+1:]
		} else {
			trimmed = nil
		}
	}
	sum := hashNormalizedScalingYAML(helmmarker.RemoveIDLines(trimmed))
	pos := sp.splitID
	if id, ok := helmmarker.ParseIDLine(sp.splitID); ok {
		pos = strconv.Itoa(id.Line)
	}
	first := sp.helmInvocations.First()
	return fmt.Sprintf("%s\x00%s\x00%s\x00%d:%d\x00%x", sp.realPath, sp.path, pos, first.Line, first.Col, sum)
}

// hashNormalizedScalingYAML hashes rendered Kubernetes YAML while collapsing
// only pure scaling quantities that do not change security posture:
//   - replicas >= 2 -> "2+" (0 and 1 stay distinct for HA checks)
//   - non-empty cpu/memory/ephemeral-storage under resources.{requests,limits}
//     -> "<qty>" (missing or empty values stay distinct for limit checks)
//
// All security-relevant fields (names, namespaces, labels, annotations,
// securityContext, images, env, args, volumes, RBAC, NetworkPolicy, etc.) are
// hashed verbatim.
type scalingYAMLHasher struct {
	h                 hash.Hash
	resourcesIndent   int
	resSubIndent      int
	blockScalarIndent int
}

func hashNormalizedScalingYAML(data []byte) [sha256.Size]byte {
	s := scalingYAMLHasher{
		h:                 sha256.New(),
		resourcesIndent:   -1,
		resSubIndent:      -1,
		blockScalarIndent: -1,
	}
	for len(data) > 0 {
		var line []byte
		if nl := bytes.IndexByte(data, '\n'); nl >= 0 {
			line = data[:nl+1]
			data = data[nl+1:]
		} else {
			line = data
			data = nil
		}
		s.writeLine(line)
	}
	var sum [sha256.Size]byte
	s.h.Sum(sum[:0])
	return sum
}

func (s *scalingYAMLHasher) writeLine(line []byte) {
	trimmed := bytes.TrimRight(line, "\r\n")
	indent := leadingSpaces(trimmed)
	rest := trimmed[indent:]

	if s.inBlockScalar(indent, rest) || len(rest) == 0 || rest[0] == '#' {
		_, _ = s.h.Write(line)
		return
	}
	s.popScopes(indent)

	colon, key, val, ok := splitYAMLKeyValue(rest)
	if !ok {
		_, _ = s.h.Write(line)
		return
	}
	if isYAMLBlockScalar(val) {
		s.blockScalarIndent = indent
		_, _ = s.h.Write(line)
		return
	}
	if s.enterResourcesScope(indent, key, val) {
		_, _ = s.h.Write(line)
		return
	}
	if replacement := s.normalizedValue(indent, key, val); replacement != nil {
		_, _ = s.h.Write(trimmed[:indent+colon+1])
		_, _ = s.h.Write(replacement)
		return
	}
	_, _ = s.h.Write(line)
}

func (s *scalingYAMLHasher) inBlockScalar(indent int, rest []byte) bool {
	if s.blockScalarIndent < 0 {
		return false
	}
	if len(rest) == 0 || indent > s.blockScalarIndent {
		return true
	}
	s.blockScalarIndent = -1
	return false
}

func (s *scalingYAMLHasher) popScopes(indent int) {
	if s.resourcesIndent >= 0 && indent <= s.resourcesIndent {
		s.resourcesIndent = -1
		s.resSubIndent = -1
	}
	if s.resSubIndent >= 0 && indent <= s.resSubIndent {
		s.resSubIndent = -1
	}
}

func (s *scalingYAMLHasher) enterResourcesScope(indent int, key, val []byte) bool {
	if len(val) != 0 {
		return false
	}
	if bytes.Equal(key, []byte("resources")) {
		s.resourcesIndent = indent
		s.resSubIndent = -1
		return true
	}
	if s.resourcesIndent >= 0 && indent > s.resourcesIndent &&
		(bytes.Equal(key, []byte("limits")) || bytes.Equal(key, []byte("requests"))) {
		s.resSubIndent = indent
		return true
	}
	return false
}

func (s *scalingYAMLHasher) normalizedValue(indent int, key, val []byte) []byte {
	if bytes.Equal(key, []byte("replicas")) && isReplicaAtLeastTwo(val) {
		return []byte(" 2+\n")
	}
	if s.resSubIndent >= 0 && indent > s.resSubIndent && isResourceQuantityKey(key) && isNonEmptyYAMLValue(val) {
		return []byte(" <qty>\n")
	}
	return nil
}

func splitYAMLKeyValue(rest []byte) (colon int, key, val []byte, ok bool) {
	colon = bytes.IndexByte(rest, ':')
	if colon <= 0 || (colon+1 < len(rest) && rest[colon+1] != ' ' && rest[colon+1] != '\t') {
		return 0, nil, nil, false
	}
	return colon, rest[:colon], bytes.TrimSpace(rest[colon+1:]), true
}

func leadingSpaces(b []byte) int {
	i := 0
	for i < len(b) && b[i] == ' ' {
		i++
	}
	return i
}

func isYAMLBlockScalar(val []byte) bool {
	return len(val) > 0 && (val[0] == '|' || val[0] == '>')
}

func isReplicaAtLeastTwo(val []byte) bool {
	if len(val) == 0 {
		return false
	}
	n, err := strconv.Atoi(string(val))
	return err == nil && n >= 2
}

func isResourceQuantityKey(key []byte) bool {
	return bytes.Equal(key, []byte("cpu")) ||
		bytes.Equal(key, []byte("memory")) ||
		bytes.Equal(key, []byte("ephemeral-storage"))
}

func isNonEmptyYAMLValue(val []byte) bool {
	s := strings.TrimSpace(string(val))
	switch s {
	case "", "~", "''":
		return false
	}
	if strings.EqualFold(s, "null") { //nolint:goconst // YAML null literal
		return false
	}
	if len(s) == 2 && s[0] == '"' && s[1] == '"' {
		return false
	}
	return s[0] != '#'
}

// SupportedTypes returns the supported fileKinds for this resolver
func (r *Resolver) SupportedTypes() []model.FileKind {
	return []model.FileKind{model.KindHELM}
}

// GetType reports KindHELM when dir is the root of an application chart, read
// through the same filesystem the chart is rendered from. A library chart
// (type: library) renders no manifests, so it is KindCOMMON.
func (r *Resolver) GetType(dir string) model.FileKind {
	data, err := r.filesystem().ReadFile(filepath.Join(filepath.FromSlash(dir), "Chart.yaml"))
	if err != nil || chartYAMLDeclaresLibrary(data) {
		return model.KindCOMMON
	}
	return model.KindHELM
}

// chartYAMLDeclaresLibrary reports whether Chart.yaml content declares type: library.
func chartYAMLDeclaresLibrary(data []byte) bool {
	var meta struct {
		Type string `yaml:"type"`
	}
	if err := yaml.Unmarshal(data, &meta); err != nil {
		return false
	}
	return meta.Type == "library"
}

// maxMarkerRetries bounds how many templates are rendered again without
// invocation markers before the whole chart is.
const maxMarkerRetries = 3

// yamlParseErrorRE matches Helm's report of a rendered manifest it cannot
// parse, which names the template that produced it.
var yamlParseErrorRE = regexp.MustCompile(`YAML parse error on (.+?): `)

// yamlParseErrorTemplate returns the template Helm could not parse the output
// of, when err says so.
func yamlParseErrorTemplate(err error) (template string, ok bool) {
	if err == nil {
		return "", false
	}
	m := yamlParseErrorRE.FindStringSubmatch(err.Error())
	if m == nil {
		return "", false
	}
	return m[1], true
}

// renderHelm will use helm library to render helm charts as the installation
// inst. A chart that fails to render with the dependencies attached from
// elsewhere in the scan is rendered again without them, as it was before they
// were attached.
// It also returns the named templates the chart calls that no chart defines.
func renderHelm(ctx context.Context, fsys vfs.FS, index *chartIndex, path string, inst *helminstall.Installation) (
	splits *[]splitManifest, loaded []loadedTemplate, excluded, missing []string, err error,
) {
	contextLogger := logger.FromContext(ctx)
	contextLogger.Debug().Msg("Running helm install")
	var rewrote rewriteSummary
	manifest, loadedChart, stamped, excluded, locator, err := renderLenient(ctx, fsys, index, true, path, inst, &rewrote)
	if err != nil && locator.attachedAny() {
		contextLogger.Debug().Msgf("Rendering chart '%s' again without the dependencies attached from the scan: %v", path, err)
		manifest, loadedChart, stamped, excluded, locator, err = renderLenient(ctx, fsys, index, false, path, inst, &rewrote)
	}
	if err != nil {
		return nil, nil, []string{}, nil, err
	}
	splits, loaded = splitManifestYAML(manifest, loadedChart, stamped, locator)
	return splits, loaded, excluded, rewrote.missing, nil
}

// renderLenient renders the chart with templates rewritten to show what only
// a deployment knows, then, should that fail, with fewer rewrites: only what
// lets the render through, then Helm's own semantics, should a rewrite be what
// breaks the render. Nondeterministic functions are always rewritten. A level
// rewriting the templates as one that failed is not rendered again, and the
// error of the last render is returned when none renders.
//
// nolint:gocritic
func renderLenient(ctx context.Context, fsys vfs.FS, index *chartIndex, attach bool, path string,
	inst *helminstall.Installation, rewrote *rewriteSummary) (*release.Release, *chart.Chart, stampedSources, []string, *fileLocator, error) {
	contextLogger := logger.FromContext(ctx)
	for level := rewritePlaceholders; ; {
		// A render failing before its templates are rewritten fails the same
		// at every level.
		*rewrote = rewriteSummary{}
		manifest, loadedChart, stamped, excluded, locator, err := renderWithMarkers(ctx, fsys, index, attach, path,
			renderRequest{install: inst, level: level, rewrote: rewrote})
		if err == nil || rewrote.needed == rewriteDeterministic {
			return manifest, loadedChart, stamped, excluded, locator, err
		}
		contextLogger.Debug().Msgf("Rendering chart '%s' again with fewer rewrites: %v", path, err)
		// Every level from needed on rewrites the templates as this one did.
		level = rewrote.needed - 1
	}
}

// loadedTemplate is a template file the render loaded, whether or not it
// rendered output. key is its chart source key, and realPath is where Helm
// really found it when that is not the place the scan reports it.
type loadedTemplate struct {
	key      string
	realPath string
}

// renderWithMarkers renders the chart with invocation markers. A marker is a
// comment line, which ends a plain multi-line value an include continues, so
// it can make a template's output unparseable. A marker must never cost a
// chart its render: each marked template Helm fails to parse is rendered again
// without markers, as it was before they existed, and the chart gives up all of
// them only when that does not settle it. A template that had no marker is
// broken by itself, and its error is returned at once.
//
// nolint:gocritic
func renderWithMarkers(ctx context.Context, fsys vfs.FS, index *chartIndex, attach bool, path string, req renderRequest) (
	*release.Release, *chart.Chart, stampedSources, []string, *fileLocator, error,
) {
	contextLogger := logger.FromContext(ctx)
	unmarked, cautious := map[string]bool{}, map[string]bool{}
	for attempt := 0; ; {
		marks := newInvocationMarks()
		marks.unmarked, marks.cautious = unmarked, cautious
		manifest, loadedChart, stamped, excluded, locator, err := runInstall(
			ctx, path, fsys, index, attach, newClient(ctx), req, marks)
		template, parseErr := yamlParseErrorTemplate(err)
		if !parseErr || (marks.seen[template] && !marks.marked[template]) {
			return manifest, loadedChart, stamped, excluded, locator, err
		}
		// A template the stamping never saw, as when Helm names a subchart by an
		// alias, cannot be left unmarked on its own.
		if !marks.seen[template] || attempt >= maxMarkerRetries {
			break
		}
		if !cautious[template] && marks.relaxed[template] {
			// First without the markers that assume how an include indents its output.
			cautious[template] = true
			continue
		}
		attempt++
		unmarked[template] = true
		contextLogger.Debug().Msgf("Rendering chart '%s' again without invocation markers in template '%s'", path, template)
	}
	contextLogger.Debug().Msgf("Rendering chart '%s' again without any invocation marker", path)
	return runInstall(ctx, path, fsys, index, attach, newClient(ctx), req, &invocationMarks{none: true})
}

// splitManifestYAML will split the rendered file and return its content by template as well as the template path.
// stamped gives the template sources from before invocation markers were added (see setID).
//
// For files of dependencies it also reports, through locator, the path they
// really have and the archive they come from.
func splitManifestYAML(
	template *release.Release, loadedChart *chart.Chart, stamped stampedSources, locator *fileLocator,
) (*[]splitManifest, []loadedTemplate) {
	return splitManifestYAMLWithCache(template, loadedChart, stamped, locator, nil)
}

func splitManifestYAMLWithCache(
	template *release.Release, loadedChart *chart.Chart, stamped stampedSources, locator *fileLocator,
	idMaps map[string]map[int]interface{},
) (*[]splitManifest, []loadedTemplate) {
	sourceChart := loadedChart
	if sourceChart == nil {
		sourceChart = template.Chart
	}
	sources := make([]*chart.File, 0)
	located := map[string]sourceLocation{}
	namedStamped := stampedSources{}
	sources = updateName(sources, sourceChart, sourceChart.Name(), locator, stamped, namedStamped, located, nil)
	loaded := make([]loadedTemplate, 0, len(sources))
	for _, f := range sources {
		key := chartSourceKey(f.Name)
		loaded = append(loaded, loadedTemplate{key: key, realPath: located[key].realPath})
	}
	var splitedManifest []splitManifest
	splitedSource := splitHelmManifest(template.Manifest)
	sourceData := indexSources(sources, namedStamped)
	sourceDocumentIndices := make(map[string]int)
	var lastSource string
	for i, splited := range splitedSource {
		splited = strings.ReplaceAll(splited, "\r", "")
		sourcePath, hasSource := parseManifestSource(splited)
		if hasSource {
			sourcePath = chartSourceKey(sourcePath)
			if sourceData[sourcePath] == nil {
				lastSource = ""
				continue
			}
		}
		if !hasSource {
			// Helm omits the Source header on later documents from a multi-document CRD.
			if lastSource != "" && looksLikeManifest(splited) {
				sourcePath = lastSource
			} else {
				continue
			}
		} else {
			lastSource = sourcePath
		}

		sourcePath = chartSourceKey(sourcePath)
		sourceKey := sourcePath
		source := sourceData[sourceKey]
		if source == nil {
			continue
		}
		marked := hasInvocationMarker(splited)
		invocations := parseHelmInvocations(splited)
		splited = removeInvocationMarkers(splited)
		if marked && onlySourceHeader(splited) {
			// Markers alone after a separator that ends an include's output.
			continue
		}
		ensureCachedIDMap(source, sourceKey, idMaps)
		splitID := helmmarker.FirstID(splited)
		sourceDocumentIndex := sourceDocumentIndices[sourceKey]
		if !source.isCRD || splitID != "" || strings.EqualFold(filepath.Ext(sourcePath), ".json") {
			sourceDocumentIndices[sourceKey]++
		}
		splitedManifest = append(splitedManifest, splitManifest{
			path:                sourcePath,
			position:            i + 1,
			content:             []byte(splited),
			original:            source.original,
			splitID:             splitID,
			sourceDocumentIndex: sourceDocumentIndex,
			helmInvocations:     invocations,
			splitIDMap:          source.idMap,
			isCRD:               source.isCRD,
			realPath:            located[sourceKey].realPath,
			archive:             located[sourceKey].archive,
		})
	}
	orderTemplateDocuments(splitedManifest)
	return &splitedManifest, loaded
}

func ensureCachedIDMap(source *sourceMetadata, sourceKey string, idMaps map[string]map[int]interface{}) {
	if idMaps != nil {
		if cached, ok := idMaps[sourceKey]; ok {
			source.idMap = cached
			source.idMapPrepared = true
			return
		}
	}
	source.ensureIDMap()
	if idMaps != nil {
		idMaps[sourceKey] = source.idMap
	}
}

func splitHelmManifest(manifest string) []string {
	manifests := releaseutil.SplitManifests(manifest)
	keys := make([]string, 0, len(manifests))
	for key := range manifests {
		keys = append(keys, key)
	}
	sort.Sort(releaseutil.BySplitManifestsOrder(keys))

	splits := make([]string, 0, len(keys))
	for _, key := range keys {
		splits = append(splits, "\n"+manifests[key]+"\n")
	}
	return splits
}

// parseManifestSource extracts the Helm # Source header from a manifest split.
func parseManifestSource(split string) (source string, ok bool) {
	for split != "" {
		lineEnd := strings.IndexByte(split, '\n')
		line := split
		if lineEnd >= 0 {
			line = split[:lineEnd]
			split = split[lineEnd+1:]
		} else {
			split = ""
		}
		if strings.TrimSpace(line) == "" {
			continue
		}
		if strings.HasPrefix(line, "# Source: ") {
			return strings.TrimSpace(strings.TrimPrefix(line, "# Source: ")), true
		}
		return "", false
	}
	return "", false
}

// parseHelmInvocations returns the invocation markers of a rendered document
// in order, each with the line it emits once the marker lines are removed and
// the position of its action in the source template as written.
func parseHelmInvocations(content string) model.HelmInvocations {
	if !hasInvocationMarker(content) {
		return nil
	}
	var invocations model.HelmInvocations
	var open []int
	printed := map[int]bool{}
	kept := 0
	for _, line := range strings.Split(content, "\n") {
		if rest, end := strings.CutPrefix(strings.TrimLeft(line, " \t"), invocationEnd); end {
			// The end and the line break before it go: rest joins the line before.
			if len(open) > 0 {
				invocations[open[len(open)-1]].RenderedEnd = kept + 1
				open = open[:len(open)-1]
			}
			if kept > 0 || rest == "" {
				continue
			}
			line = rest
		}
		marker, ok := parseInvocationMarker(line)
		if !ok {
			kept++
			if strings.TrimSpace(line) != "" {
				for _, i := range open {
					printed[i] = true
				}
			}
			continue
		}
		open = append(open, len(invocations))
		invocations = append(invocations, model.HelmInvocationAt{
			RenderedLine: kept + 1,
			Position:     model.ResourceLine{Line: marker.Line, Col: marker.Col},
		})
	}
	// An invocation that printed only blank lines emitted nothing of the
	// document, and one inside the output of another is not in this template.
	emitting := make(model.HelmInvocations, 0, len(invocations))
	for i, invocation := range invocations {
		if (printed[i] || invocation.RenderedEnd == 0) && !nestedInvocation(invocations[:i], invocation) {
			emitting = append(emitting, invocation)
		}
	}
	if len(emitting) == 0 {
		return nil
	}
	return emitting
}

func nestedInvocation(before model.HelmInvocations, invocation model.HelmInvocationAt) bool {
	for _, outer := range before {
		if invocation.RenderedLine < outer.RenderedEnd {
			return true
		}
	}
	return false
}

func onlySourceHeader(document string) bool {
	for _, line := range strings.Split(document, "\n") {
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, "# Source: ") {
			return false
		}
	}
	return true
}

func looksLikeManifest(split string) bool {
	return len(topLevelAPIVersionLines(strings.Split(split, "\n"), true)) > 0
}

// chartSourceKey normalizes Helm source paths for cross-platform lookup.
func chartSourceKey(path string) string {
	path = strings.ReplaceAll(path, `\`, `/`)
	return filepath.ToSlash(filepath.Clean(path))
}

// chartRelativeFromSource strips the leading chart name segment from a normalized
// Helm manifest source path (e.g. test_helm/crds/widget.yaml -> crds/widget.yaml).
func chartRelativeFromSource(sourceKey string) (string, bool) {
	parts := strings.Split(sourceKey, "/")
	if len(parts) < 2 {
		return "", false
	}
	return strings.Join(parts[1:], "/"), true
}

// helmChartPath joins Helm chart-relative segments with forward slashes.
func helmChartPath(parts ...string) string {
	elems := make([]string, 0, len(parts))
	for _, part := range parts {
		part = filepath.ToSlash(part)
		for _, segment := range strings.Split(part, "/") {
			if segment != "" && segment != "." {
				elems = append(elems, segment)
			}
		}
	}
	return strings.Join(elems, "/")
}

type sourceMetadata struct {
	original      []byte
	idMap         map[int]interface{}
	isCRD         bool
	idMapPrepared bool
}

func (s *sourceMetadata) ensureIDMap() {
	if s.idMapPrepared {
		return
	}
	s.idMap = getIDMap(s.original)
	s.idMapPrepared = true
}

func indexSources(files []*chart.File, stamped stampedSources) map[string]*sourceMetadata {
	sources := make(map[string]*sourceMetadata, len(files))
	for _, file := range files {
		original := stamped.of(file)
		if bytes.IndexByte(original, '\r') >= 0 {
			original = bytes.ReplaceAll(original, []byte{'\r'}, nil)
		}
		sources[chartSourceKey(file.Name)] = &sourceMetadata{
			original: original,
			isCRD:    isCRDSourcePath(file.Name),
		}
	}
	return sources
}

func isCRDSourcePath(name string) bool {
	parts := strings.Split(chartSourceKey(name), "/")
	if len(parts) == 0 {
		return false
	}
	index := 1
	for index < len(parts) {
		switch parts[index] {
		case crdDirName:
			return index+1 < len(parts)
		case dependenciesDirName:
			index += 2
		default:
			return false
		}
	}
	return false
}

// packagedDependency is a dependency rendered from a chart archive: parent is
// the directory of the chart whose charts/ holds the archive, name what the
// dependency renders as (its alias when it has one), and root the path Helm
// names its files under.
type packagedDependency struct {
	parent, name, root string
	chart              *chart.Chart
}

// path is where the file Helm names name would be if the archive were
// unpacked beside it.
func (p *packagedDependency) path(name string) string {
	rel := strings.TrimPrefix(name, p.root+"/")
	return filepath.Join(p.parent, dependenciesDirName, p.name, filepath.FromSlash(rel))
}

// sourceLocation is where a source file of the render comes from.
type sourceLocation struct {
	realPath string
	archive  *packagedDependency
}

// updateName returns the templates of charts and its dependencies named as
// Helm reports them. They are copies: the aliases of one chart share its files,
// each rendered under its own name. stamped gains the copies' sources. archive
// is the packaged dependency charts belongs to, if any; the archives nested in
// it are reported with it.
func updateName(
	template []*chart.File, charts *chart.Chart, name string, locator *fileLocator,
	stamped, namedStamped stampedSources, located map[string]sourceLocation, archive *packagedDependency,
) []*chart.File {
	name = helmChartPath(name)
	if name != charts.Name() {
		name = helmChartPath(name, charts.Name())
	}
	if archive == nil {
		if parent, ok := locator.packagedParent(charts); ok {
			archive = &packagedDependency{parent: parent, name: charts.Name(), root: name, chart: charts}
		}
	}
	locate := func(f *chart.File, sourceName string) {
		key := chartSourceKey(sourceName)
		if real, ok := locator.realPath(f); ok {
			located[key] = sourceLocation{realPath: real}
		} else if archive != nil {
			located[key] = sourceLocation{realPath: archive.path(key), archive: archive}
		}
	}
	for _, temp := range charts.Templates {
		named := &chart.File{Name: helmChartPath(name, temp.Name), Data: temp.Data}
		if source, ok := stamped[temp]; ok {
			namedStamped[named] = source
		}
		locate(temp, named.Name)
		template = append(template, named)
	}
	for _, f := range localCRDFiles(charts) {
		rel := crdChartRelativePath(f.Name)
		crd := &chart.File{
			Name: helmChartPath(name, rel),
			Data: f.Data,
		}
		locate(f, crd.Name)
		template = append(template, crd)
	}
	for _, dep := range charts.Dependencies() {
		template = updateName(template, dep, helmChartPath(name, dependenciesDirName), locator, stamped, namedStamped, located, archive)
	}
	return template
}

// getIdMap will construct a map with ids with the corresponding lines as keys
// for use in detector
func getIDMap(originalData []byte) map[int]interface{} {
	ids := make(map[int]interface{})
	idHelm := -1
	lineRange := model.HelmIDLineRange{Start: 1, End: 0}
	for line, stringLine := range strings.Split(string(originalData), "\n") {
		if id, ok := helmmarker.ParseIDLine(stringLine); ok {
			if idHelm != -1 {
				lineRange.End = line - 1
				ids[idHelm] = lineRange
			}
			idHelm = id.Line
			lineRange = model.HelmIDLineRange{Start: line, End: line}
		} else if idHelm != -1 {
			lineRange.End = line
		}
	}
	ids[idHelm] = lineRange

	return ids
}
