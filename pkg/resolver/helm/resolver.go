package helm

import (
	"bytes"
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/DataDog/datadog-iac-scanner/pkg/logger"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
	"github.com/pkg/errors"
	"gopkg.in/yaml.v3"
	"helm.sh/helm/v3/pkg/chart"
	"helm.sh/helm/v3/pkg/release"
	"helm.sh/helm/v3/pkg/releaseutil"
)

// Resolver is an instance of the helm resolver. A nil fsys falls back to the
// real filesystem; the server passes the request's in-memory FS.
type Resolver struct {
	fsys       vfs.FS
	chartIndex *chartIndex
}

// NewResolver builds a helm resolver reading chart files from fsys.
func NewResolver(fsys vfs.FS) *Resolver {
	return &Resolver{fsys: fsys}
}

// WithChartRoots lets missing chart dependencies be resolved from the other
// charts in the scan (see attachMissingDependencies).
func (r *Resolver) WithChartRoots(roots []string) *Resolver {
	if len(roots) > 0 {
		r.chartIndex = newChartIndex(r.filesystem(), roots)
	}
	return r
}

// splitManifest keeps the information of the manifest splitted by source
type splitManifest struct {
	path      string
	position  int
	content   []byte
	original  []byte
	sourceMap model.HelmSourceMap
	isCRD     bool
	// unknown is set for a template's document rendered with values the
	// repository does not set.
	unknown bool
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
	splits, loaded, emitted, excluded, err := renderHelm(ctx, fsys, r.chartIndex, filePath)
	if err != nil {
		return model.ResolvedFiles{}, errors.Wrap(err, "failed to render helm chart")
	}
	// Pushed charts are addressed with "/" on every OS, so their resolved files
	// must be too; disk charts keep the OS separator.
	slashPaths := vfs.IsInMemory(fsys)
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
	for _, t := range loaded {
		if _, ok := chartRelativeFromSource(t.key); ok {
			rfiles.Covered = append(rfiles.Covered, reportedPath(t.key, t.realPath))
		}
	}
	for _, e := range emitted {
		file := model.EmittedFile{Path: resolvedChartFilePath(filePath, e.name, slashPaths)}
		for _, i := range e.by {
			split := &(*splits)[i]
			file.By = append(file.By, reportedPath(chartSourceKey(split.path), split.realPath))
		}
		rfiles.Emitted = append(rfiles.Emitted, file)
	}
	contextLogger.Debug().Msgf("Processing %d helm manifest splits from chart '%s'", len(*splits), filePath)
	archives := newArchiveLocations(fsys)
	for i := range *splits {
		split := &(*splits)[i]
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
			FileName:      origpath,
			ResolverRoot:  filePath,
			RenderedPath:  sourceKey,
			SplitPosition: split.position,
			Reported:      source.reported,
			Archive:       source.archive,
			Content:       split.content,
			OriginalData:  split.original,
			SourceMap:     split.sourceMap,
			IsCRD:         split.isCRD,
			// A CRD is copied as written: it reads no value.
			UnknownValues: split.unknown && !split.isCRD,
		})
	}
	contextLogger.Debug().Msgf("Successfully processed %d helm files from chart '%s'", len(rfiles.File), filePath)
	return rfiles, nil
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

// renderHelm will use helm library to render helm charts, with the first set
// of the repository's values that renders it (see valuesSource). A chart that
// fails to render with the dependencies attached from elsewhere in the scan is
// rendered again without them, as it was before they were attached. A chart
// no values render fails as it does with its values.yaml.
func renderHelm(ctx context.Context, fsys vfs.FS, index *chartIndex, path string) (
	*[]splitManifest, []loadedTemplate, []emittedChartFile, []string, error,
) {
	contextLogger := logger.FromContext(ctx)
	contextLogger.Debug().Msg("Running helm install")
	// Each render with other values reads the chart's files the first time only.
	loads := new(chartFiles)
	render := func(attach bool, source *valuesSource) (*release.Release, *chart.Chart, *renderSources, []string, *fileLocator, error) {
		manifest, loadedChart, sources, excluded, locator, err := runInstall(ctx, path, fsys, loads, index, attach, newClient(ctx), source, nil)
		if err != nil && locator.attachedAny() {
			contextLogger.Debug().Msgf("Rendering chart '%s' again without the dependencies attached from the scan: %v", path, err)
			return runInstall(ctx, path, fsys, loads, index, false, newClient(ctx), source, nil)
		}
		return manifest, loadedChart, sources, excluded, locator, err
	}
	manifest, loadedChart, sources, excluded, locator, err := render(true, &valuesSource{})
	if errors.As(err, new(valuesError)) {
		files := ciValuesSources(loads.confined(ctx, fsys, path))
		tries := make([]valuesSource, 0, 2*len(files)+1)
		tries = append(tries, files...)
		for _, f := range files {
			f.complete = true
			tries = append(tries, f)
		}
		tries = append(tries, valuesSource{complete: true})
		for i := range tries {
			got, gotChart, gotSources, gotExcluded, gotLocator, gotErr := render(true, &tries[i])
			if gotErr == nil {
				manifest, loadedChart, sources, excluded, locator, err = got, gotChart, gotSources, gotExcluded, gotLocator, nil
				break
			}
		}
	}
	if err != nil {
		return nil, nil, nil, []string{}, err
	}
	splits, loaded := splitManifestYAML(manifest, loadedChart, sources, locator)
	rendered := loadedChart
	if rendered == nil {
		rendered = manifest.Chart
	}
	return splits, loaded, renderedChartFiles(rendered, *splits), excluded, nil
}

// loadedTemplate is a template file the render loaded, whether or not it
// rendered output. key is its chart source key, and realPath is where Helm
// really found it when that is not the place the scan reports it.
type loadedTemplate struct {
	key      string
	realPath string
}

// splitManifestYAML will split the rendered file and return its content by template as well as the template path.
// sources gives the templates as written and the source maps of their documents.
//
// For files of dependencies it also reports, through locator, the path they
// really have and the archive they come from.
func splitManifestYAML(
	template *release.Release, loadedChart *chart.Chart, sources *renderSources, locator *fileLocator,
) (*[]splitManifest, []loadedTemplate) {
	sourceChart := loadedChart
	if sourceChart == nil {
		sourceChart = template.Chart
	}
	if sources == nil {
		sources = &renderSources{}
	}
	if sources.written == nil {
		sources.written = writtenSources{}
	}
	files := make([]*chart.File, 0)
	located := map[string]sourceLocation{}
	files = updateName(files, sourceChart, sourceChart.Name(), locator, sources.written, located, nil)
	loaded := make([]loadedTemplate, 0, len(files))
	for _, f := range files {
		key := chartSourceKey(f.Name)
		loaded = append(loaded, loadedTemplate{key: key, realPath: located[key].realPath})
	}
	var splitedManifest []splitManifest
	splitedSource := sources.releaseSplits(template.Manifest)
	sourceData := indexSources(files, sources.written)
	var lastSource string
	for i, splited := range splitedSource {
		splited = strings.ReplaceAll(splited, "\r", "")
		sourcePath, hasSource := parseManifestSource(splited)
		if hasSource {
			// The path outlives the split, which it would otherwise hold.
			sourcePath = strings.Clone(chartSourceKey(sourcePath))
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
		var sourceMap model.HelmSourceMap
		if source.isCRD {
			sourceMap = source.crdSourceMap(splited)
		} else if content, ok := documentContent(splited); ok {
			if origins, ok := sources.maps.take(sourceKey, content); ok {
				sourceMap = splitSourceMap(splited, origins)
			}
		}
		splitedManifest = append(splitedManifest, splitManifest{
			path:      sourcePath,
			position:  i + 1,
			content:   []byte(splited),
			original:  source.original,
			sourceMap: sourceMap,
			isCRD:     source.isCRD,
			unknown:   sources.unknown,
			realPath:  located[sourceKey].realPath,
			archive:   located[sourceKey].archive,
		})
	}
	orderTemplateDocuments(splitedManifest)
	return &splitedManifest, loaded
}

// splitSourceMap returns the map of a split's lines, given the map of the
// document after its source header.
func splitSourceMap(split string, document model.HelmSourceMap) model.HelmSourceMap {
	source := strings.Index(split, "# Source: ")
	if source < 0 {
		return nil
	}
	header := strings.Count(split[:source], "\n") + 1
	lines := strings.Count(split, "\n") + 1
	if header+len(document) > lines {
		return nil
	}
	sourceMap := make(model.HelmSourceMap, lines)
	copy(sourceMap[header:], document)
	return sourceMap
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
	original []byte
	isCRD    bool
	// crdLine is the 0-based line of original the next CRD document is
	// looked for from.
	crdLine int
}

// crdSourceMap returns the map of a split of a CRD, which Helm copies from its
// file unchanged: the lines of its next document there, or nil when the
// document is not found.
func (s *sourceMetadata) crdSourceMap(split string) model.HelmSourceMap {
	lines := strings.Split(split, "\n")
	first, last := 0, len(lines)
	for first < last && (strings.TrimSpace(lines[first]) == "" || strings.HasPrefix(lines[first], "# Source: ")) {
		first++
	}
	for last > first && strings.TrimSpace(lines[last-1]) == "" {
		last--
	}
	if first == last {
		return nil
	}
	original := strings.Split(string(s.original), "\n")
	for at := s.crdLine; at+last-first <= len(original); at++ {
		head, ok := crdDocumentAt(original, at, lines[first:last])
		if !ok {
			continue
		}
		sourceMap := make(model.HelmSourceMap, len(lines))
		for i := first; i < last; i++ {
			if text := lines[i]; strings.TrimSpace(text) != "" {
				col := len(text) - len(strings.TrimLeft(text, " \t"))
				if i == first {
					col += head
				}
				sourceMap[i] = model.HelmOrigin{Line: at + i - first + 1, Col: col}
			}
		}
		s.crdLine = at + last - first
		return sourceMap
	}
	return nil
}

// crdDocumentAt reports whether the lines of a CRD document are those of
// original from line at, and at which byte of that line the first one starts.
// The split of the manifest starts a document after its separator, so that
// "--- # comment" leaves "# comment" as its first line, and Helm trims the
// whitespace that ends it.
func crdDocumentAt(original []string, at int, lines []string) (int, bool) {
	end := at + len(lines) - 1
	matches := func(head int) bool {
		firstLine, lastLine := original[at][head:], original[end]
		if end == at {
			lastLine = firstLine
		} else if firstLine != lines[0] || !slices.Equal(original[at+1:end], lines[1:len(lines)-1]) {
			return false
		}
		suffix, ok := strings.CutPrefix(lastLine, lines[len(lines)-1])
		return ok && strings.TrimSpace(suffix) == ""
	}
	if matches(0) {
		return 0, true
	}
	rest, ok := strings.CutPrefix(original[at], "---")
	if !ok {
		return 0, false
	}
	head := len(original[at]) - len(strings.TrimLeft(rest, " \t\f"))
	return head, matches(head)
}

func indexSources(files []*chart.File, written writtenSources) map[string]*sourceMetadata {
	sources := make(map[string]*sourceMetadata, len(files))
	for _, file := range files {
		original := written.of(file)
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
// each rendered under its own name. written gains the copies' sources. archive
// is the packaged dependency charts belongs to, if any; the archives nested in
// it are reported with it.
func updateName(
	template []*chart.File, charts *chart.Chart, name string, locator *fileLocator,
	written writtenSources, located map[string]sourceLocation, archive *packagedDependency,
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
		if source, ok := written[temp]; ok {
			written[named] = source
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
		template = updateName(template, dep, helmChartPath(name, dependenciesDirName), locator, written, located, archive)
	}
	return template
}
