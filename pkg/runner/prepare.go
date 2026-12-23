/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package runner

import (
	"cmp"
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/DataDog/datadog-iac-scanner/pkg/analyzer"
	"github.com/DataDog/datadog-iac-scanner/pkg/engine/provider"
	"github.com/DataDog/datadog-iac-scanner/pkg/logger"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	iacplatforms "github.com/DataDog/datadog-iac-scanner/pkg/platforms"
	"github.com/DataDog/datadog-iac-scanner/pkg/utils"
	"github.com/pkg/errors"
	"github.com/rs/zerolog"
)

// contentCacheMu guards concurrent deletes from the shared contentCache map
// during parallel dispatchFile calls.
var contentCacheMu sync.Mutex

// chartJobsPerCPU bounds the ordered render window. Waiting jobs release
// their CPU slots so later charts can keep rendering. Eight jobs per CPU
// reduced chart scan time compared with two or four in corpus measurements.
const chartJobsPerCPU = 8

// DiskSourceProvider returns the disk provider when every service shares one.
func DiskSourceProvider(services []*Service) (*provider.FileSystemSourceProvider, bool) {
	if len(services) == 0 {
		return nil, false
	}
	fsp, ok := services[0].SourceProvider.(*provider.FileSystemSourceProvider)
	if !ok {
		return nil, false
	}
	for _, s := range services[1:] {
		if other, ok := s.SourceProvider.(*provider.FileSystemSourceProvider); !ok || other != fsp {
			return nil, false
		}
	}
	return fsp, true
}

// MemorySourceProvider returns the memory provider when every service shares one.
func MemorySourceProvider(services []*Service) (*provider.MemorySourceProvider, bool) {
	if len(services) == 0 {
		return nil, false
	}
	mp, ok := services[0].SourceProvider.(*provider.MemorySourceProvider)
	if !ok {
		return nil, false
	}
	for _, s := range services[1:] {
		if other, ok := s.SourceProvider.(*provider.MemorySourceProvider); !ok || other != mp {
			return nil, false
		}
	}
	return mp, true
}

// preparedSource is what the shared prepare needs from a source provider. The
// disk walk (the CLI) and the IDE's pushed files differ only here: how files
// are listed (with charts rendered in batches), how their bytes are
// read, how a file is routed to parsers, and what a chart's outcome records.
type preparedSource interface {
	WalkInventoryWithChartBatches(ctx context.Context, extensions model.Extensions,
		render provider.ChartBatchRenderer) ([]provider.InventoryFile, error)
	// chartFailed runs when a chart fails to render; its raw files are scanned instead.
	chartFailed(chartPath string)
	// readContent returns nil content and a nil contentErr to skip the file.
	// contentErr is handed to the sinks; err aborts the scan.
	readContent(ctx context.Context, filePath string, maxFileSize int) (c *Content, contentErr, err error)
	// platform is the file's platform for parser routing, "" when undetermined.
	platform(ctx context.Context, services []*Service, filePath string, c *Content) string
	// excluded reports a file the analyzer would leave out of the scan.
	excluded(filePath string, content []byte) bool
}

// PrepareDiskSources walks the disk once, renders each chart once, and dispatches
// files to parsers. It serves every disk scan.
func PrepareDiskSources(ctx context.Context,
	fsp *provider.FileSystemSourceProvider,
	services []*Service,
	scanID string,
	maxResolverDepth int) error {
	chartPool := utils.PoolOptions{CPUBound: true}
	filePool := utils.PoolOptions{MinWorkers: utils.IOMinWorkers, MaxWorkers: utils.IOMaxWorkers}
	return prepareSources(ctx, diskSource{fsp}, services, scanID, maxResolverDepth,
		chartPool, filePool)
}

// PrepareMemorySources is PrepareDiskSources over the files the IDE pushed, and
// the path every server scan takes. A chart that fails to render escalates its
// directory via the missing set.
func PrepareMemorySources(ctx context.Context,
	mp *provider.MemorySourceProvider,
	services []*Service,
	scanID string,
	maxResolverDepth int) error {
	pool := utils.PoolOptions{CPUBound: true}
	return prepareSources(ctx, memorySource{mp}, services, scanID, maxResolverDepth,
		pool, pool)
}

// prepareSources lists src's files, rendering each Helm chart once (parents
// before their subcharts under charts/, which the parent renders), and hands
// every listed file to the parsers for its platform. Only a rendered chart's
// Helm files are withheld from the parsers, never other files under its root.
// Charts render on chartPool and listed files are dispatched on filePool.
func prepareSources(ctx context.Context,
	src preparedSource,
	services []*Service,
	scanID string,
	maxResolverDepth int,
	chartPool, filePool utils.PoolOptions) error {
	contextLogger := logger.FromContext(ctx)

	unrendered := &unrenderedHelmCharts{}
	coverage := &renderCoverage{}
	render := prepareChartBatches(chartPool,
		func(ctx context.Context, chartPath string) (resolvedChart, bool) {
			return resolveChart(ctx, src, services, chartPath, unrendered)
		},
		func(ctx context.Context, chart *resolvedChart) {
			coverage.add(chart.files.Covered)
			coverage.addEmitted(chart.files.Emitted)
			storeChart(ctx, services, chart, scanID, maxResolverDepth, coverage)
		})
	files, err := src.WalkInventoryWithChartBatches(ctx, unionExtensions(services), render)
	if err != nil {
		return errors.Wrap(err, "failed to walk sources")
	}
	unrendered.log(ctx)
	if err := ctx.Err(); err != nil {
		return err
	}
	// Every chart is stored by now: an emitting template whose rendered copy an
	// earlier chart's render stored, and this one dropped as a repeat, counts.
	coverage.add(emittedCoverage(ctx, src, services, coverage.emitted, coverage.stored))
	files = coverage.withoutRaw(files)
	if d, ok := src.(diskSource); ok {
		files = renderKustomizeRoots(ctx, d.Kustomize(), d.ChartRoots(), services, files, scanID,
			maxResolverDepth)
	}

	contextLogger.Info().Msgf("Collected %d files to process across %d parsers", len(files), len(services))

	routing := buildExtensionRouting(services)
	return utils.ForEach(ctx, files, filePool,
		func(ctx context.Context, f provider.InventoryFile, _ int) error {
			return dispatchFile(ctx, src, routing[f.Ext], f.Path, scanID, maxResolverDepth)
		})
}

// renderCoverage collects the Helm template paths that successful renders
// cover, whether they rendered output or not. A covered template is not scanned
// raw: the raw template of a dependency that only renders with its parent's
// values fails to render, and a template disabled by a condition would be
// reported although the render left it out.
type renderCoverage struct {
	mu    sync.Mutex
	paths map[string]struct{}
	// stored holds the paths of the rendered files stored, by any chart.
	stored map[string]struct{}
	// emitted holds the chart files the renders emitted unchanged.
	emitted []model.EmittedFile
}

// addStored records rendered files stored: covered, and standing for the
// files they emit.
func (s *renderCoverage) addStored(paths []string) {
	s.add(paths)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stored == nil {
		s.stored = make(map[string]struct{}, len(paths))
	}
	for _, p := range paths {
		s.stored[filepath.Clean(filepath.FromSlash(p))] = struct{}{}
	}
}

func (s *renderCoverage) addEmitted(files []model.EmittedFile) {
	if len(files) == 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.emitted = append(s.emitted, files...)
}

func (s *renderCoverage) add(paths []string) {
	if len(paths) == 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.paths == nil {
		s.paths = make(map[string]struct{}, len(paths))
	}
	for _, p := range paths {
		s.paths[filepath.Clean(filepath.FromSlash(p))] = struct{}{}
	}
}

// withoutRaw drops files covered by a render, and repeated paths from
// overlapping scan inputs.
func (s *renderCoverage) withoutRaw(files []provider.InventoryFile) []provider.InventoryFile {
	seen := make(map[string]struct{}, len(files))
	kept := files[:0]
	for _, f := range files {
		path := filepath.Clean(filepath.FromSlash(f.Path))
		if _, covered := s.paths[path]; covered {
			continue
		}
		if _, duplicate := seen[path]; duplicate {
			continue
		}
		seen[path] = struct{}{}
		kept = append(kept, f)
	}
	return kept
}

// emittedCoverage returns the files a render emitted unchanged whose rendered
// copies stand for them, so their raw copies are not scanned. Every template
// emitting one must have been stored, which a template no parser reads, such
// as a .tpl one, is not, and must be in the scope of the scan's path filters,
// and of those of every rule that reports at the raw file, or the findings on
// the copies are dropped. The raw file
// must also be read as Kubernetes, as the copies are, or the findings of its
// own platform are lost. Any other emitted file is still scanned raw.
func emittedCoverage(ctx context.Context, src preparedSource, services []*Service,
	emitted []model.EmittedFile, stored map[string]struct{}) []string {
	var covered []string
	for _, f := range emitted {
		if slices.ContainsFunc(f.By, func(by string) bool {
			_, ok := stored[filepath.Clean(filepath.FromSlash(by))]
			return !ok || services[0].outOfScope(by) || services[0].Inspector.RulePathFiltersExclude(by, f.Path)
		}) {
			continue
		}
		if !strings.EqualFold(rawPlatform(ctx, src, services, f.Path), iacplatforms.Kubernetes) {
			continue
		}
		covered = append(covered, f.Path)
	}
	return covered
}

// rawPlatform is the platform a raw file would be routed to, "" when it is undetermined.
func rawPlatform(ctx context.Context, src preparedSource, services []*Service, path string) string {
	memory, ok := src.(memorySource)
	if !ok {
		return src.platform(ctx, services, path, nil)
	}
	c, contentErr, err := memory.readContent(ctx, path, -1)
	if c == nil || contentErr != nil || err != nil {
		return ""
	}
	return memory.platform(ctx, services, path, c)
}

// reportRenderFailure logs a chart that failed to render. A failed Helm chart's
// raw templates are never valid YAML, so its parse errors are silenced for every
// service.
func reportRenderFailure(ctx context.Context, services []*Service, kind model.FileKind, chartPath string, err error) {
	if kind == model.KindHELM {
		// Always record a non-nil UnrenderedChart so raw templates under this
		// failed chart carry explicit provenance even when Chart.yaml is
		// unreadable or unnamed.
		chart := &model.UnrenderedChart{}
		var rendering *model.ChartRenderError
		if errors.As(err, &rendering) {
			chart = &rendering.Chart
		}
		for _, s := range services {
			s.recordFailedHelmChart(chartPath, chart)
		}
		// The render failed even if the chart's files parse elsewhere, such
		// as a dependency rendered on its own.
		if len(services) > 0 && services[0].Tracker != nil && !services[0].chartOutOfScope(chartPath) {
			services[0].Tracker.TrackRenderFailed(chartPath)
		}
	}
	if len(services) > 0 && services[0].chartOutOfScope(chartPath) {
		contextLogger := logger.FromContext(ctx)
		contextLogger.Debug().Str(zerolog.ErrorFieldName, redactErrorForLog(err)).
			Msgf("skipping unrenderable chart excluded by the path filters: %s", chartPath)
		return
	}
	logResolveError(ctx, kind, chartPath, err)
}

type resolvedChart struct {
	path  string
	kind  model.FileKind
	files model.ResolvedFiles
}

// prepareChartBatches keeps a bounded number of Helm renders in flight.
// Deduplication follows source order, while rendering and storing can overlap.
func prepareChartBatches(pool utils.PoolOptions,
	resolve func(context.Context, string) (resolvedChart, bool),
	store func(context.Context, *resolvedChart)) provider.ChartBatchRenderer {
	seen := make(helmRenderSet)
	runCPU := func(_ context.Context, fn func() error) error { return fn() }
	if pool.CPUBound {
		runCPU = utils.CPUBound
		pool.CPUBound = false
		pool.Workers = chartJobsPerCPU * utils.AdjustNumWorkers(pool.Workers)
	}
	return func(ctx context.Context, roots []string) ([]bool, error) {
		rendered := make([]bool, len(roots))
		turn := make([]chan struct{}, len(roots)+1)
		for i := range turn {
			turn[i] = make(chan struct{})
		}
		close(turn[0])
		err := utils.ForEach(ctx, roots, pool, func(ctx context.Context, root string, i int) error {
			var chart resolvedChart
			if err := runCPU(ctx, func() error {
				chart, rendered[i] = resolve(ctx, root)
				return nil
			}); err != nil {
				return err
			}
			select {
			case <-turn[i]:
			case <-ctx.Done():
				return ctx.Err()
			}
			if chart.kind == model.KindHELM {
				occurrences := map[string]int{}
				chart.files.File = slices.DeleteFunc(chart.files.File, func(f model.ResolvedHelm) bool {
					return !seen.add(&f, occurrences)
				})
			}
			close(turn[i+1])
			if !rendered[i] {
				return nil
			}
			return runCPU(ctx, func() error {
				store(ctx, &chart)
				return nil
			})
		})
		return rendered, err
	}
}

func resolveChart(
	ctx context.Context,
	src preparedSource,
	services []*Service,
	chartPath string,
	unrendered *unrenderedHelmCharts,
) (chart resolvedChart, rendered bool) {
	defer func() {
		if r := recover(); r != nil {
			utils.HandlePanic(ctx, r, "Recovered from panic while rendering Helm chart "+chartPath)
			rendered = false
		}
	}()
	resFiles, kind, err := services[0].resolveOnly(ctx, chartPath)
	if kind == model.KindCOMMON {
		return resolvedChart{}, true
	}
	if err != nil {
		if kind == model.KindHELM {
			unrendered.record(err)
		}
		reportRenderFailure(ctx, services, kind, chartPath, err)
		// A missing deploy-time value is not a file the IDE can push. Re-requesting
		// the chart directory cannot supply it; the raw templates are still scanned.
		// Nor is a chart ignore-paths excludes asked for: its failure is not reported.
		if (kind != model.KindHELM || !helmRenderNeedsNoFiles(err)) && !services[0].chartOutOfScope(chartPath) {
			src.chartFailed(chartPath)
		}
		return resolvedChart{}, false
	}
	return resolvedChart{path: chartPath, kind: kind, files: resFiles}, true
}

func storeChart(ctx context.Context, services []*Service, chart *resolvedChart, scanID string,
	maxResolverDepth int, coverage *renderCoverage) {
	// A panic while storing leaves documents already stored: the chart still
	// counts as rendered, so its raw templates are not scanned on top of them.
	defer func() {
		if r := recover(); r != nil {
			contextLogger := logger.FromContext(ctx)
			contextLogger.Error().Msgf("panic storing the resolved files of chart %s: %v", chart.path, r)
		}
	}()
	routed := services
	if chart.kind == model.KindHELM {
		if platform, ok := analyzer.PlatformForKind(chart.kind); ok {
			routed = servicesForPlatformAndParserKind(services, platform, model.KindYAML)
		}
	}
	for _, s := range routed {
		coverage.addStored(s.storeResolvedFiles(ctx, &chart.files, chart.kind, scanID, maxResolverDepth))
	}
}

// dispatchFile feeds one listed file's content to the services whose parser
// supports its extension, narrowed to the parsers for its platform.
func dispatchFile(ctx context.Context,
	src preparedSource,
	services []*Service,
	filePath, scanID string,
	maxResolverDepth int) error {
	if len(services) == 0 {
		return nil
	}
	c, contentErr, err := src.readContent(ctx, filePath, services[0].PlanDir.MaxFileSize(filePath, services[0].MaxFileSize))
	if readErr := cmp.Or(err, contentErr); readErr != nil && services[0].outOfScope(filePath) {
		// Read for context only: an excluded file that cannot be read does not fail the scan.
		contextLogger := logger.FromContext(ctx)
		contextLogger.Debug().Str(zerolog.ErrorFieldName, redactErrorForLog(readErr)).
			Msgf("skipping unreadable file excluded by the path filters: %s", filePath)
		return nil
	}
	if err != nil {
		return err
	}
	if c == nil && contentErr == nil {
		return nil
	}
	if c != nil && c.Content != nil && src.excluded(filePath, *c.Content) {
		return nil
	}
	if len(services) > 1 {
		services = servicesForPlatform(services, src.platform(ctx, services, filePath, c))
	}

	for i, s := range services {
		content := c
		if i > 0 {
			content = cloneContent(c)
		}
		if err := s.sinkContent(ctx, filePath, scanID, content, contentErr, maxResolverDepth); err != nil {
			return err
		}
	}
	return nil
}

// diskSource is the CLI's source: the walked (or analyzer-prebuilt) inventory,
// read from disk or the analyzer's content cache, routed by the analyzer's
// per-file platform.
type diskSource struct {
	*provider.FileSystemSourceProvider
}

func (diskSource) chartFailed(string) {}

// The analyzer already left excluded files out of the inventory.
func (diskSource) excluded(string, []byte) bool { return false }

func (d diskSource) readContent(ctx context.Context, filePath string, maxFileSize int) (*Content, error, error) {
	if contentCache := d.ContentCache(); contentCache != nil {
		norm := filepath.ToSlash(filePath)
		contentCacheMu.Lock()
		cached, ok := contentCache[norm]
		contentCacheMu.Unlock()
		if ok {
			c, getErr := contentFromBytes(cached, maxFileSize, filePath)
			// contentFromBytes copies the bytes: delete the cache entry so the raw-byte
			// cache drains during the walk (concurrent, so guard the write).
			contentCacheMu.Lock()
			delete(contentCache, norm)
			contentCacheMu.Unlock()
			if getErr != nil {
				// The cached content was rejected (e.g. over the size limit);
				// re-reading the file from disk would only fail the same way,
				// so surface the error directly.
				return nil, nil, errors.Wrapf(getErr, "failed to get file content: %s", filePath)
			}
			return c, nil, nil
		}
	}
	f, err := os.Open(filepath.Clean(filePath))
	if err != nil {
		if provider.IgnoreDamagedFile(ctx, filepath.Clean(filePath)) {
			return nil, nil, nil
		}
		return nil, nil, errors.Wrap(err, "failed to open file")
	}
	buf := scanReadBufferPool.Get().(*[]byte)
	c, getErr := getContent(f, *buf, maxFileSize, filePath)
	scanReadBufferPool.Put(buf)
	_ = f.Close()
	return c, getErr, nil
}

func (diskSource) platform(_ context.Context, services []*Service, filePath string, _ *Content) string {
	return sharedFilePlatform(services, filePath)
}

// memorySource is the server's source: the pushed files, read from the
// request's in-memory FS. The analyzer never walks pushed content, so each
// file is classified here, from its bytes, the way the analyzer classifies a
// file on disk.
type memorySource struct {
	*provider.MemorySourceProvider
}

func (m memorySource) chartFailed(chartPath string) {
	m.RecordMissing(chartPath)
}

func (memorySource) excluded(filePath string, content []byte) bool {
	return analyzer.ExcludedByContent(filePath, content)
}

func (m memorySource) readContent(ctx context.Context, filePath string, maxFileSize int) (*Content, error, error) {
	content, err := m.ReadFile(filePath)
	if err != nil {
		// Pushed files always read; a miss means the file was withdrawn after
		// the provider snapshot — skip rather than fail the scan.
		contextLogger := logger.FromContext(ctx)
		contextLogger.Warn().Msgf("memory dispatch: could not read pushed file %s: %v", filePath, err)
		return nil, nil, nil
	}
	c, getErr := contentFromBytes(content, maxFileSize, filePath)
	if getErr != nil {
		return nil, nil, errors.Wrapf(getErr, "failed to get file content: %s", filePath)
	}
	return c, nil, nil
}

func (memorySource) platform(ctx context.Context, services []*Service, filePath string, c *Content) string {
	if c == nil || c.Content == nil {
		return ""
	}
	return analyzer.ClassifyFile(ctx, services[0].Parser.FS(), filePath, *c.Content, services[0].Platforms)
}

func sharedFilePlatform(services []*Service, filePath string) string {
	path := filepath.ToSlash(filePath)
	platform := ""
	for _, service := range services {
		candidate, ok := service.FilePlatform[path]
		if !ok {
			continue
		}
		if platform != "" && !strings.EqualFold(platform, candidate) {
			return ""
		}
		platform = candidate
	}
	return platform
}

func servicesForPlatform(services []*Service, platform string) []*Service {
	if platform == "" {
		return services
	}
	routed := make([]*Service, 0, len(services))
	for _, service := range services {
		if containsPlatformFold(service.Parser.Platform, platform) {
			routed = append(routed, service)
		}
	}
	if len(routed) == 0 {
		return services
	}
	return routed
}

func cloneContent(c *Content) *Content {
	if c == nil {
		return nil
	}
	var b []byte
	if c.Content != nil {
		b = append(b, *c.Content...)
	}
	return &Content{
		Content:        &b,
		CountLines:     c.CountLines,
		IsMinified:     c.IsMinified,
		CountResources: c.CountResources,
	}
}

func servicesForPlatformAndParserKind(
	services []*Service,
	platform string,
	kind model.FileKind,
) []*Service {
	routed := make([]*Service, 0, len(services))
	for _, service := range services {
		if service.Parser.Parsers.GetKind() == kind &&
			containsPlatformFold(service.Parser.Platform, platform) {
			routed = append(routed, service)
		}
	}
	if len(routed) == 0 {
		return services
	}
	return routed
}

func containsPlatformFold(platforms []string, wanted string) bool {
	for _, platform := range platforms {
		if strings.EqualFold(platform, wanted) {
			return true
		}
	}
	return false
}

func unionExtensions(services []*Service) model.Extensions {
	union := model.Extensions{}
	for _, s := range services {
		for ext := range s.Parser.SupportedExtensions() {
			union[ext] = struct{}{}
		}
	}
	return union
}

func buildExtensionRouting(services []*Service) map[string][]*Service {
	routing := make(map[string][]*Service)
	for _, s := range services {
		for ext := range s.Parser.SupportedExtensions() {
			routing[ext] = append(routing[ext], s)
		}
	}
	return routing
}
