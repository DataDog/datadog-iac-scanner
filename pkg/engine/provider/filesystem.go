/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package provider

import (
	"context"
	"fmt"
	ioFs "io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"

	"github.com/DataDog/datadog-iac-scanner/pkg/logger"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/tfpath"
	"github.com/DataDog/datadog-iac-scanner/pkg/utils"
	"github.com/pkg/errors"
	"github.com/yargevad/filepathx"
)

// FileSystemSourceProvider provides a path to be scanned
// and a list of files which will not be scanned
type FileSystemSourceProvider struct {
	paths     []string
	excludes  map[string][]os.FileInfo
	onlyPaths []string
	// chartFilter decides which charts render; see SetChartFilter.
	chartFilter *PathFilter
	// mu guards paths, excludes and unfiltered, which checkConditions grows during
	// a walk and AddUnfilteredPaths extends. SetChartFilter and ChartFilter take
	// it defensively. SetPrebuiltWalk and ReleaseContentCache take no lock and run
	// before a walk starts.
	mu sync.RWMutex

	prebuiltPaths []string
	chartRoots    []string
	contentCache  map[string][]byte
	unfiltered    map[string]struct{}
	kustomize     *KustomizeSettings
}

var (
	queryRegexExcludeTerraCache = regexp.MustCompile(fmt.Sprintf(`^(.*?%s)?\.terra.*`, regexp.QuoteMeta(string(os.PathSeparator))))
	// ErrNotSupportedFile - error representing when a file format is not supported by the scanner
	ErrNotSupportedFile = errors.New("invalid file format")
)

// NewFileSystemSourceProvider initializes a FileSystemSourceProvider with path and files that will be ignored
func NewFileSystemSourceProvider(ctx context.Context, paths, excludes, onlyPaths []string) (*FileSystemSourceProvider, error) {
	contextLogger := logger.FromContext(ctx)
	contextLogger.Debug().Msgf("provider.NewFileSystemSourceProvider()")
	ex := make(map[string][]os.FileInfo, len(excludes))
	osPaths := make([]string, len(paths))
	for idx, path := range paths {
		osPaths[idx] = filepath.FromSlash(path)
	}
	fs := &FileSystemSourceProvider{
		paths:    osPaths,
		excludes: ex,
	}

	var expandedExcludes []string
	for _, exclude := range excludes {
		excludePaths, err := GetExcludePaths(exclude)
		if err != nil {
			return nil, err
		}
		if err := fs.addExcluded(ctx, excludePaths); err != nil {
			return nil, err
		}
		expandedExcludes = append(expandedExcludes, excludePaths...)
	}

	// onlyPaths uses nil/non-nil to signal whether a restriction is in effect:
	//   - nil: no restriction configured → all files pass
	//   - non-nil (even empty): restriction in effect → only matching files pass
	//
	// We initialize onlyPaths as non-nil before appending so that even if all
	// provided glob patterns expand to nothing, the non-nil sentinel is preserved.
	if len(onlyPaths) > 0 {
		fs.onlyPaths = make([]string, 0)
		for _, only := range onlyPaths {
			expanded, err := GetExcludePaths(only)
			if err != nil {
				return nil, err
			}
			fs.onlyPaths = append(fs.onlyPaths, expanded...)
		}
	}
	fs.chartFilter = NewPathFilter(expandedExcludes, fs.onlyPaths)

	return fs, nil
}

// SetChartFilter replaces the filter that decides which charts render, which
// defaults to the provider's own excludes and only-paths. A scan sets the
// user's filters when its excludes also list files kept out of the raw scan
// only, such as JSON templates, whose rendered documents are still scanned.
func (s *FileSystemSourceProvider) SetChartFilter(f *PathFilter) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.chartFilter = f
}

// ChartFilter returns the filter that decides which charts render.
func (s *FileSystemSourceProvider) ChartFilter() *PathFilter {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.chartFilter
}

// AddExcluded add new excluded files to the File System Source Provider
// Hold a mutex before calling this function
func (s *FileSystemSourceProvider) addExcluded(ctx context.Context, excludePaths []string) error {
	contextLogger := logger.FromContext(ctx)
	for _, excludePath := range excludePaths {
		excludePath = filepath.Clean(excludePath)
		info, err := os.Stat(excludePath)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			if sysErr, ok := err.(*ioFs.PathError); ok {
				contextLogger.Warn().Msgf("Failed getting file info for file '%s', Skipping due to: %s, Error number: %d",
					excludePath, sysErr, sysErr.Err.(syscall.Errno))
				continue
			}
			return errors.Wrap(err, "failed to open excluded file")
		}
		if _, ok := s.excludes[info.Name()]; !ok {
			s.excludes[info.Name()] = make([]os.FileInfo, 0)
		}
		s.excludes[info.Name()] = append(s.excludes[info.Name()], info)
	}
	return nil
}

// GetExcludePaths gets all the files that should be excluded
func GetExcludePaths(pathExpressions string) ([]string, error) {
	if strings.ContainsAny(pathExpressions, "*?[") {
		info, err := filepathx.Glob(pathExpressions)
		if err != nil {
			return []string{pathExpressions}, nil
		}
		return info, nil
	}
	return []string{pathExpressions}, nil
}

// GetBasePaths returns base path of FileSystemSourceProvider
func (s *FileSystemSourceProvider) GetBasePaths() []string {
	return s.paths
}

// IgnoreDamagedFile reports whether a damaged or inaccessible file should be skipped.
func IgnoreDamagedFile(ctx context.Context, path string) bool {
	return ignoreDamagedFiles(ctx, path)
}

// IsTerraformCacheDir reports whether path is a Terraform/Terragrunt cache directory
// that should be skipped during repository walks.
func IsTerraformCacheDir(path string) bool {
	return queryRegexExcludeTerraCache.MatchString(path)
}

func (s *FileSystemSourceProvider) AddUnfilteredPaths(paths []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, p := range paths {
		normalized := filepath.ToSlash(p)
		s.paths = append(s.paths, filepath.FromSlash(normalized))
		if s.unfiltered == nil {
			s.unfiltered = make(map[string]struct{})
		}
		s.unfiltered[normalized] = struct{}{}
		if len(s.prebuiltPaths) > 0 {
			s.prebuiltPaths = append(s.prebuiltPaths, normalized)
		}
	}
}

// TerraformFiles returns Terraform/OpenTofu config paths used for module discovery
// before scanning: native .tf/.tofu files plus .tf.json/.tofu.json files.
func (s *FileSystemSourceProvider) TerraformFiles(ctx context.Context) ([]string, error) {
	configExtensions := model.Extensions{
		tfpath.ExtTF: {}, tfpath.ExtTofu: {}, tfpath.ExtTFJSON: {}, tfpath.ExtTofuJSON: {},
	}
	seen := make(map[string]struct{})
	var files []string
	add := func(path string) {
		norm := filepath.ToSlash(path)
		if _, ok := seen[norm]; ok {
			return
		}
		seen[norm] = struct{}{}
		files = append(files, norm)
	}

	for _, scanPath := range s.paths {
		fileInfo, err := os.Stat(scanPath)
		if err != nil {
			return nil, errors.Wrap(err, "failed to open path")
		}
		if !fileInfo.IsDir() {
			if shouldSkip, _, _ := s.checkConditions(ctx, fileInfo, configExtensions, scanPath, nil); !shouldSkip {
				add(scanPath)
			}
			continue
		}

		collected, err := s.collectFiles(ctx, scanPath, configExtensions)
		if err != nil {
			return nil, errors.Wrap(err, "failed to collect files")
		}
		for _, path := range collected {
			add(path)
		}
	}
	sort.Strings(files)
	return files, nil
}

// ignoreDamagedFiles checks whether we should ignore a damaged file from a scan or not.
func ignoreDamagedFiles(ctx context.Context, path string) bool {
	contextLogger := logger.FromContext(ctx)
	shouldIgnoreFile := false
	fileInfo, err := os.Lstat(path)
	if err != nil {
		contextLogger.Warn().Msgf("Failed getting the file info for file '%s'", path)
		return false
	}
	contextLogger.Info().Msgf("No mode type bits are set( is a regular file ) for file '%s' : %t ", path, fileInfo.Mode().IsRegular())

	if fileInfo.Mode()&os.ModeSymlink == os.ModeSymlink {
		contextLogger.Warn().Msgf("File '%s' is a symbolic link - but seems not to be accessible", path)
		shouldIgnoreFile = true
	}

	return shouldIgnoreFile
}

// InventoryFile is a discovered file and its matched extension token.
type InventoryFile struct {
	Path string
	Ext  string
}

// SetPrebuiltWalk reuses analyzer walk inventory to skip a second tree walk.
func (s *FileSystemSourceProvider) SetPrebuiltWalk(paths, chartRoots []string, contentCache map[string][]byte) {
	s.prebuiltPaths = paths
	s.chartRoots = chartRoots
	s.contentCache = contentCache
}

// ContentCache returns bytes read during analyzer classification, keyed by path.
func (s *FileSystemSourceProvider) ContentCache() map[string][]byte {
	return s.contentCache
}

// ReleaseContentCache drops the cached file bytes: only needed during the sink
// phase (parsed files keep their content in OriginalData), and the map is shared
// with the scan Client, so clearing here releases both references.
func (s *FileSystemSourceProvider) ReleaseContentCache() {
	if s.contentCache != nil {
		for k := range s.contentCache {
			delete(s.contentCache, k)
		}
	}
}

// BuildInventoryFromPrebuilt renders Helm charts on chartPool and filters
// pre-collected paths.
func (s *FileSystemSourceProvider) BuildInventoryFromPrebuilt(ctx context.Context,
	extensions model.Extensions, chartPool utils.PoolOptions,
	chartFn func(ctx context.Context, chartPath string) (skip bool)) ([]InventoryFile, error) {
	return s.buildInventoryFromPrebuilt(ctx, extensions, parallelChartRenderer(chartPool, chartFn))
}

func (s *FileSystemSourceProvider) buildInventoryFromPrebuilt(ctx context.Context,
	extensions model.Extensions, render ChartBatchRenderer) ([]InventoryFile, error) {
	inScope, outOfScope := s.partitionChartRoots(s.chartRoots)
	renderedRoots, err := renderChartWaves(ctx, inScope, render)
	if err != nil {
		return nil, err
	}

	files := make([]InventoryFile, 0, len(s.prebuiltPaths))
	for _, path := range s.prebuiltPaths {
		norm := toSlash(path)
		// The analyzer matches ignore-paths by exact path, so the templates of a
		// chart under an ignored directory are listed; scanned raw, they would
		// report unrendered actions.
		if IsHelmChartFile(norm, renderedRoots) || IsHelmChartFile(norm, outOfScope) {
			continue
		}
		if _, ok := s.unfiltered[norm]; !ok {
			excluded, err := s.isPathExcluded(norm)
			if err != nil || excluded {
				continue
			}
		}
		ext := utils.ExtensionFromPath(norm)
		if ext == "" {
			if resolved, err := utils.GetExtension(ctx, norm); err == nil {
				ext = resolved
			}
		}
		if ext == "" || !extensions.Include(ext) {
			continue
		}
		files = append(files, InventoryFile{Path: norm, Ext: ext})
	}
	return files, nil
}

// helmRootFiles are the files Helm itself reads at a chart root; values*.yaml
// alternates are matched separately.
var helmRootFiles = map[string]struct{}{
	"Chart.yaml":         {},
	"Chart.lock":         {},
	"requirements.yaml":  {},
	"requirements.lock":  {},
	"values.schema.json": {},
}

// helmChartDirs are the chart-root subdirectories Helm renders or loads as
// dependencies.
var helmChartDirs = map[string]struct{}{
	"templates": {},
	"crds":      {},
	"charts":    {},
}

// IsHelmChartFile reports whether path is part of the Helm structure of one of
// chartRoots: a file Helm reads at the root (Chart.yaml, values*.yaml, ...) or
// anything under its templates/, crds/ or charts/. Other files that merely sit
// under a chart root (Terraform, plain manifests, CI workflows) are not, so a
// rendered chart does not hide them from their own parsers. A nested chart root
// is covered only when it sits under a parent's charts/, the one place Helm
// loads subcharts from. A "." root is a chart at the workspace (or scan) root.
func IsHelmChartFile(path string, chartRoots []string) bool {
	return isHelmChartFileOf(toSlash(path), chartRoots, "")
}

// isHelmChartFileOf is IsHelmChartFile over a slash path, ignoring the root skip.
func isHelmChartFileOf(path string, chartRoots []string, skip string) bool {
	for _, root := range chartRoots {
		root = toSlash(root)
		if root == skip {
			continue
		}
		if rel, ok := chartRelative(path, root); ok && isHelmChartRelative(rel) {
			return true
		}
	}
	return false
}

// toSlash normalizes both separators, whatever the host OS: pushed and analyzer
// paths may carry either.
func toSlash(p string) string {
	return strings.ReplaceAll(p, "\\", "/")
}

// chartRelative returns path relative to the slash chart root root, where "."
// is the workspace (or scan) root, and whether path lies under it.
func chartRelative(path, root string) (string, bool) {
	if root == "." {
		return path, true
	}
	if !strings.HasPrefix(path, root+"/") {
		return "", false
	}
	return path[len(root)+1:], true
}

func isHelmChartRelative(rel string) bool {
	if first, rest, nested := strings.Cut(rel, "/"); nested {
		_, ok := helmChartDirs[first]
		return ok && rest != ""
	}
	if _, ok := helmRootFiles[rel]; ok {
		return true
	}
	ext := filepath.Ext(rel)
	return strings.HasPrefix(rel, "values") && (ext == ".yaml" || ext == ".yml")
}

// isHelmChartDir reports whether dir is one of chartRoots' templates/, crds/ or
// charts/ directories, or lies under one.
func isHelmChartDir(dir string, chartRoots []string) bool {
	dir = toSlash(dir)
	for _, root := range chartRoots {
		rel, ok := chartRelative(dir, toSlash(root))
		if !ok {
			continue
		}
		first, _, _ := strings.Cut(rel, "/")
		if _, ok := helmChartDirs[first]; ok {
			return true
		}
	}
	return false
}

// IsNestedRenderedChart reports whether root is a subchart of an already
// rendered chart, which rendered it as part of its own tree.
func IsNestedRenderedChart(root string, renderedRoots []string) bool {
	root = toSlash(root)
	if root == "." {
		return false
	}
	return isHelmChartFileOf(root+"/Chart.yaml", renderedRoots, root)
}

// ChartBatchRenderer renders ordered chart roots and reports success at each
// corresponding index. A false result leaves that chart's files available for
// raw scanning. A batch error aborts inventory collection.
type ChartBatchRenderer func(context.Context, []string) ([]bool, error)

func parallelChartRenderer(pool utils.PoolOptions, chartFn func(context.Context, string) bool) ChartBatchRenderer {
	return func(ctx context.Context, roots []string) ([]bool, error) {
		rendered := make([]bool, len(roots))
		err := utils.ForEach(ctx, roots, pool, func(ctx context.Context, root string, i int) error {
			rendered[i] = renderChart(ctx, chartFn, root)
			return nil
		})
		return rendered, err
	}
}

// renderChartWaves offers parents before their subcharts. It returns the
// successfully rendered roots whose Helm files are withheld from raw parsing.
func renderChartWaves(ctx context.Context, roots []string, render ChartBatchRenderer) ([]string, error) {
	renderedRoots := make([]string, 0, len(roots))
	for _, wave := range chartRootWaves(roots) {
		pending := make([]string, 0, len(wave))
		for _, root := range wave {
			if !IsNestedRenderedChart(root, renderedRoots) {
				pending = append(pending, root)
			}
		}
		rendered, err := render(ctx, pending)
		if err != nil {
			return nil, err
		}
		for i, root := range pending {
			if rendered[i] {
				renderedRoots = append(renderedRoots, root)
			}
		}
	}
	return renderedRoots, nil
}

// renderChart calls chartFn for the chart at root. A panic in it is logged and
// leaves the chart unrendered so its raw files are still scanned.
func renderChart(ctx context.Context, chartFn func(ctx context.Context, chartPath string) (rendered bool),
	root string) (rendered bool) {
	defer func() {
		if r := recover(); r != nil {
			utils.HandlePanic(ctx, r, fmt.Sprintf("Recovered from panic while rendering Helm chart '%s'", root))
			rendered = false
		}
	}()
	return chartFn(ctx, root)
}

// chartRootWaves groups the slash-normalized chart roots, shallow-first, by
// how many other roots enclose them. Roots in one wave never enclose each
// other, so they render concurrently, and every enclosing root is in an
// earlier wave, so whether it rendered is known before its subcharts start.
func chartRootWaves(roots []string) [][]string {
	sorted := make([]string, 0, len(roots))
	seen := make(map[string]struct{}, len(roots))
	for _, root := range chartRootsShallowFirst(roots) {
		root = toSlash(root)
		if _, dup := seen[root]; !dup {
			seen[root] = struct{}{}
			sorted = append(sorted, root)
		}
	}
	depths := make(map[string]int, len(sorted))
	var waves [][]string
	for _, root := range sorted {
		depth := enclosingRootDepth(root, depths) + 1
		depths[root] = depth
		for len(waves) <= depth {
			waves = append(waves, nil)
		}
		waves[depth] = append(waves[depth], root)
	}
	return waves
}

// enclosingRootDepth is the wave of the nearest root enclosing root, -1 for
// none. Enclosing roots are shorter, so they already have a depth.
func enclosingRootDepth(root string, depths map[string]int) int {
	if root == "." {
		return -1
	}
	dir := root
	for {
		slash := strings.LastIndexByte(dir, '/')
		switch {
		case slash > 0:
			dir = dir[:slash]
		case slash == 0 && dir != "/":
			dir = "/"
		default:
			dir = "."
		}
		if depth, ok := depths[dir]; ok {
			return depth
		}
		if dir == "." || dir == "/" {
			return -1
		}
	}
}

func chartRootsShallowFirst(roots []string) []string {
	if len(roots) == 0 {
		return nil
	}
	sorted := append([]string(nil), roots...)
	sort.Slice(sorted, func(i, j int) bool {
		if len(sorted[i]) != len(sorted[j]) {
			return len(sorted[i]) < len(sorted[j])
		}
		return sorted[i] < sorted[j]
	})
	return sorted
}

func (s *FileSystemSourceProvider) isPathExcluded(path string) (bool, error) {
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return true, nil
		}
		return false, errors.Wrap(err, "failed to stat inventory path")
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.excludedLocked(path, info), nil
}

// excludedLocked applies ignore-paths and only-paths to path; s.mu is read-held.
func (s *FileSystemSourceProvider) excludedLocked(path string, info os.FileInfo) bool {
	if f, ok := s.excludes[info.Name()]; ok && containsFile(f, info) {
		return true
	}
	if s.onlyPaths != nil {
		for _, op := range s.onlyPaths {
			if pathWithinBase(op, path) {
				return false
			}
		}
		return true
	}
	return false
}

// partitionChartRoots splits roots into the charts the chart filter renders
// and those it leaves out.
func (s *FileSystemSourceProvider) partitionChartRoots(roots []string) (inScope, outOfScope []string) {
	filter := s.ChartFilter()
	inScope = make([]string, 0, len(roots))
	for _, root := range roots {
		if filter.ChartInScope(root) {
			inScope = append(inScope, root)
		} else {
			outOfScope = append(outOfScope, root)
		}
	}
	return inScope, outOfScope
}

// WalkInventory collects matching files, calling chartFn at each Helm chart root.
// The analyzer-prebuilt inventory renders charts on chartPool (see
// renderChartWaves); a directory walk calls chartFn as it goes.
func (s *FileSystemSourceProvider) WalkInventory(ctx context.Context,
	extensions model.Extensions, chartPool utils.PoolOptions,
	chartFn func(ctx context.Context, chartPath string) (skip bool)) ([]InventoryFile, error) {
	return s.WalkInventoryWithChartBatches(ctx, extensions, parallelChartRenderer(chartPool, chartFn))
}

// WalkInventoryWithChartBatches lists files and offers each wave of eligible
// chart roots to render. The fallback disk walk offers one root at a time.
func (s *FileSystemSourceProvider) WalkInventoryWithChartBatches(ctx context.Context,
	extensions model.Extensions, render ChartBatchRenderer) ([]InventoryFile, error) {
	if len(s.prebuiltPaths) > 0 {
		return s.buildInventoryFromPrebuilt(ctx, extensions, render)
	}
	var files []InventoryFile
	// Overlapping roots can reach the same chart in separate walks. Reuse
	// both outcomes so every walk applies the same raw-file coverage.
	chartResults := make(map[string]bool)

	for _, scanPath := range s.paths {
		fileInfo, err := os.Stat(scanPath)
		if err != nil {
			return nil, errors.Wrap(err, "failed to open path")
		}

		if !fileInfo.IsDir() {
			if openFileErr := validateScanFile(ctx, scanPath, extensions); openFileErr != nil {
				if errors.Is(openFileErr, ErrNotSupportedFile) || ignoreDamagedFiles(ctx, scanPath) {
					continue
				}
				return nil, openFileErr
			}
			ext, _ := utils.GetExtension(ctx, scanPath)
			files = append(files, InventoryFile{Path: toSlash(scanPath), Ext: ext})
			continue
		}

		walkErr := s.walkDirectory(ctx, scanPath, extensions,
			func(ctx context.Context, path string, resolved *[]string) error {
				root := toSlash(filepath.Clean(path))
				rendered, seen := chartResults[root]
				if !seen {
					batch, err := render(ctx, []string{root})
					if err != nil {
						return err
					}
					rendered = batch[0]
					chartResults[root] = rendered
				}
				if rendered {
					*resolved = append(*resolved, path)
				}
				return nil
			},
			func(_ context.Context, path, ext string) error {
				files = append(files, InventoryFile{Path: toSlash(path), Ext: ext})
				return nil
			})
		if walkErr != nil {
			return nil, errors.Wrap(walkErr, "failed to walk directory")
		}
	}

	return files, nil
}

// walkDirectory walks scanPath. Each chart root it reaches is passed to onChart,
// unless the chart is out of scope: then the root only joins the chart roots
// whose Helm files are withheld, as a rendered chart's are, and the rest of its
// tree is still walked.
func (s *FileSystemSourceProvider) walkDirectory(ctx context.Context, scanPath string, extensions model.Extensions,
	onChart func(ctx context.Context, path string, chartRoots *[]string) error,
	onFile func(ctx context.Context, path, ext string) error) error {
	var chartRoots []string
	return filepath.Walk(scanPath, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}

		shouldSkip, ext, skipFolder := s.checkConditions(ctx, info, extensions, path, chartRoots)
		if shouldSkip {
			return skipFolder
		}

		if info.IsDir() {
			if !s.ChartFilter().ChartInScope(path) {
				chartRoots = append(chartRoots, path)
				return nil
			}
			return onChart(ctx, path, &chartRoots)
		}

		return onFile(ctx, path, ext)
	})
}

// collectFiles lists the files under scanPath without rendering any chart, so
// only the Helm files of out-of-scope charts are left out.
func (s *FileSystemSourceProvider) collectFiles(ctx context.Context, scanPath string,
	extensions model.Extensions) (files []string, err error) {
	err = s.walkDirectory(ctx, scanPath, extensions,
		func(context.Context, string, *[]string) error { return nil },
		func(_ context.Context, path, _ string) error {
			files = append(files, toSlash(path))
			return nil
		})
	return files, err
}

func openScanFile(ctx context.Context, scanPath string, extensions model.Extensions) (*os.File, error) {
	ext, _ := utils.GetExtension(ctx, scanPath)

	if !extensions.Include(ext) {
		return nil, ErrNotSupportedFile
	}

	c, errOpenFile := os.Open(filepath.Clean(scanPath))
	if errOpenFile != nil {
		return nil, errors.Wrap(errOpenFile, "failed to open path")
	}
	return c, nil
}

func validateScanFile(ctx context.Context, scanPath string, extensions model.Extensions) error {
	file, err := openScanFile(ctx, scanPath, extensions)
	if err != nil {
		return err
	}
	return file.Close()
}

// nolint:gocyclo
func (s *FileSystemSourceProvider) checkConditions(ctx context.Context, info os.FileInfo, extensions model.Extensions,
	path string, resolvedChartPaths []string) (skip bool, ext string, err error) {
	contextLogger := logger.FromContext(ctx)
	s.mu.Lock()
	defer s.mu.Unlock()

	if info.IsDir() {
		// exclude terraform cache folders
		if queryRegexExcludeTerraCache.MatchString(path) {
			contextLogger.Info().Msgf("Directory ignored: %s", path)

			err := s.addExcluded(ctx, []string{info.Name()})
			if err != nil {
				return true, "", err
			}
			return true, "", filepath.SkipDir
		}
		if f, ok := s.excludes[info.Name()]; ok && containsFile(f, info) {
			contextLogger.Info().Msgf("Directory ignored: %s", path)
			return true, "", filepath.SkipDir
		}
		// Everything under a chart root's templates/, crds/ or charts/ is a Helm
		// file, so the subtree is pruned rather than walked file by file.
		if isHelmChartDir(path, resolvedChartPaths) {
			return true, "", filepath.SkipDir
		}
		_, err := os.Stat(filepath.Join(path, "Chart.yaml"))
		if err != nil || IsNestedRenderedChart(path, resolvedChartPaths) {
			return true, "", nil
		}
		return false, "", nil
	}

	if f, ok := s.excludes[info.Name()]; ok && containsFile(f, info) {
		return true, "", nil
	}
	if IsHelmChartFile(path, resolvedChartPaths) {
		return true, "", nil
	}
	if s.onlyPaths != nil {
		underOnlyPath := false
		for _, op := range s.onlyPaths {
			if pathWithinBase(op, path) {
				underOnlyPath = true
				break
			}
		}
		if !underOnlyPath {
			return true, "", nil
		}
	}
	ext, _ = utils.GetExtension(ctx, path)
	if !extensions.Include(ext) {
		return true, "", nil
	}
	return false, ext, nil
}

func pathWithinBase(base, path string) bool {
	rel, err := filepath.Rel(filepath.Clean(base), filepath.Clean(path))
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))
}

func containsFile(fileList []os.FileInfo, target os.FileInfo) bool {
	for _, file := range fileList {
		if os.SameFile(file, target) {
			return true
		}
	}
	return false
}

// KustomizeSettings enables Kustomize rendering for a disk scan.
type KustomizeSettings struct {
	// Roots are the directories holding a kustomization file.
	Roots []string
	// RepoPath confines what renders read and roots the render-root paths.
	RepoPath     string
	MaxFileBytes int64
	// Scope is the scan's path filter built after the walk's excludes are
	// known (gitignore, exclude, only): a rendered document whose source
	// file it excludes is dropped.
	Scope *PathFilter
	// DeployedCandidates are the files mentioning an Argo CD Application or
	// Flux GitRepository/Kustomization; RepoURL is the scanned repo's URL.
	DeployedCandidates []string
	RepoURL            string
	// SourceIgnored returns, given a bounded reader of the repository, a test
	// for whether a Flux artifact of the repository leaves a file out (its
	// .sourceignore files).
	SourceIgnored func(read func(string) ([]byte, error)) func(path string) bool
}

// SetKustomize enables Kustomize rendering; it runs before a walk starts.
func (s *FileSystemSourceProvider) SetKustomize(k *KustomizeSettings) { s.kustomize = k }

// Kustomize returns the Kustomize settings, nil when rendering is off.
func (s *FileSystemSourceProvider) Kustomize() *KustomizeSettings { return s.kustomize }

// ChartRoots returns the Helm chart roots of the prebuilt walk.
func (s *FileSystemSourceProvider) ChartRoots() []string { return s.chartRoots }
