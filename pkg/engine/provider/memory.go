/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package provider

import (
	"context"
	"path/filepath"
	"sort"

	"github.com/DataDog/datadog-iac-scanner/internal/pathutil"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/utils"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
)

// MemorySourceProvider serves a fixed set of files (pushed over HTTP) to the
// scan pipeline, reading their content through a vfs.FS. It replaces the
// disk-walking FileSystemSourceProvider in the server's content-push path, so
// there is no filesystem walk and no symlink/SameFile handling.
//
// The server's services share one provider, so their scans go through the
// shared prepare (runner.PrepareMemorySources), which lists files and renders
// pushed Helm charts via WalkInventory.
type MemorySourceProvider struct {
	fsys        vfs.FS
	paths       []string
	ignorePaths []string
	onlyPaths   []string
	// chartFilter, when set, decides which charts render in place of ignorePaths and onlyPaths.
	chartFilter *PathFilter
}

// SetChartFilter sets the filter that decides which charts render, so the file filters can
// stay empty.
func (m *MemorySourceProvider) SetChartFilter(f *PathFilter) {
	m.chartFilter = f
}

// NewMemorySourceProvider builds a provider over the given paths, reading each
// file's content from fsys (the same in-memory FS used for cross-file
// resolution, so content is stored once). ignorePaths/onlyPaths are the config's
// global path filters; they apply the same ignore-paths/only-paths semantics the
// disk source provider applies, so server-mode scans honor them too.
func NewMemorySourceProvider(fsys vfs.FS, paths, ignorePaths, onlyPaths []string) *MemorySourceProvider {
	sorted := append([]string(nil), paths...)
	sort.Strings(sorted)
	return &MemorySourceProvider{fsys: fsys, paths: sorted, ignorePaths: ignorePaths, onlyPaths: onlyPaths}
}

// GetBasePaths returns a synthetic root. Pushed paths are reported back exactly
// as they were pushed, whether relative or absolute, so there is no real base to
// name. The server's entry point (scan.Client.Scan) never consults this: it
// returns the raw vulnerabilities, skipping the summary step that relativizes
// file names against a base path.
func (m *MemorySourceProvider) GetBasePaths() []string { return []string{"."} }

func (m *MemorySourceProvider) eligibleFiles(extensions model.Extensions) []string {
	eligible := make([]string, 0, len(m.paths))
	for _, p := range m.paths {
		if !extensions.Include(memExtension(p)) {
			continue
		}
		if pathutil.Excluded(p, m.ignorePaths, m.onlyPaths) {
			continue
		}
		eligible = append(eligible, p)
	}
	return eligible
}

// WalkInventory is the pushed-content counterpart of the disk provider's
// WalkInventory: it calls chartFn for each pushed chart root the path filters
// keep (shallow-first, subcharts skipped once their parent rendered, on
// chartPool) and returns the eligible pushed files minus the Helm files of the
// charts that rendered or that the filters leave out.
func (m *MemorySourceProvider) WalkInventory(ctx context.Context,
	extensions model.Extensions, chartPool utils.PoolOptions,
	chartFn func(ctx context.Context, chartPath string) (rendered bool)) ([]InventoryFile, error) {
	return m.WalkInventoryWithChartBatches(ctx, extensions, parallelChartRenderer(chartPool, chartFn))
}

// WalkInventoryWithChartBatches lists pushed files and offers each wave of
// eligible chart roots to render.
func (m *MemorySourceProvider) WalkInventoryWithChartBatches(ctx context.Context,
	extensions model.Extensions, render ChartBatchRenderer) ([]InventoryFile, error) {
	eligible := m.eligibleFiles(extensions)

	// Roots come from every pushed path the request's platforms read, not only
	// the eligible ones, so only-paths naming a template still renders its chart.
	readable := make([]string, 0, len(m.paths))
	for _, p := range m.paths {
		if extensions.Include(memExtension(p)) {
			readable = append(readable, p)
		}
	}
	inScope, outOfScope := m.partitionChartRoots(ChartRoots(readable))
	renderedRoots, err := renderChartWaves(ctx, inScope, render)
	if err != nil {
		return nil, err
	}

	files := make([]InventoryFile, 0, len(eligible))
	for _, p := range eligible {
		if IsHelmChartFile(p, renderedRoots) || IsHelmChartFile(p, outOfScope) {
			continue
		}
		files = append(files, InventoryFile{Path: p, Ext: memExtension(p)})
	}
	return files, nil
}

// partitionChartRoots splits the pushed chart roots into those rendered and
// those the path filters leave out, by the same rule the disk provider uses
// (PathFilter.ChartInScope), matched as text since pushed files are not on disk.
// A chart is rendered unless its Chart.yaml is ignored, and with only-paths,
// when the chart lies within one, contains one, or a glob could reach it.
func (m *MemorySourceProvider) partitionChartRoots(roots []string) (inScope, outOfScope []string) {
	scope := m.chartFilter
	if scope == nil {
		scope = NewLexicalPathFilter(m.ignorePaths, m.onlyPaths)
	}
	inScope = make([]string, 0, len(roots))
	for _, root := range roots {
		if scope.ChartInScope(root) {
			inScope = append(inScope, root)
		} else {
			outOfScope = append(outOfScope, root)
		}
	}
	return inScope, outOfScope
}

// ChartRoots returns the sorted, slash-separated directories of the Chart.yaml
// files among paths: the Helm chart roots of pushed content, in the form the
// analyzer produces for a disk walk.
func ChartRoots(paths []string) []string {
	var roots []string
	seen := make(map[string]bool)
	for _, p := range paths {
		if filepath.Base(p) != "Chart.yaml" {
			continue
		}
		root := filepath.ToSlash(filepath.Dir(p))
		if !seen[root] {
			seen[root] = true
			roots = append(roots, root)
		}
	}
	sort.Strings(roots)
	return roots
}

// ExcludesAny reports whether ignore-paths or only-paths leave out a file known
// by paths, as PathFilter.ExcludesAny does for the disk provider.
func (m *MemorySourceProvider) ExcludesAny(paths ...string) bool {
	return NewPatternFilter(m.ignorePaths, m.onlyPaths).ExcludesAny(paths...)
}

// PatternFilter applies ignore-paths and only-paths patterns as text, without reading the disk.
type PatternFilter struct {
	ignorePaths, onlyPaths []string
}

// NewPatternFilter returns the filter of the given ignore-paths and only-paths patterns.
func NewPatternFilter(ignorePaths, onlyPaths []string) *PatternFilter {
	return &PatternFilter{ignorePaths: ignorePaths, onlyPaths: onlyPaths}
}

// ExcludesAny reports whether the patterns leave out a file known by paths.
func (f *PatternFilter) ExcludesAny(paths ...string) bool {
	return pathutil.ExcludedAny(paths,
		func(p string) bool { return pathutil.Excluded(p, f.ignorePaths, nil) },
		func(p string) bool { return !pathutil.Excluded(p, nil, f.onlyPaths) },
		len(f.onlyPaths) > 0)
}

// ReadFile reads a pushed file through the provider's FS.
func (m *MemorySourceProvider) ReadFile(p string) ([]byte, error) {
	return m.fsys.ReadFile(p)
}

// RecordMissing records an escalation request when the provider's FS tracks
// missing paths (the in-memory one does; the real disk cannot).
func (m *MemorySourceProvider) RecordMissing(path string) {
	vfs.RecordMissing(m.fsys, path)
}

// memExtension determines a pushed file's extension token from its path alone
// (no disk access), mirroring the dotted form parsers declare in
// SupportedExtensions (".tf", ".yaml", …). Extensionless files fall back to
// their base name so filename-keyed types like "Dockerfile" still match. Unlike
// utils.GetExtension it never stats the file, since pushed content has no
// on-disk presence.
func memExtension(p string) string {
	if ext := utils.ExtensionFromPath(p); ext != "" {
		return ext
	}
	return filepath.Base(p)
}

var _ SourceProvider = (*MemorySourceProvider)(nil)
