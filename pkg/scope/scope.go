/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

// Package scope decides what a scan reports under its global path filters. Every file is still
// parsed: a file out of scope is context for the others, but its findings, statistics, inventory
// resources and failures are not reported.
package scope

import (
	"path/filepath"
	"slices"
	"sync"

	"github.com/DataDog/datadog-iac-scanner/pkg/engine/provider"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
)

// Scope is the scan's global path filters. A nil Scope excludes nothing. It is safe for
// concurrent use once SetExternalPaths has been called.
type Scope struct {
	// filter holds ignore-paths and only-paths.
	filter provider.FileFilter
	// ignore holds ignore-paths alone: a chart that fails to render is judged by it.
	ignore provider.FileFilter
	// skipped adds to filter the files discovery skipped, such as gitignored ones.
	skipped provider.FileFilter
	planDir *model.PlanDir
	// root resolves relative paths; empty for pushed files, which patterns match as text.
	root string
	// external holds the fetched remote modules, which the filters never match.
	external map[string]bool
	decided  sync.Map
	// render decides which Helm charts and Kustomize overlays render; nil renders all.
	render *provider.PathFilter
}

// New returns the scope of filter, with ignore its ignore-paths alone and skipped filter plus
// the files discovery skipped. A plan under planDir is always in scope.
func New(filter, ignore, skipped provider.FileFilter, planDir *model.PlanDir, root string) *Scope {
	return &Scope{filter: filter, ignore: ignore, skipped: skipped, planDir: planDir, root: root}
}

// SetRenderFilter sets the filter that decides which charts and overlays render.
func (s *Scope) SetRenderFilter(f *provider.PathFilter) {
	if s != nil {
		s.render = f
	}
}

// RenderFilter returns the filter that decides which charts and overlays render; nil renders all.
func (s *Scope) RenderFilter() *provider.PathFilter {
	if s == nil {
		return nil
	}
	return s.render
}

// RendersOverlay reports whether the Kustomize overlay at root renders: one the filters exclude
// gives no context to the files in scope, since an in-scope one renders its own bases.
func (s *Scope) RendersOverlay(root string) bool {
	return s == nil || s.render.DirInScope(s.resolve(root))
}

// SetExternalPaths sets the fetched remote modules, once they are known and before the scope is
// shared.
func (s *Scope) SetExternalPaths(paths []string) {
	if s == nil {
		return
	}
	s.external = make(map[string]bool, len(paths))
	for _, p := range paths {
		s.external[filepath.Clean(p)] = true
	}
	s.decided.Clear()
}

// Excludes reports a file, known by paths, out of scope. Any ignored path excludes it; with
// only-paths, one selected path keeps it. A plan under the plan directory is always kept, and
// a fetched module's path matches nothing.
func (s *Scope) Excludes(paths ...string) bool {
	if s == nil || s.filter == nil {
		return false
	}
	if len(paths) != 1 {
		return s.decide(paths, true)
	}
	if out, ok := s.decided.Load(paths[0]); ok {
		return out.(bool)
	}
	out := s.decide(paths, true)
	s.decided.Store(paths[0], out)
	return out
}

func (s *Scope) decide(paths []string, planExempt bool) bool {
	abs := make([]string, 0, len(paths))
	for _, p := range paths {
		p = s.resolve(p)
		if planExempt && s.planDir.HoldsPlan(p) {
			return false
		}
		if !s.isExternal(p) {
			abs = append(abs, p)
		}
	}
	return len(abs) > 0 && s.filter.ExcludesAny(abs...)
}

// ExcludesChart reports a chart whose render failure is not reported: one ignore-paths
// excludes. Its files cannot be known, so only-paths never hides its failure.
func (s *Scope) ExcludesChart(root string) bool {
	return s != nil && s.ignore != nil && s.ignore.ExcludesAny(s.resolve(root))
}

// ExcludesReported reports a file the filters exclude or discovery skipped, for a finding
// reported on a file other than the one it was raised on.
func (s *Scope) ExcludesReported(path string) bool {
	return s != nil && s.skipped != nil && s.skipped.ExcludesAny(s.resolve(path))
}

// ExcludesFinding reports a finding out of scope. A Terragrunt unit calls the module whose files
// it reports on: its finding is dropped when the unit or the file it is reported on is out of
// scope. A plan finding mapped into a local module is dropped when the module call is.
func (s *Scope) ExcludesFinding(file *model.FileMetadata, v *model.Vulnerability) bool {
	if s == nil {
		return false
	}
	if file.TerragruntTranslation != nil && v.FileName != "" && v.FileName != file.FilePath {
		return s.ExcludesReported(v.FileName) || s.Excludes(file.FilePath)
	}
	if call := v.MappedModuleCall; call != nil && s.Excludes(call.Filename) {
		return true
	}
	if file.Kind != model.KindTerraformPlan {
		// Only a parsed plan is exempt, not any .json under the plan dir.
		return s.filter != nil && s.decide(FindingPaths(file, v), false)
	}
	return s.Excludes(FindingPaths(file, v)...)
}

// IsExternal reports a path within a fetched remote module.
func (s *Scope) IsExternal(path string) bool {
	return s != nil && s.isExternal(s.resolve(path))
}

func (s *Scope) isExternal(path string) bool {
	if len(s.external) == 0 {
		return false
	}
	for p := filepath.Clean(path); ; {
		if s.external[p] {
			return true
		}
		parent := filepath.Dir(p)
		if parent == p {
			return false
		}
		p = parent
	}
}

func (s *Scope) resolve(p string) string {
	if s.root != "" && p != "" && !filepath.IsAbs(p) {
		return filepath.Join(s.root, filepath.FromSlash(p))
	}
	return p
}

// MappedPlanFinding reports a plan finding mapped to another file, its HCL source.
func MappedPlanFinding(file *model.FileMetadata, v *model.Vulnerability) bool {
	return v.TerraformSource == model.TerraformSourceTFPlan && v.FileName != "" && v.FileName != file.FilePath
}

// LocatedInSource reports a finding of a generated file that its Source moved
// to the source that generated it.
func LocatedInSource(file *model.FileMetadata, v *model.Vulnerability) bool {
	return file.Source != nil && v.DetectedFileName == file.FilePath && v.FileName != file.FilePath
}

// FindingPaths lists the paths path filters match a finding against: the file's, plus the file
// a Terragrunt unit or a Kustomize patch reports it on when it differs. A plan finding mapped to
// HCL is filtered by the HCL file it was mapped to rather than the plan file; one left in the
// plan keeps the plan's paths.
func FindingPaths(file *model.FileMetadata, v *model.Vulnerability) []string {
	if MappedPlanFinding(file, v) || LocatedInSource(file, v) {
		return []string{v.FileName}
	}
	paths := file.KnownPaths()
	if (file.TerragruntTranslation != nil || file.Kustomize != nil) && v.FileName != "" && !slices.Contains(paths, v.FileName) {
		paths = append(paths, v.FileName)
	}
	return paths
}
