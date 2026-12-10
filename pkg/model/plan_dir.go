/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2026 Datadog, Inc.
 */
package model

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/DataDog/datadog-iac-scanner/internal/pathutil"
)

// planDirFingerprintPrefix keeps a plan-dir file apart from a repository file at the same stripped path.
const planDirFingerprintPrefix = "\x00plan-dir/"

// PlanDir is the --plan-dir of a scan and holds every special treatment of its files.
// A nil *PlanDir means the scan has no plan directory.
type PlanDir struct {
	// abs is the cleaned absolute path, matched lexically like the other path filters.
	abs string
	// realDir is dir with symlinks resolved, for the file size limit.
	realDir string
	// walked is where the repository walk finds the files when dir is a symlink inside the
	// repository; "" otherwise.
	walked string
	// rel and walkedRel are the repository-relative slash paths of abs and walked, for reports;
	// "" when unset or outside the repository.
	rel, walkedRel string
	// parents caches each file directory's real path.
	parents sync.Map
}

// NewPlanDir returns the plan directory dir of the repository at repoDir; an empty dir returns nil.
func NewPlanDir(repoDir, dir string) *PlanDir {
	if dir == "" {
		return nil
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		abs = filepath.Clean(dir)
	}
	// Resolved before cleaning: "link/.." must follow the link.
	realDir, err := filepath.EvalSymlinks(dir)
	if err == nil {
		realDir, err = filepath.Abs(realDir)
	}
	if err != nil {
		realDir = abs
	}
	d := &PlanDir{abs: abs, realDir: realDir}
	absRepo, err := filepath.Abs(repoDir)
	if err != nil {
		return d
	}
	if rel, err := filepath.Rel(absRepo, abs); err == nil && filepath.IsLocal(rel) {
		d.rel = filepath.ToSlash(rel)
	}
	if realRepo, err := filepath.EvalSymlinks(absRepo); err == nil {
		if rel, err := filepath.Rel(realRepo, realDir); err == nil && rel != "." && filepath.IsLocal(rel) {
			if walked := filepath.Join(absRepo, rel); walked != abs {
				d.walked, d.walkedRel = walked, filepath.ToSlash(rel)
			}
		}
	}
	return d
}

// SizeExempt reports whether path is a regular file whose real path lies under the plan directory's.
func (d *PlanDir) SizeExempt(path string) bool {
	if d == nil {
		return false
	}
	// Checking the cached parent first keeps the per-file cost off files outside the directory.
	parent, ok := d.realParent(filepath.Dir(path))
	if !ok {
		return false
	}
	if rel, err := filepath.Rel(d.realDir, parent); err != nil || pathutil.PathEscapesDir(rel) {
		return false
	}
	info, err := pathutil.StatWithin(d.realDir, path)
	return err == nil && info.Mode().IsRegular()
}

func (d *PlanDir) realParent(dir string) (string, bool) {
	if v, ok := d.parents.Load(dir); ok {
		return v.(string), v.(string) != ""
	}
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil {
		resolved = ""
	}
	d.parents.Store(dir, resolved)
	return resolved, resolved != ""
}

// MaxFileSize returns -1 (no limit) for a size-exempt path, maxFileSize otherwise.
func (d *PlanDir) MaxFileSize(path string, maxFileSize int) int {
	if d.SizeExempt(path) {
		return -1
	}
	return maxFileSize
}

// Scope adds the plan directory, and the target it is walked at, to non-empty global
// only-paths given as absolute paths. Ignore-paths still apply to it.
func (d *PlanDir) Scope(onlyPaths []string) []string {
	if d == nil || len(onlyPaths) == 0 {
		return onlyPaths
	}
	out := slices.Clip(onlyPaths)
	for _, p := range []string{d.abs, d.walked} {
		if p != "" && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}

// CheckScope reports a plan directory that Scope could not keep in scope: path filters
// expand glob characters, so its paths below the repository must hold none.
func (d *PlanDir) CheckScope(onlyPaths []string) error {
	if d == nil || len(onlyPaths) == 0 {
		return nil
	}
	for _, rel := range []string{d.rel, d.walkedRel} {
		if strings.ContainsAny(rel, "*?[") {
			return fmt.Errorf("plan directory %q contains a glob character (*, ? or [), "+
				"which only-paths cannot keep in scope", rel)
		}
	}
	return nil
}

// ReportedPath strips the plan directory, or the target it is walked at, from a
// repository-relative slash path inside it. Other paths, and every path when the plan
// directory is unset or the root, come back unchanged.
func (d *PlanDir) ReportedPath(p string) string {
	if d == nil {
		return p
	}
	for _, rel := range []string{d.rel, d.walkedRel} {
		if rel == "" || rel == "." {
			continue
		}
		if rest, ok := strings.CutPrefix(p, rel+"/"); ok && rest != "" {
			return rest
		}
	}
	return p
}

// FingerprintPath is the path a finding's fingerprint uses for the repository-relative path p.
// A plan-dir file keeps the same fingerprint when the plan directory moves.
func (d *PlanDir) FingerprintPath(p string) string {
	slashPath := filepath.ToSlash(p)
	if slashPath == "" {
		return p
	}
	if planPath := d.ReportedPath(slashPath); planPath != slashPath {
		return planDirFingerprintPrefix + filepath.FromSlash(planPath)
	}
	return p
}

type planDirKey struct{}

// WithPlanDir attaches d to ctx.
func WithPlanDir(ctx context.Context, d *PlanDir) context.Context {
	return context.WithValue(ctx, planDirKey{}, d)
}

// PlanDirFromContext returns the plan directory attached by WithPlanDir, or nil.
func PlanDirFromContext(ctx context.Context) *PlanDir {
	d, _ := ctx.Value(planDirKey{}).(*PlanDir)
	return d
}
