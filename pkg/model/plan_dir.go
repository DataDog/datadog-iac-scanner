/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2026 Datadog, Inc.
 */
package model

import (
	"cmp"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"

	"github.com/DataDog/datadog-iac-scanner/internal/pathutil"
)

// planDirFingerprintPrefix keeps a plan-dir file apart from a repository file at the same stripped path.
const planDirFingerprintPrefix = "\x00plan-dir/"

// PlanDir is the --plan-dir of a scan and holds every special treatment of its files.
// A nil *PlanDir means the scan has no plan directory.
type PlanDir struct {
	// abs is the cleaned absolute path.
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

// WalkRoots returns the directories to walk for the plan directory's files: the plan
// directory, or the target it is walked at, when it lies within one of the scanned paths,
// and the scanned paths that lie within it, by either spelling. A plan directory outside
// them is not scanned. A root that another one covers is dropped, so no plan is walked twice.
func (d *PlanDir) WalkRoots(scanPaths []string) []string {
	if d == nil {
		return nil
	}
	if _, err := os.Stat(d.realDir); err != nil {
		return nil
	}
	base := cmp.Or(d.walked, d.abs)
	var roots []string
	seen := make(map[string]struct{})
	for _, p := range scanPaths {
		abs, err := filepath.Abs(p)
		if err != nil {
			continue
		}
		root := ""
		switch {
		case pathWithin(base, abs), pathWithin(d.abs, abs):
			root = abs
		case d.walked != "" && pathWithin(abs, d.walked):
			root = d.walked
		// A scanned path beneath a link reaches the plan directory by its own spelling.
		case pathWithin(abs, d.abs) && d.reachedFrom(abs):
			root = d.abs
		}
		key := PathKey(root)
		if _, ok := seen[key]; root == "" || ok {
			continue
		}
		seen[key] = struct{}{}
		roots = append(roots, root)
	}
	return dropCoveredRoots(roots)
}

// reachedFrom reports whether no link lies between scanPath and the plan directory: the walk does not follow them.
func (d *PlanDir) reachedFrom(scanPath string) bool {
	parent, err := filepath.EvalSymlinks(filepath.Dir(scanPath))
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(scanPath, d.abs)
	if err != nil {
		return false
	}
	// Rel, unlike ==, ignores case where the platform does.
	match, err := filepath.Rel(d.realDir, filepath.Join(parent, filepath.Base(scanPath), rel))
	return err == nil && match == "."
}

// dropCoveredRoots drops the roots whose real location lies within another root's.
// A root that is a link stays where it is: the walk does not follow it, as for the scanned paths.
func dropCoveredRoots(roots []string) []string {
	realDirs := make(map[string]string)
	reals := make([]string, len(roots))
	first := make(map[string]int, len(roots))
	for i, r := range roots {
		dir := filepath.Dir(r)
		realDir, ok := realDirs[dir]
		if !ok {
			realDir = dir
			if resolved, err := filepath.EvalSymlinks(dir); err == nil {
				realDir = resolved
			}
			realDirs[dir] = realDir
		}
		reals[i] = filepath.Join(realDir, filepath.Base(r))
		if _, ok := first[PathKey(reals[i])]; !ok {
			first[PathKey(reals[i])] = i
		}
	}
	var out []string
	for i, r := range roots {
		// Of two roots at the same real location, the first is kept.
		if first[PathKey(reals[i])] == i && !ancestorIn(first, reals[i]) {
			out = append(out, r)
		}
	}
	return out
}

// ancestorIn reports whether a directory above path is in set, keyed by PathKey.
func ancestorIn[V any](set map[string]V, path string) bool {
	for dir := path; ; {
		parent := filepath.Dir(dir)
		if parent == dir {
			return false
		}
		if _, ok := set[PathKey(parent)]; ok {
			return true
		}
		dir = parent
	}
}

// PathKey is a map key for path that ignores case on Windows, as filepath.Rel does there.
func PathKey(path string) string {
	if runtime.GOOS == "windows" {
		return strings.ToLower(path)
	}
	return path
}

// pathWithin reports whether path is base or lies below it.
func pathWithin(base, path string) bool {
	rel, err := filepath.Rel(base, path)
	return err == nil && filepath.IsLocal(rel)
}

// Contains reports whether the absolute path lies in the plan directory, or in the target
// it is walked at. It reads nothing from disk.
func (d *PlanDir) Contains(path string) bool {
	return d != nil && (pathWithin(d.abs, path) || (d.walked != "" && pathWithin(d.walked, path)))
}

// HoldsPlan reports whether the absolute path lies in the plan directory with the
// extension of a Terraform plan: .json, not .tf.json or .tofu.json.
func (d *PlanDir) HoldsPlan(path string) bool {
	return d.Contains(path) && strings.HasSuffix(path, ".json") &&
		!strings.HasSuffix(path, ".tf.json") && !strings.HasSuffix(path, ".tofu.json")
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
