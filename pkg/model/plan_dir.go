/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2026 Datadog, Inc.
 */
package model

import (
	"context"
	"path/filepath"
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

// Contains reports whether the absolute path lies in the plan directory, or in the target
// it is walked at. It reads nothing from disk.
func (d *PlanDir) Contains(path string) bool {
	if d == nil {
		return false
	}
	for _, dir := range []string{d.abs, d.walked} {
		if dir == "" {
			continue
		}
		if rel, err := filepath.Rel(dir, path); err == nil && filepath.IsLocal(rel) {
			return true
		}
	}
	return false
}

// HoldsPlan reports whether the absolute path lies in the plan directory with the
// extension of a Terraform plan: .json, not .tf.json.
func (d *PlanDir) HoldsPlan(path string) bool {
	return d.Contains(path) && strings.HasSuffix(path, ".json") && !strings.HasSuffix(path, ".tf.json")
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
