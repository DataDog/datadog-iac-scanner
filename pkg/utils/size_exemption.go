/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2026 Datadog, Inc.
 */
package utils

import (
	"context"
	"path/filepath"
	"sync"

	"github.com/DataDog/datadog-iac-scanner/internal/pathutil"
)

// SizeExemption exempts the files under a directory from the file size limit; nil exempts nothing.
type SizeExemption struct {
	realDir string
	// parents caches each file directory's real path.
	parents sync.Map
}

// NewSizeExemption exempts the files under dir; an empty dir returns nil.
func NewSizeExemption(dir string) *SizeExemption {
	if dir == "" {
		return nil
	}
	realDir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		realDir = filepath.Clean(dir)
	}
	return &SizeExemption{realDir: realDir}
}

// Exempt reports whether path is a regular file whose real path lies under the directory's real path.
func (e *SizeExemption) Exempt(path string) bool {
	if e == nil {
		return false
	}
	// Checking the cached parent first keeps the per-file cost off files outside the directory.
	parent, ok := e.realParent(filepath.Dir(path))
	if !ok {
		return false
	}
	if rel, err := filepath.Rel(e.realDir, parent); err != nil || pathutil.PathEscapesDir(rel) {
		return false
	}
	info, err := pathutil.StatWithin(e.realDir, path)
	return err == nil && info.Mode().IsRegular()
}

func (e *SizeExemption) realParent(dir string) (string, bool) {
	if v, ok := e.parents.Load(dir); ok {
		return v.(string), v.(string) != ""
	}
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil {
		resolved = ""
	}
	e.parents.Store(dir, resolved)
	return resolved, resolved != ""
}

// MaxFileSize returns -1 (no limit) for an exempt path, maxFileSize otherwise.
func (e *SizeExemption) MaxFileSize(path string, maxFileSize int) int {
	if e.Exempt(path) {
		return -1
	}
	return maxFileSize
}

type sizeExemptionKey struct{}

// WithSizeExemption attaches e to ctx.
func WithSizeExemption(ctx context.Context, e *SizeExemption) context.Context {
	return context.WithValue(ctx, sizeExemptionKey{}, e)
}

// SizeExemptionFromContext returns the exemption attached by WithSizeExemption, or nil.
func SizeExemptionFromContext(ctx context.Context) *SizeExemption {
	e, _ := ctx.Value(sizeExemptionKey{}).(*SizeExemption)
	return e
}
