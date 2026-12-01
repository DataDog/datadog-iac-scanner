/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2026 Datadog, Inc.
 */
package utils

import (
	"context"
	"path/filepath"

	"github.com/DataDog/datadog-iac-scanner/internal/pathutil"
)

// SizeExemption holds the files exempt from the file size limit; nil exempts nothing.
type SizeExemption struct {
	matcher *pathutil.Matcher
	root    string
}

// NewSizeExemption builds the exemption from paths and globs relative to root.
func NewSizeExemption(root string, patterns []string) *SizeExemption {
	if len(patterns) == 0 {
		return nil
	}
	return &SizeExemption{matcher: pathutil.NewMatcher(patterns), root: root}
}

// Exempt reports whether path is a regular file under root that matches a pattern.
func (e *SizeExemption) Exempt(path string) bool {
	if e == nil {
		return false
	}
	// Matching the relative path keeps glob syntax in root literal.
	rel, err := filepath.Rel(e.root, path)
	if err != nil || pathutil.PathEscapesDir(rel) {
		return false
	}
	return e.matcher.Match(rel) && pathutil.RegularFileWithin(e.root, path) == nil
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
