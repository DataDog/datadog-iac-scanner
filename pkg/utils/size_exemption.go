/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2026 Datadog, Inc.
 */
package utils

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/DataDog/datadog-iac-scanner/internal/pathutil"
)

// SizeExemption holds the files exempt from the file size limit; nil exempts nothing.
type SizeExemption struct {
	exact    map[string]struct{}
	globs    *pathutil.Matcher
	realRoot string
}

// IsGlob reports whether p has glob syntax.
func IsGlob(p string) bool {
	return strings.ContainsAny(p, "*?[")
}

// NewSizeExemption builds the exemption from absolute paths and globs under root.
func NewSizeExemption(root string, patterns []string) (*SizeExemption, error) {
	if len(patterns) == 0 {
		return nil, nil
	}
	e := &SizeExemption{exact: make(map[string]struct{})}
	var globs []string
	for _, p := range patterns {
		if IsGlob(p) {
			globs = append(globs, p)
		} else {
			e.exact[filepath.Clean(p)] = struct{}{}
		}
	}
	if len(globs) > 0 {
		realRoot, err := filepath.EvalSymlinks(root)
		if err != nil {
			return nil, err
		}
		e.globs = pathutil.NewMatcher(globs)
		e.realRoot = realRoot
	}
	return e, nil
}

// MaxFileSize returns -1 (no limit) for an exempt path, maxFileSize otherwise.
func (e *SizeExemption) MaxFileSize(path string, maxFileSize int) int {
	if e.exempt(path) {
		return -1
	}
	return maxFileSize
}

func (e *SizeExemption) exempt(path string) bool {
	if e == nil {
		return false
	}
	if _, ok := e.exact[filepath.Clean(path)]; ok {
		return true
	}
	if e.globs == nil || !e.globs.Match(path) {
		return false
	}
	// A glob match must be a regular file whose real path stays under the root.
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return false
	}
	if rel, err := filepath.Rel(e.realRoot, resolved); err != nil || !filepath.IsLocal(rel) {
		return false
	}
	info, err := os.Stat(resolved)
	return err == nil && info.Mode().IsRegular()
}
