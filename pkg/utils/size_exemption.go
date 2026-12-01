/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2026 Datadog, Inc.
 */
package utils

import "github.com/DataDog/datadog-iac-scanner/internal/pathutil"

// SizeExemption holds the files exempt from the file size limit; nil exempts nothing.
type SizeExemption struct {
	matcher *pathutil.Matcher
	root    string
}

// NewSizeExemption builds the exemption from absolute paths and globs under root.
func NewSizeExemption(root string, patterns []string) *SizeExemption {
	if len(patterns) == 0 {
		return nil
	}
	return &SizeExemption{matcher: pathutil.NewMatcher(patterns), root: root}
}

// MaxFileSize returns -1 (no limit) for an exempt path, maxFileSize otherwise.
func (e *SizeExemption) MaxFileSize(path string, maxFileSize int) int {
	if e != nil && e.matcher.Match(path) && pathutil.RegularFileWithin(e.root, path) == nil {
		return -1
	}
	return maxFileSize
}
