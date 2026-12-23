/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2026 Datadog, Inc.
 */
package cdk

import (
	"strconv"
	"strings"
)

// frame is one line of a creation stack trace.
type frame struct {
	file      string
	line, col int
}

// parseFrame reads "fn (file:line:col)", "file:line:col" or "fn (file:line)",
// the forms CDK and jsii write. The "..." lines that stand for library frames,
// and every other line, are not frames.
func parseFrame(s string) (frame, bool) {
	s = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(s), "at "))
	// The location follows the function name; the path may hold parentheses itself.
	if _, location, ok := strings.Cut(s, " ("); ok && strings.HasSuffix(location, ")") {
		s = location[:len(location)-1]
	} else if strings.HasPrefix(s, "(") && strings.HasSuffix(s, ")") {
		s = s[1 : len(s)-1]
	}
	var f frame
	// From the right: an optional column, then the line.
	rest, last, ok := cutLast(s)
	if !ok {
		return f, false
	}
	n, err := strconv.Atoi(last)
	if err != nil {
		return f, false
	}
	if file, line, ok := cutLast(rest); ok {
		if l, err := strconv.Atoi(line); err == nil {
			f.file, f.line, f.col = file, l, n
		}
	}
	if f.file == "" {
		f.file, f.line = rest, n
	}
	// A line or column past the file's end is refused where the file is read.
	return f, f.file != "" && f.line > 0 && f.col >= 0
}

func cutLast(s string) (before, after string, ok bool) {
	i := strings.LastIndex(s, ":")
	if i < 0 {
		return "", "", false
	}
	return s[:i], s[i+1:], true
}
