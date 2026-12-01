/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package utils

import (
	"strings"

	"gopkg.in/yaml.v3"
)

// SplitLines splits the document by line
func SplitLines(content string) *[]string {
	text := strings.ReplaceAll(content, "\r", "")
	split := strings.Split(text, "\n")

	return &split
}

// YAMLTextLines maps yaml.v3 line numbers to the scanner's LF-based text lines.
// Ordinary LF and CRLF sources need no map. Values and comments are untouched.
type YAMLTextLines []int

func NewYAMLTextLines(content string) YAMLTextLines {
	if !hasYAMLTextBreaks(content) {
		return nil
	}
	lines := YAMLTextLines{0, 1}
	physical := 1
	previousCR := false
	for _, r := range content {
		switch r {
		case '\n':
			physical++
			if previousCR {
				lines[len(lines)-1] = physical
			} else {
				lines = append(lines, physical)
			}
		case '\r', '\u0085', '\u2028', '\u2029':
			lines = append(lines, physical)
		}
		previousCR = r == '\r'
	}
	return lines
}

func (lines YAMLTextLines) Line(line int) int {
	if len(lines) == 0 || line <= 0 || line >= len(lines) {
		return line
	}
	return lines[line]
}

// Apply visits written syntax only: alias targets can be shared across documents
// and have already been visited at their definition.
func (lines YAMLTextLines) Apply(node *yaml.Node) {
	if len(lines) == 0 || node == nil {
		return
	}
	node.Line = lines.Line(node.Line)
	for _, child := range node.Content {
		lines.Apply(child)
	}
}

func hasYAMLTextBreaks(content string) bool {
	for i, r := range content {
		switch r {
		case '\r':
			if i+1 == len(content) || content[i+1] != '\n' {
				return true
			}
		case '\u0085', '\u2028', '\u2029':
			return true
		}
	}
	return false
}
