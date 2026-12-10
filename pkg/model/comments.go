/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package model

import "strings"

// RemoveDuplicates removes duplicate lines from a slice of lines.
func RemoveDuplicates(lines []int) []int {
	seen := make(map[int]bool)
	var result []int
	for _, line := range lines {
		if !seen[line] {
			result = append(result, line)
			seen[line] = true
		}
	}
	return result
}

// ProcessCommands processes a slice of commands.
func ProcessCommands(commands []string) CommentCommand {
	for _, command := range commands {
		switch com := CommentCommand(command); com {
		case IgnoreLine:
			return IgnoreLine
		case IgnoreBlock:
			return IgnoreBlock
		default:
			continue
		}
	}

	return CommentCommand(commands[0])
}

// Range returns a slice of lines between the start and end line numbers.
func Range(start, end int) (lines []int) {
	lines = make([]int, end-start+1)
	for i := range lines {
		lines[i] = start + i
	}
	return
}

// IsIgnoreDirective reports whether comment is an ignore directive: its first
// two words, past the comment marker, are dd-iac-scan and ignore-line or
// ignore-block, in any case. Prose that only mentions them is not one. The
// comment readers of the platforms are looser: they take ignore-line from any
// word after a dd-iac-scan prefix, even dd-iac-scan-docs.
func IsIgnoreDirective(comment string) bool {
	fields := strings.Fields(strings.TrimLeft(strings.TrimSpace(comment), "#;/"))
	if len(fields) < 2 || !strings.EqualFold(fields[0], "dd-iac-scan") {
		return false
	}
	command := CommentCommand(strings.ToLower(fields[1]))
	return command == IgnoreLine || command == IgnoreBlock
}
