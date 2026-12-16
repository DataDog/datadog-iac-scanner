package kustomize

import (
	"errors"
	"fmt"
	"io/fs"
	"runtime"
	"strings"
	"unicode/utf8"
)

// maxDetailLen bounds a detail in bytes.
const maxDetailLen = 200

// detailPhrases are fixed phrases of Kustomize's errors: a detail names the
// ones an error holds, never its text, which may hold input, quoted or not.
var detailPhrases = []string{
	"accumulating resources", "accumulating components", "merging resources", "merging from generator",
	"loading KV pairs", "invalid Kustomization", "MalformedYAMLError", "must build at directory",
	"not a valid directory", "file does not exist", "already registered id", "illegally repeats the key",
	"operation does not apply", "test failed", "unable to find", "out of bounds", "kustomize panicked",
}

// redactedDetail describes err without what Kustomize may quote from its
// input: the fixed phrases its message holds, the types of its chain, and the
// operation and path of a file error, which are structure, not values.
func redactedDetail(err error) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	var phrases []string
	for _, p := range detailPhrases {
		if strings.Contains(msg, p) {
			phrases = append(phrases, p)
		}
	}
	var types []string
	for e := err; e != nil; e = errors.Unwrap(e) {
		types = append(types, fmt.Sprintf("%T", e))
	}
	detail := strings.Join(phrases, "; ") + " (" + strings.Join(types, ", ") + ")"
	var pathErr *fs.PathError
	if errors.As(err, &pathErr) {
		detail += ": " + pathErr.Op + " " + pathErr.Path
	}
	return truncateDetail(strings.TrimSpace(detail))
}

// panicDetail describes a recovered panic value: its type, and its text only
// for a runtime error, which holds no input.
func panicDetail(p any) string {
	detail := fmt.Sprintf("%T", p)
	if re, ok := p.(runtime.Error); ok {
		detail += ": " + re.Error()
	}
	return truncateDetail(detail)
}

func truncateDetail(s string) string {
	if len(s) <= maxDetailLen {
		return s
	}
	s = s[:maxDetailLen]
	for !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s + "..."
}
