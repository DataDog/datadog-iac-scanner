package kustomize

import (
	"errors"
	"fmt"
	"io/fs"
	"runtime"
	"strings"
	"unicode/utf8"
)

// maxCauseLen bounds a cause in bytes.
const maxCauseLen = 200

// causePhrases are fixed phrases of Kustomize's errors: a cause names the
// ones an error holds, never its text, which may hold input, quoted or not.
var causePhrases = []string{
	"accumulating resources", "accumulating components", "merging resources", "merging from generator",
	"loading KV pairs", "invalid Kustomization", "MalformedYAMLError", "must build at directory",
	"not a valid directory", "file does not exist", "already registered id", "illegally repeats the key",
	"operation does not apply", "test failed", "unable to find", "out of bounds", "kustomize panicked",
}

// redactedCause describes err without what Kustomize may quote from its
// input: the fixed phrases its message holds, the types of its chain, and the
// operation and path of a file error, which are structure, not values.
func redactedCause(err error) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	var phrases []string
	for _, p := range causePhrases {
		if strings.Contains(msg, p) {
			phrases = append(phrases, p)
		}
	}
	var types []string
	for e := err; e != nil; e = errors.Unwrap(e) {
		types = append(types, fmt.Sprintf("%T", e))
	}
	cause := strings.Join(phrases, "; ") + " (" + strings.Join(types, ", ") + ")"
	var pathErr *fs.PathError
	if errors.As(err, &pathErr) {
		cause += ": " + pathErr.Op + " " + pathErr.Path
	}
	return truncateCause(strings.TrimSpace(cause))
}

// panicCause describes a recovered panic value: its type, and its text only
// for a runtime error, which holds no input.
func panicCause(p any) string {
	cause := fmt.Sprintf("%T", p)
	if re, ok := p.(runtime.Error); ok {
		cause += ": " + re.Error()
	}
	return truncateCause(cause)
}

func truncateCause(s string) string {
	if len(s) <= maxCauseLen {
		return s
	}
	s = s[:maxCauseLen]
	for !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s + "..."
}
