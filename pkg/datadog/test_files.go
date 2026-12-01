package datadog

import (
	"encoding/json"
	"fmt"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

const testCasesFileName = "test_cases.json"

// TestFileGroup identifies files from one scenario, whether it expects at least
// one finding, and whether the scenario was declared in test_cases.json.
type TestFileGroup struct {
	Files    []string
	Positive bool
	Declared bool
}

// GroupTestFiles returns declared scenarios from test_cases.json followed by
// legacy positive/negative batches for any unlisted fixtures.
func GroupTestFiles(files map[string][]byte, expectedFileNames []string) ([]TestFileGroup, error) {
	available, err := availableTestFiles(files)
	if err != nil {
		return nil, err
	}

	declared, hasManifest, err := decodeTestCases(files)
	if err != nil {
		return nil, err
	}
	expected, err := expectedTestFiles(expectedFileNames, available, hasManifest)
	if err != nil {
		return nil, err
	}

	groups, used, err := declaredTestFileGroups(declared, available, expected)
	if err != nil {
		return nil, err
	}
	return append(groups, legacyTestFileGroups(files, used)...), nil
}

func availableTestFiles(files map[string][]byte) (map[string]bool, error) {
	available := make(map[string]bool, len(files))
	for name := range files {
		if !safeTestFileName(name) {
			return nil, fmt.Errorf("unsafe test file name %q", name)
		}
		available[name] = true
	}
	return available, nil
}

func decodeTestCases(files map[string][]byte) (declared [][]string, present bool, err error) {
	content, ok := files[testCasesFileName]
	if !ok {
		return nil, false, nil
	}

	if err := json.Unmarshal(content, &declared); err != nil {
		return nil, true, fmt.Errorf("invalid %s: %w", testCasesFileName, err)
	}
	if len(declared) == 0 {
		return nil, true, fmt.Errorf("%s must contain at least one scenario", testCasesFileName)
	}
	return declared, true, nil
}

func expectedTestFiles(names []string, available map[string]bool, hasManifest bool) (map[string]bool, error) {
	expected := make(map[string]bool, len(names))
	if !hasManifest {
		return expected, nil
	}
	for _, name := range names {
		if !safeTestFileName(name) || name == testCasesFileName || !available[name] {
			return nil, fmt.Errorf("expected finding references an empty, unsafe, or missing fixture path %q", name)
		}
		expected[name] = true
	}
	return expected, nil
}

func declaredTestFileGroups(declared [][]string, available, expected map[string]bool) ([]TestFileGroup, map[string]bool, error) {
	used := make(map[string]bool)
	groups := make([]TestFileGroup, 0, len(declared)+2)
	for _, members := range declared {
		group, err := declaredTestFileGroup(members, available, expected, used)
		if err != nil {
			return nil, nil, err
		}
		groups = append(groups, group)
	}
	return groups, used, nil
}

func declaredTestFileGroup(members []string, available, expected, used map[string]bool) (TestFileGroup, error) {
	if len(members) == 0 {
		return TestFileGroup{}, fmt.Errorf("%s contains an empty scenario", testCasesFileName)
	}

	group := TestFileGroup{Files: make([]string, 0, len(members)), Declared: true}
	for _, name := range members {
		if !safeTestFileName(name) || name == testCasesFileName || !available[name] {
			return TestFileGroup{}, fmt.Errorf("%s references an unsafe or missing fixture %q", testCasesFileName, name)
		}
		if used[name] {
			return TestFileGroup{}, fmt.Errorf("%s repeats fixture %q", testCasesFileName, name)
		}
		used[name] = true
		group.Files = append(group.Files, name)
		group.Positive = group.Positive || expected[name]
	}
	return group, nil
}

func legacyTestFileGroups(files map[string][]byte, used map[string]bool) []TestFileGroup {
	var positive, negative []string
	for name := range files {
		if name == testCasesFileName || used[name] {
			continue
		}
		switch {
		case strings.HasPrefix(path.Base(name), "positive"):
			positive = append(positive, name)
		case strings.HasPrefix(path.Base(name), "negative"):
			negative = append(negative, name)
		}
	}
	sort.Strings(positive)
	sort.Strings(negative)

	var groups []TestFileGroup
	if len(positive) > 0 {
		groups = append(groups, TestFileGroup{Files: positive, Positive: true})
	}
	if len(negative) > 0 {
		groups = append(groups, TestFileGroup{Files: negative})
	}
	return groups
}

func safeTestFileName(name string) bool {
	return filepath.IsLocal(name) && name != "." && !strings.Contains(name, "\\") && path.Clean(name) == name
}
