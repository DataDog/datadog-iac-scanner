// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.

package main

import (
	"path/filepath"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/datadog"
	"github.com/DataDog/datadog-iac-scanner/pkg/engine"
	"github.com/stretchr/testify/require"
)

// TestValidateScopedResultShape: a malformed scoped result is reported, so a fixture fails on it
// rather than on a missing finding alone.
func TestValidateScopedResultShape(t *testing.T) {
	unit := &engine.ScopedUnit{ByID: map[string]*engine.ScopedResource{"aws_s3_bucket.b": {ID: "aws_s3_bucket.b"}}}
	for _, tc := range []struct {
		name string
		item any
		want int
	}{
		{name: "well formed", item: map[string]any{"resource_id": "aws_s3_bucket.b", "path": []any{"acl"}}, want: 0},
		{name: "no path", item: map[string]any{"resource_id": "aws_s3_bucket.b"}, want: 0},
		{name: "missing resource_id", item: map[string]any{"path": []any{"acl"}}, want: 1},
		{name: "unknown resource_id", item: map[string]any{"resource_id": "aws_s3_bucket.x"}, want: 1},
		{name: "path not an array", item: map[string]any{"resource_id": "aws_s3_bucket.b", "path": "acl"}, want: 1},
		{name: "not an object", item: "finding", want: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Len(t, validateScopedResultShape(unit, tc.item), tc.want)
		})
	}
}

// TestScopedFixtureGroup_NestedSiblingIsStaged: a nested fixture's sibling file is part of its
// configuration, so it is staged with the fixture to be parsed.
func TestScopedFixtureGroup_NestedSiblingIsStaged(t *testing.T) {
	group := []datadog.TestFile{{FileName: "case/positive.tf", Content: []byte("resource \"aws_s3_bucket\" \"b\" {}\n")}}
	support := []datadog.TestFile{
		{FileName: "case/main.tf", Content: []byte("resource \"aws_s3_bucket\" \"c\" {}\n")},
		{FileName: "shared/unused.tf", Content: []byte("resource \"aws_s3_bucket\" \"u\" {}\n")},
	}
	dir := t.TempDir()
	staged, err := writeScopedFixtureGroup(dir, group, support)
	require.NoError(t, err)
	var names []string
	for _, p := range staged {
		rel, err := filepath.Rel(dir, p)
		require.NoError(t, err)
		names = append(names, filepath.ToSlash(rel))
	}
	require.Contains(t, names, "case/main.tf")
	require.Contains(t, names, "case/positive.tf")
	require.NotContains(t, names, "shared/unused.tf")
}
