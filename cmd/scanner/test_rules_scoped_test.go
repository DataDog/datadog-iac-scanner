// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.

package main

import (
	"path/filepath"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/datadog"
	"github.com/stretchr/testify/require"
)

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
