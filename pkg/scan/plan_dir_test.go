/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2026 Datadog, Inc.
 */
package scan

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSameFileSet(t *testing.T) {
	dir := t.TempDir()
	payload := filepath.Join(dir, "plans", "payload.json")
	require.NoError(t, os.MkdirAll(filepath.Dir(payload), 0o755))
	require.NoError(t, os.WriteFile(payload, []byte("{}"), 0o600))
	other := filepath.Join(dir, "plans", "tfplan.json")
	require.NoError(t, os.WriteFile(other, []byte("{}"), 0o600))
	require.NoError(t, os.Symlink("plans", filepath.Join(dir, "linked")))

	isOutput := sameFileSet([]string{filepath.Join(dir, "linked", "payload.json"), filepath.Join(dir, "missing.json")})
	require.True(t, isOutput(payload), "an output reached through a link")
	require.False(t, isOutput(other))
	require.False(t, sameFileSet(nil)(payload))
}
