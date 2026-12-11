// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.

package tfengine

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/engine"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	scanUtils "github.com/DataDog/datadog-iac-scanner/pkg/utils"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

// scopedUnitsOfDir evaluates the Terraform configuration under dir the way a scan does and
// returns its scoped units. Each configuration file is read as text only: the evaluation
// reads and parses the files itself.
func scopedUnitsOfDir(t *testing.T, dir string) []*engine.ScopedUnit {
	t.Helper()
	abs, err := filepath.Abs(dir)
	require.NoError(t, err)
	var files model.FileMetadatas
	require.NoError(t, filepath.WalkDir(abs, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".tf") {
			return err
		}
		content, rerr := os.ReadFile(path)
		require.NoError(t, rerr)
		files = append(files, &model.FileMetadata{
			ID: uuid.NewString(), ScanID: "test", FilePath: path, OriginalData: string(content),
			Kind: model.KindTerraform, LinesOriginalData: scanUtils.SplitLines(string(content)),
		})
		return nil
	}))
	plan, err := NewOrchestrator().PrepareEval(context.Background(), &engine.PlatformEvalRequest{
		Files: files, Platforms: []string{"Terraform"}, RepoPath: abs, FS: vfs.DiskFS{}, NeedsScoped: true,
	})
	require.NoError(t, err)
	var units []*engine.ScopedUnit
	require.NoError(t, plan.ProduceScopedUnits(context.Background(), func(u *engine.ScopedUnit) error {
		units = append(units, u)
		return nil
	}))
	return units
}

// TestScopedRootDiscovery_PathSourceModuleIsNotRoot: a module whose source reads path.module
// is a module of its caller, not a root of its own, as Terraform resolves the source.
func TestScopedRootDiscovery_PathSourceModuleIsNotRoot(t *testing.T) {
	units := scopedUnitsOfDir(t, filepath.Join("testdata", "scoped_path_source"))
	var ids []string
	for _, u := range units {
		ids = append(ids, u.ID)
	}
	sort.Strings(ids)
	require.Equal(t, []string{"envs/prod"}, ids)
	// The module is evaluated under its call, with the caller's acl rather than the default.
	require.Len(t, units, 1)
	buckets := units[0].Resources["aws_s3_bucket"]
	require.Len(t, buckets, 1)
	require.Equal(t, "private", buckets[0].Attrs["acl"])
}

// TestScopedParseGap_UnparsedFileMarksOnlyItsTypes: a configuration file that does not parse
// makes only the types it declares incomplete, in its own root only; the other types stay
// certain, and the unit keeps its resources. An unresolved module source still makes the
// whole unit incomplete when a file also fails to parse.
func TestScopedParseGap_UnparsedFileMarksOnlyItsTypes(t *testing.T) {
	units := scopedUnitsOfDir(t, filepath.Join("testdata", "scoped_parse_gap"))
	byID := map[string]*engine.ScopedUnit{}
	for _, u := range units {
		byID[u.ID] = u
	}
	require.Len(t, byID, 3)

	u := byID["recoverable"]
	require.False(t, u.Incomplete.Parse, "a recoverable parse gap must not be unit-wide")
	require.True(t, u.Incomplete.Types["aws_instance"])
	require.False(t, u.Incomplete.Types["aws_s3_bucket"])
	require.False(t, u.Incomplete.Types["aws_kms_key"], "another root's broken file is not this root's gap")
	require.Len(t, u.Resources["aws_s3_bucket"], 1)

	other := byID["other"]
	require.True(t, other.Incomplete.Types["aws_kms_key"])
	require.False(t, other.Incomplete.Types["aws_instance"])

	require.True(t, byID["unresolved_module"].Incomplete.Parse)
}
