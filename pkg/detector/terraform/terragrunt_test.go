/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package terraform

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/terragrunt"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const unitSource = `# the acl and region below are inputs
terraform {
  source = "tfr:///acme/bucket/aws?version=1.0.0"
}
inputs = {
  region = "eu"
  acl    = "public-read"
}
`

func unitFile(t *testing.T, lazy bool) *model.FileMetadata {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	path := filepath.Join(dir, "terragrunt.hcl")
	require.NoError(t, os.WriteFile(path, []byte(unitSource), 0o600))
	tr, err := terragrunt.Translate(context.Background(), vfs.DiskFS{}, dir, path, []byte(unitSource), nil)
	require.NoError(t, err)
	require.NotNil(t, tr)
	file := &model.FileMetadata{
		FilePath: path, Kind: model.KindTerraform, OriginalData: unitSource, TerragruntTranslation: tr,
	}
	if lazy {
		file.SetLazyLines()
	}
	return file
}

// A finding on the module block of a unit's translation is located in the
// unit file, through the translation's line table.
func TestDetectLineOnUnitTranslation(t *testing.T) {
	for _, lazy := range []bool{false, true} {
		file := unitFile(t, lazy)
		for key, want := range map[string]int{
			"module[terragrunt].acl":    7,
			"module[terragrunt].region": 6,
			"module[terragrunt].source": 3,
			"module[terragrunt]":        3,
		} {
			got := (&DetectKindLine{}).DetectLine(context.Background(), file, key, 3)
			assert.Equal(t, want, got.Line, "%s (lazy=%v)", key, lazy)
			assert.Equal(t, file.FilePath, got.ResolvedFile, key)
			assert.Equal(t, want, got.VulnerablilityLocation.Start.Line, key)
			require.NotNil(t, got.VulnLines, key)
			found := false
			for _, l := range *got.VulnLines {
				found = found || l.Position == want
			}
			assert.True(t, found, "%s: snippet holds the real line", key)
		}
	}
}

// A key the translation does not hold keeps the behavior of any other file.
func TestDetectLineOnUnitKeyOutsideTranslation(t *testing.T) {
	file := unitFile(t, true)
	got := (&DetectKindLine{}).DetectLine(context.Background(), file, "aws_s3_bucket[x].acl", 3)
	assert.Equal(t, -1, got.Line)
}

// A real file named like the translation must not share its cache entry: the
// longer block of the real file would be sliced out of the shorter translation.
func TestDetectLineUnitAndSiblingNamedLikeTranslation(t *testing.T) {
	longBlock := "module \"terragrunt\" {\n  source = \"./a\"\n  acl    = \"private\"\n" +
		"  b = 1\n  c = 2\n  d = 3\n  e = 4\n  f = 5\n  g = 6\n  h = 7\n}\n"
	for _, unitFirst := range []bool{true, false} {
		unit := unitFile(t, false)
		sibling := &model.FileMetadata{
			FilePath:     filepath.Join(filepath.Dir(unit.FilePath), terragrunt.VirtualFileName),
			Kind:         model.KindTerraform,
			OriginalData: longBlock,
		}
		d := &DetectKindLine{}
		detectUnit := func() {
			got := d.DetectLine(context.Background(), unit, "module[terragrunt].acl", 3)
			assert.Equal(t, 7, got.Line, "unitFirst=%v", unitFirst)
			assert.Equal(t, unit.FilePath, got.ResolvedFile)
		}
		detectSibling := func() {
			got := d.DetectLine(context.Background(), sibling, "module[terragrunt].acl", 3)
			assert.Equal(t, 3, got.Line, "unitFirst=%v", unitFirst)
			assert.Equal(t, sibling.FilePath, got.ResolvedFile)
			assert.Contains(t, got.ResourceSource, "g = 6", "the sibling's whole block")
		}
		if unitFirst {
			detectUnit()
			detectSibling()
		} else {
			detectSibling()
			detectUnit()
		}
	}
}

// An input set by a file the unit reads is reported on that file, at its own
// line, with its own snippet.
func TestDetectLineOnInputFromReadFile(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	unitSrc := "terraform {\n  source = \"tfr:///acme/bucket/aws?version=1.0.0\"\n}\n"
	varsSrc := "# comment\n\nregion = \"eu\"\nacl    = \"public-read\"\n"
	unitPath := filepath.Join(dir, "terragrunt.hcl")
	varsPath := filepath.Join(dir, "terraform.tfvars")
	require.NoError(t, os.WriteFile(unitPath, []byte(unitSrc), 0o600))
	require.NoError(t, os.WriteFile(varsPath, []byte(varsSrc), 0o600))
	tr, err := terragrunt.Translate(context.Background(), vfs.DiskFS{}, dir, unitPath, []byte(unitSrc), nil)
	require.NoError(t, err)
	require.NotNil(t, tr)
	tr.Included = map[string]model.IncludedFile{varsPath: {Content: varsSrc}}
	file := &model.FileMetadata{
		FilePath: unitPath, Kind: model.KindTerraform, OriginalData: unitSrc, TerragruntTranslation: tr,
	}
	got := (&DetectKindLine{}).DetectLine(context.Background(), file, "module[terragrunt].acl", 3)
	assert.Equal(t, 4, got.Line)
	assert.Equal(t, varsPath, got.ResolvedFile)
	assert.Equal(t, `acl    = "public-read"`, got.LineWithVulnerability)
	found := false
	for _, l := range *got.VulnLines {
		found = found || (l.Position == 4 && l.Line == `acl    = "public-read"`)
	}
	assert.True(t, found, "the snippet holds the tfvars line")
	assert.Equal(t, 4, got.VulnerablilityLocation.Start.Line)

	// A unit's own input is still reported on the unit.
	other := (&DetectKindLine{}).DetectLine(context.Background(), file, "module[terragrunt].source", 3)
	assert.Equal(t, unitPath, other.ResolvedFile)
	assert.Equal(t, 2, other.Line)
}
