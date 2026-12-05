/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package tfengine

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/featureflags"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/stretchr/testify/require"
)

func applySarifFixToText(t *testing.T, src string, fix *model.SarifFix) string {
	t.Helper()
	require.NotNil(t, fix)
	lines := strings.SplitAfter(src, "\n")
	if len(lines) == 0 {
		return src
	}
	lineColToByte := func(line, col int) int {
		off := 0
		for i := 0; i < line-1 && i < len(lines); i++ {
			off += len(lines[i])
		}
		if line-1 < len(lines) {
			runes := []rune(lines[line-1])
			c := min(col-1, len(runes))
			off += len(string(runes[:c]))
		}
		return off
	}
	out := src
	// Apply replacements in reverse order of byte offset.
	reps := fix.ArtifactChanges[0].Replacements
	type span struct {
		start, end int
		text       string
	}
	spans := make([]span, len(reps))
	for i, r := range reps {
		spans[i] = span{
			start: lineColToByte(r.DeletedRegion.StartLine, r.DeletedRegion.StartColumn),
			end:   lineColToByte(r.DeletedRegion.EndLine, r.DeletedRegion.EndColumn),
			text:  r.InsertedContent.Text,
		}
	}
	for i := len(spans) - 1; i >= 0; i-- {
		out = out[:spans[i].start] + spans[i].text + out[spans[i].end:]
	}
	return out
}

func TestScopedDeclarativeRemediation(t *testing.T) {
	const remediationRule = `package datadog

import data.datadog.output as dd_output
import data.datadog.scoped as dd

# 1. Single rule handles both missing AND false via attr_or_default + dd_output.set(true)
results contains result if {
	some block in input.resources.aws_s3_bucket_public_access_block
	dd.attr_or_default(block, ["ignore_public_acls"], false) == false
	result := dd_output.format(block, ["ignore_public_acls"], dd_output.set(true))
}

# 2. Add missing block on bucket
results contains result if {
	some b in input.resources.aws_s3_bucket
	dd.is_block_absent(b, ["versioning"])
	result := dd_output.format(b, ["versioning"], dd_output.add_block({"enabled": true}))
}

# 3. Remove literal attribute
results contains result if {
	some b in input.resources.aws_s3_bucket
	b.attrs.acl == "public-read"
	result := dd_output.format(b, ["acl"], dd_output.remove)
}
`

	t.Run("renders and reparses replace, insert_field, insert_block, and remove on native HCL", func(t *testing.T) {
		root := t.TempDir()
		tfPath := filepath.Join(root, "main.tf")
		src := strings.Join([]string{
			`# café unicode comment`,
			`resource "aws_s3_bucket_public_access_block" "replace_me" {`,
			`  bucket             = "b1"`,
			`  ignore_public_acls = false`,
			`}`,
			``,
			`resource "aws_s3_bucket_public_access_block" "insert_me" {`,
			`  bucket = "b2"`,
			`}`,
			``,
			`resource "aws_s3_bucket" "add_block_and_rm" {`,
			`  bucket = "b3"`,
			`  acl    = "public-read"`,
			`}`,
			``,
		}, "\r\n")
		require.NoError(t, os.WriteFile(tfPath, []byte(src), 0o600))

		files := parseTerraform(t, tfPath)
		ins := newTestInspector(t, inspectorOpts{
			queries: []model.QueryMetadata{{
				Query:       "decl_remediation_test",
				Content:     remediationRule,
				InputData:   "{}",
				Platform:    "terraform",
				Metadata:    map[string]interface{}{"id": "decl-rem", "queryName": "Declarative remediation test"},
				Aggregation: 1,
			}},
			repoPath:      root,
			vb:            DefaultVulnerabilityBuilder,
			flagEvaluator: featureflags.NewLocalEvaluator(),
		})

		vulns, err := ins.Inspect(context.Background(), "test", files, []string{"terraform"})
		require.NoError(t, err)
		require.Empty(t, ins.GetFailedQueries())
		require.Len(t, vulns, 4)

		byKey := make(map[string]model.Vulnerability, len(vulns))
		for _, v := range vulns {
			byKey[v.SearchKey] = v
		}

		// Replace literal false -> true
		repV := byKey["aws_s3_bucket_public_access_block[replace_me].ignore_public_acls"]
		require.NotNil(t, repV.SarifFix, "literal replace must emit SarifFix")
		patchedRep := applySarifFixToText(t, src, repV.SarifFix)
		require.Contains(t, patchedRep, "ignore_public_acls = true")

		// Insert missing field via dd_output.set(true)
		insV := byKey["aws_s3_bucket_public_access_block[insert_me].ignore_public_acls"]
		require.NotNil(t, insV.SarifFix, "set on missing attr must emit SarifFix")
		patchedIns := applySarifFixToText(t, src, insV.SarifFix)
		require.Contains(t, patchedIns, "  ignore_public_acls = true\r\n}")

		// Insert block via dd_output.add_block(...)
		blkV := byKey["aws_s3_bucket[add_block_and_rm].versioning"]
		require.NotNil(t, blkV.SarifFix, "add_block must emit SarifFix")
		patchedBlk := applySarifFixToText(t, src, blkV.SarifFix)
		require.Contains(t, patchedBlk, "versioning {\r\n")
		require.Contains(t, patchedBlk, "enabled = true")

		// Remove literal attribute
		rmV := byKey["aws_s3_bucket[add_block_and_rm].acl"]
		require.NotNil(t, rmV.SarifFix, "remove literal attribute must emit SarifFix")
		patchedRm := applySarifFixToText(t, src, rmV.SarifFix)
		require.NotContains(t, patchedRm, `acl    = "public-read"`)
	})

	t.Run("strictly refuses unsafe contexts while preserving findings", func(t *testing.T) {
		root := t.TempDir()
		require.NoError(t, os.MkdirAll(filepath.Join(root, "child"), 0o755))
		childPath := filepath.Join(root, "child", "main.tf")
		require.NoError(t, os.WriteFile(childPath, []byte(`
resource "aws_s3_bucket_public_access_block" "in_child" {
  bucket             = "c"
  ignore_public_acls = false
}
`), 0o600))

		mainPath := filepath.Join(root, "main.tf")
		require.NoError(t, os.WriteFile(mainPath, []byte(`
variable "flag" { default = false }

module "sub" {
  source = "./child"
}

resource "aws_s3_bucket_public_access_block" "via_var" {
  bucket             = "v"
  ignore_public_acls = var.flag
}

resource "aws_s3_bucket_public_access_block" "counted" {
  count              = 1
  bucket             = "cnt"
  ignore_public_acls = false
}

resource "aws_s3_bucket" "with_zero_dynamic" {
  bucket = "dyn"
  dynamic "versioning" {
    for_each = []
    content {
      enabled = true
    }
  }
}

resource "aws_s3_bucket" "trailing_comment" {
  bucket = "cm"
  acl    = "public-read" # keep comment
  versioning {
    enabled = true
  }
}
`), 0o600))

		var files model.FileMetadatas
		files = append(files, parseTerraform(t, childPath)...)
		files = append(files, parseTerraform(t, mainPath)...)

		ins := newTestInspector(t, inspectorOpts{
			queries: []model.QueryMetadata{{
				Query:       "decl_remediation_refusals",
				Content:     remediationRule,
				InputData:   "{}",
				Platform:    "terraform",
				Metadata:    map[string]interface{}{"id": "decl-rem-refuse", "queryName": "Refusal test"},
				Aggregation: 1,
			}},
			repoPath:      root,
			vb:            DefaultVulnerabilityBuilder,
			flagEvaluator: featureflags.NewLocalEvaluator(),
		})

		vulns, err := ins.Inspect(context.Background(), "test", files, []string{"terraform"})
		require.NoError(t, err)
		require.Empty(t, ins.GetFailedQueries())

		// Every finding MUST still be preserved, and EVERY unsafe context MUST omit SarifFix!
		require.GreaterOrEqual(t, len(vulns), 5)
		for _, v := range vulns {
			require.Nil(t, v.SarifFix, "unsafe context %s must preserve finding but omit SarifFix", v.SearchKey)
		}
	})
}
