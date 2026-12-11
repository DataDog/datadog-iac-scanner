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
	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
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

	// The schema types metadata as a map of strings, so the written false is
	// the projected "false": the fix still replaces the literal.
	t.Run("replaces a literal written in another type than the schema's", func(t *testing.T) {
		const rule = `package datadog
import data.datadog.output as dd_output
results contains result if {
	some pm in input.resources.google_compute_project_metadata
	pm.attrs.metadata["enable-oslogin"] == "false"
	result := dd_output.format(pm, ["metadata", "enable-oslogin"], dd_output.set("true"))
}
`
		root := t.TempDir()
		src := "resource \"google_compute_project_metadata\" \"pm\" {\n  metadata = {\n    enable-oslogin = false\n  }\n}\n"
		tfPath := filepath.Join(root, "main.tf")
		require.NoError(t, os.WriteFile(tfPath, []byte(src), 0o600))
		ins := newTestInspector(t, inspectorOpts{
			queries: []model.QueryMetadata{{Query: "oslogin", Content: rule, InputData: "{}", Platform: "terraform",
				Metadata: map[string]interface{}{"id": "oslogin"}, Aggregation: 1}},
			repoPath: root, vb: DefaultVulnerabilityBuilder, flagEvaluator: featureflags.NewLocalEvaluator(),
		})
		vulns, err := ins.Inspect(context.Background(), "test", parseTerraform(t, tfPath), []string{"terraform"})
		require.NoError(t, err)
		require.Len(t, vulns, 1)
		require.NotNil(t, vulns[0].SarifFix)
		require.Contains(t, applySarifFixToText(t, src, vulns[0].SarifFix), `enable-oslogin = "true"`)
	})

	// The scanner materializes the provider default of an omitted nested
	// attribute (redirect protocol "#{protocol}"): the fix still inserts the
	// attribute, and edits a written one in place.
	t.Run("inserts over a materialized nested default and edits a written value", func(t *testing.T) {
		const rule = `package datadog
import data.datadog.output as dd_output
import data.datadog.scoped as dd
results contains result if {
	some l in input.resources.aws_lb_listener
	some i, _ in dd.blocks(l, ["default_action"])
	some j, _ in dd.blocks(l, ["default_action", i, "redirect"])
	dd.known(l, "attrs", ["default_action", i, "redirect", j, "protocol"]) != "HTTPS"
	result := dd_output.format(l, ["default_action", i, "redirect", j, "protocol"], dd_output.set("HTTPS"))
}
`
		root := t.TempDir()
		src := strings.Join([]string{
			`resource "aws_lb_listener" "omitted" {`,
			`  load_balancer_arn = "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/a/1"`,
			`  default_action {`,
			`    type = "redirect"`,
			`    redirect {`,
			`      status_code = "HTTP_301"`,
			`    }`,
			`  }`,
			`}`,
			``,
			`resource "aws_lb_listener" "written" {`,
			`  load_balancer_arn = "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/a/1"`,
			`  default_action {`,
			`    type = "redirect"`,
			`    redirect {`,
			`      status_code = "HTTP_301"`,
			`      protocol    = "#{protocol}"`,
			`    }`,
			`  }`,
			`}`,
			``,
		}, "\n")
		tfPath := filepath.Join(root, "main.tf")
		require.NoError(t, os.WriteFile(tfPath, []byte(src), 0o600))
		ins := newTestInspector(t, inspectorOpts{
			queries: []model.QueryMetadata{{Query: "redirect", Content: rule, InputData: "{}", Platform: "terraform",
				Metadata: map[string]interface{}{"id": "redirect"}, Aggregation: 1}},
			repoPath: root, vb: DefaultVulnerabilityBuilder, flagEvaluator: featureflags.NewLocalEvaluator(),
		})
		vulns, err := ins.Inspect(context.Background(), "test", parseTerraform(t, tfPath), []string{"terraform"})
		require.NoError(t, err)
		require.Len(t, vulns, 2)
		for _, v := range vulns {
			require.NotNil(t, v.SarifFix, "line %d", v.Line)
			fixed := applySarifFixToText(t, src, v.SarifFix)
			if v.Line < 10 {
				require.Contains(t, fixed, "status_code = \"HTTP_301\"\n      protocol = \"HTTPS\"\n    }\n  }\n}\n\nresource \"aws_lb_listener\" \"written\"")
				require.Equal(t, 2, strings.Count(fixed, "\n      protocol "), fixed)
			} else {
				require.Contains(t, fixed, `protocol    = "HTTPS"`)
				require.Equal(t, 1, strings.Count(fixed, "\n      protocol "), fixed)
			}
		}
	})

	// The scanner materializes the conditional default of an omitted attribute
	// (at rest encryption "false" with the redis engine): the fix still
	// inserts the attribute, and edits a written one in place.
	t.Run("inserts over a materialized conditional default and edits a written value", func(t *testing.T) {
		const rule = `package datadog
import data.datadog.output as dd_output
import data.datadog.scoped as dd
results contains result if {
	some rg in input.resources.aws_elasticache_replication_group
	dd.known(rg, "attrs", ["at_rest_encryption_enabled"]) == "false"
	result := dd_output.format(rg, ["at_rest_encryption_enabled"], dd_output.set(true))
}
`
		root := t.TempDir()
		src := strings.Join([]string{
			`resource "aws_elasticache_replication_group" "omitted" {`,
			`  replication_group_id = "rg-omitted"`,
			`  description          = "d"`,
			`}`,
			``,
			`resource "aws_elasticache_replication_group" "written" {`,
			`  replication_group_id       = "rg-written"`,
			`  description                = "d"`,
			`  at_rest_encryption_enabled = false`,
			`}`,
			``,
		}, "\n")
		tfPath := filepath.Join(root, "main.tf")
		require.NoError(t, os.WriteFile(tfPath, []byte(src), 0o600))
		ins := newTestInspector(t, inspectorOpts{
			queries: []model.QueryMetadata{{Query: "at_rest", Content: rule, InputData: "{}", Platform: "terraform",
				Metadata: map[string]interface{}{"id": "at_rest"}, Aggregation: 1}},
			repoPath: root, vb: DefaultVulnerabilityBuilder, flagEvaluator: featureflags.NewLocalEvaluator(),
		})
		vulns, err := ins.Inspect(context.Background(), "test", parseTerraform(t, tfPath), []string{"terraform"})
		require.NoError(t, err)
		require.Len(t, vulns, 2)
		for _, v := range vulns {
			require.NotNil(t, v.SarifFix, "line %d", v.Line)
			fixed := applySarifFixToText(t, src, v.SarifFix)
			if v.Line < 5 {
				require.Contains(t, fixed, "description          = \"d\"\n  at_rest_encryption_enabled = true\n}\n\nresource")
			} else {
				require.Contains(t, fixed, "at_rest_encryption_enabled = true\n}\n")
				require.Equal(t, 1, strings.Count(fixed, "at_rest_encryption_enabled"), fixed)
			}
		}
	})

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

// An insertion at the end of a block takes the indentation of the block's last
// child, whatever the order Go iterates the block's attributes in.
func TestDetectBodyChildIndentFollowsTheLastChild(t *testing.T) {
	src := []byte("resource \"a\" \"b\" {\n  first = 1\n    second = 2\n  nested {\n  }\n      last = 3\n}\n")
	f, diags := hclsyntax.ParseConfig(src, "main.tf", hcl.Pos{Line: 1, Column: 1})
	require.False(t, diags.HasErrors(), diags.Error())
	body := f.Body.(*hclsyntax.Body).Blocks[0].Body
	for range 200 {
		require.Equal(t, "      ", detectBodyChildIndent(src, body))
	}
	empty := []byte("resource \"a\" \"b\" {\n  }\n")
	f, diags = hclsyntax.ParseConfig(empty, "main.tf", hcl.Pos{Line: 1, Column: 1})
	require.False(t, diags.HasErrors(), diags.Error())
	require.Equal(t, "    ", detectBodyChildIndent(empty, f.Body.(*hclsyntax.Body).Blocks[0].Body))
}

// Removing a list element takes its comma with it: the trailing one when the
// element is not last, else the leading one, and nothing when it is the only
// element.
func TestScopedRemoveListElementFix(t *testing.T) {
	const rule = `package datadog
import data.datadog.output as dd_output
import data.datadog.scoped as dd
results contains result if {
	some snap in input.resources.aws_db_cluster_snapshot
	some i, acct in dd.known(snap, "attrs", ["shared_accounts"])
	acct == "gone"
	result := dd_output.format(snap, ["shared_accounts", i], dd_output.remove)
}
`
	for _, tc := range []struct {
		name, list, want string
	}{
		{name: "first element", list: `["gone", "222", "333"]`, want: `shared_accounts = ["222", "333"]`},
		{name: "middle element", list: `["111", "gone", "333"]`, want: `shared_accounts = ["111", "333"]`},
		{name: "last element", list: `["111", "222", "gone"]`, want: `shared_accounts = ["111", "222"]`},
		{name: "only element", list: `["gone"]`, want: `shared_accounts = []`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			src := "resource \"aws_db_cluster_snapshot\" \"s\" {\n  db_cluster_identifier = \"c\"\n  shared_accounts = " + tc.list + "\n}\n"
			tfPath := filepath.Join(root, "main.tf")
			require.NoError(t, os.WriteFile(tfPath, []byte(src), 0o600))
			ins := newTestInspector(t, inspectorOpts{
				queries: []model.QueryMetadata{{Query: "remove_list_element", Content: rule, InputData: "{}", Platform: "terraform",
					Metadata: map[string]interface{}{"id": "remove-list-element"}, Aggregation: 1}},
				repoPath: root, vb: DefaultVulnerabilityBuilder, flagEvaluator: featureflags.NewLocalEvaluator(),
			})
			vulns, err := ins.Inspect(context.Background(), "test", parseTerraform(t, tfPath), []string{"terraform"})
			require.NoError(t, err)
			require.Len(t, vulns, 1)
			require.NotNil(t, vulns[0].SarifFix)
			require.Contains(t, applySarifFixToText(t, src, vulns[0].SarifFix), tc.want)
		})
	}
}

// The renderer edits only what it can read as a written scalar: a set over a
// list or a negative number keeps its finding and omits the fix.
func TestScopedFixRefusesListAndNegativeTargets(t *testing.T) {
	const rule = `package datadog
import data.datadog.output as dd_output
import data.datadog.scoped as dd
results contains result if {
	some snap in input.resources.aws_db_cluster_snapshot
	dd.known(snap, "attrs", ["shared_accounts"])
	result := dd_output.format(snap, ["shared_accounts"], dd_output.set("x"))
}
results contains result if {
	some rg in input.resources.aws_elasticache_replication_group
	dd.known(rg, "attrs", ["snapshot_retention_limit"]) == -1
	result := dd_output.format(rg, ["snapshot_retention_limit"], dd_output.set(5))
}
`
	root := t.TempDir()
	src := strings.Join([]string{
		`resource "aws_db_cluster_snapshot" "list" {`,
		`  db_cluster_identifier = "c"`,
		`  shared_accounts       = ["111"]`,
		`}`,
		``,
		`resource "aws_elasticache_replication_group" "negative" {`,
		`  replication_group_id     = "rg"`,
		`  description              = "d"`,
		`  snapshot_retention_limit = -1`,
		`}`,
		``,
	}, "\n")
	tfPath := filepath.Join(root, "main.tf")
	require.NoError(t, os.WriteFile(tfPath, []byte(src), 0o600))
	ins := newTestInspector(t, inspectorOpts{
		queries: []model.QueryMetadata{{Query: "refuse_list_negative", Content: rule, InputData: "{}", Platform: "terraform",
			Metadata: map[string]interface{}{"id": "refuse-list-negative"}, Aggregation: 1}},
		repoPath: root, vb: DefaultVulnerabilityBuilder, flagEvaluator: featureflags.NewLocalEvaluator(),
	})
	vulns, err := ins.Inspect(context.Background(), "test", parseTerraform(t, tfPath), []string{"terraform"})
	require.NoError(t, err)
	require.Empty(t, ins.GetFailedQueries())
	require.Len(t, vulns, 2)
	for _, v := range vulns {
		require.Nil(t, v.SarifFix, "%s must keep its finding without a fix", v.SearchKey)
	}
}
