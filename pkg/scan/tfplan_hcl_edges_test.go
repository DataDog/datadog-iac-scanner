/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package scan

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/config"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/stretchr/testify/require"
)

// tfplanEdgesMain is a Terraform root whose public access block names its
// bucket by ID; tfplanEdgesPlan is its plan, made with prefix = "prod". The
// plan only keeps the references of the expression, and the bucket ID is
// unknown until apply, so the plan alone makes the link possible.
const (
	tfplanEdgesMain = `variable "prefix" {
  default = "hcl"
}

resource "aws_s3_bucket" "main" {
  bucket = "${var.prefix}-main"
}

resource "aws_s3_bucket_public_access_block" "main" {
  bucket            = aws_s3_bucket.main.id
  block_public_acls = false
}
`
	tfplanEdgesPlan = `{
  "format_version": "1.2",
  "terraform_version": "1.9.0",
  "planned_values": {"root_module": {"resources": [
    {"address": "aws_s3_bucket.main", "mode": "managed", "type": "aws_s3_bucket", "name": "main", "values": {"bucket": "prod-main"}},
    {"address": "aws_s3_bucket_public_access_block.main", "mode": "managed", "type": "aws_s3_bucket_public_access_block", "name": "main",
     "values": {"block_public_acls": false}}
  ]}},
  "resource_changes": [
    {"address": "aws_s3_bucket.main", "mode": "managed", "type": "aws_s3_bucket", "name": "main",
     "change": {"actions": ["create"], "after_unknown": {"id": true}}},
    {"address": "aws_s3_bucket_public_access_block.main", "mode": "managed", "type": "aws_s3_bucket_public_access_block", "name": "main",
     "change": {"actions": ["create"], "after_unknown": {"bucket": true, "id": true}}}
  ],
  "configuration": {"root_module": {
    "variables": {"prefix": {"default": "hcl"}},
    "resources": [
      {"address": "aws_s3_bucket.main", "mode": "managed", "type": "aws_s3_bucket", "name": "main",
       "expressions": {"bucket": {"references": ["var.prefix"]}}},
      {"address": "aws_s3_bucket_public_access_block.main", "mode": "managed", "type": "aws_s3_bucket_public_access_block", "name": "main",
       "expressions": {"bucket": {"references": ["aws_s3_bucket.main.id", "aws_s3_bucket.main"]}, "block_public_acls": {"constant_value": false}}}
    ]
  }}
}`
	// tfplanEdgesRule fires on a bucket named as only the plan names it whose
	// public access block is confirmed to be its own.
	tfplanEdgesRule = `package datadog

import data.datadog.output as dd_output
import data.datadog.scoped as dd

results contains result if {
	some bucket in input.resources.aws_s3_bucket
	bucket.attrs.bucket == "prod-main"
	some id in dd.linking(bucket, "aws_s3_bucket_public_access_block", ["bucket"])
	result := dd_output.format(bucket, ["bucket"], null)
}
`
)

// The scan parses the HCL and the plan in two services, each evaluated apart
// and in either order. The plan still builds its edges on the HCL root it was
// made from: the link the plan alone makes possible is confirmed.
func TestTFPlanHCLEdges_PlanBuildsOnItsHCLRootAcrossServices(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	require.NoError(t, os.MkdirAll(filepath.Join(root, "app"), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(root, "plans"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(root, "app", "main.tf"), []byte(tfplanEdgesMain), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(root, "plans", "app.tfplan.json"), []byte(tfplanEdgesPlan), 0o600))
	rules := []model.QueryMetadata{{
		Query: "plan_confirmed_public_access_block", Content: tfplanEdgesRule, InputData: "{}", Platform: "terraform",
		Metadata: map[string]interface{}{
			"id": "plan-confirmed-public-access-block", "queryName": "Plan confirmed public access block", "severity": "HIGH",
			"category": "Insecure Configurations", "descriptionText": "test", "descriptionUrl": "https://example.com",
			"platform": "Terraform", "descriptionID": "0a1b2c3d", "cloudProvider": "aws", "cwe": "693",
		},
	}}

	require.Empty(t, describeTFPlanMappingResults(t, root, runTFPlanMappingScanWithRules(t, root, &config.IacConfig{}, false, rules)),
		"the HCL alone does not name the bucket prod-main")
	got := describeTFPlanMappingResults(t, root, runTFPlanMappingScanWithRules(t, root, &config.IacConfig{}, true, rules))
	// The finding is the plan's, mapped to the HCL as every plan finding is.
	require.Equal(t, []string{"Plan confirmed public access block app/main.tf:6 TFPLAN - [plan] create"}, got,
		"the plan's link to its public access block is confirmed")
}
