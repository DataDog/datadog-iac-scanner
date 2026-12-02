/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package tfeval

import (
	"context"
	"strings"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/unknownval"
	"github.com/stretchr/testify/require"
)

// policyDoc evaluates a module with the markers switched on and returns the
// document of its single aws_s3_bucket_policy resource.
func policyDoc(t *testing.T, main string) map[string]interface{} {
	t.Helper()
	prev := unknownval.Enabled.Load()
	unknownval.Enabled.Store(true)
	t.Cleanup(func() { unknownval.Enabled.Store(prev) })

	dir := writeModule(t, t.TempDir(), "root", map[string]string{"main.tf": main})
	e := New()
	resources, _, _, err := e.EvaluateModule(context.Background(), dir, nil)
	require.NoError(t, err)
	r := findResource(t, resources, "aws_s3_bucket_policy", "p")
	return AttributesToDocument(&r)
}

// A jsonencode with an unknown leaf is the object it encodes: the unknown is a
// marker in its place, and the rest of the document is known.
func TestJSONEncodeWithUnknownLeafIsStructure(t *testing.T) {
	doc := policyDoc(t, `
variable "arn" { type = string }
resource "aws_s3_bucket_policy" "p" {
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = "*"
      Action    = ["s3:GetObject", "s3:ListBucket"]
      Resource  = var.arn
    }]
  })
}
`)
	policy, ok := doc["policy"].(map[string]interface{})
	require.True(t, ok, "policy is %T", doc["policy"])
	require.Equal(t, "2012-10-17", policy["Version"])
	stmt := policy["Statement"].([]interface{})[0].(map[string]interface{})
	require.Equal(t, "Allow", stmt["Effect"])
	require.Equal(t, "*", stmt["Principal"])
	require.Equal(t, []interface{}{"s3:GetObject", "s3:ListBucket"}, stmt["Action"])
	require.Equal(t, map[string]interface{}{unknownval.Key: true}, stmt["Resource"])
}

// A jsonencode whose key is unknown cannot be given a structure, so it stays
// text.
func TestJSONEncodeWithUnknownKeyStaysText(t *testing.T) {
	doc := policyDoc(t, `
variable "k" { type = string }
resource "aws_s3_bucket_policy" "p" {
  policy = jsonencode({ (var.k) = "x" })
}
`)
	_, isString := doc["policy"].(string)
	require.True(t, isString, "policy is %T", doc["policy"])
}

// A heredoc policy with an unknown part inside a JSON string literal decodes,
// and the leaf with literal text around the unknown part is a partly known
// string.
func TestHeredocPolicyDecodesWithPartlyKnownLeaves(t *testing.T) {
	doc := policyDoc(t, `
variable "arn" { type = string }
resource "aws_s3_bucket_policy" "p" {
  policy = <<EOF
{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:*","Resource":"arn:aws:s3:::${var.arn}/*"}]}
EOF
}
`)
	policy, ok := doc["policy"].(map[string]interface{})
	require.True(t, ok, "policy is %T", doc["policy"])
	stmt := policy["Statement"].([]interface{})[0].(map[string]interface{})
	res, ok := stmt["Resource"].(string)
	require.True(t, ok)
	require.True(t, strings.HasPrefix(res, "arn:aws:s3:::"), res)
	require.True(t, strings.ContainsRune(res, unknownval.PartialRune), res)
	require.Equal(t, "*", stmt["Principal"])
}

// An unknown part spliced outside a JSON string literal breaks the document,
// so the value stays a string.
func TestHeredocPolicyWithUnknownOutsideStringStaysText(t *testing.T) {
	doc := policyDoc(t, `
variable "p" { type = string }
resource "aws_s3_bucket_policy" "p" {
  policy = "{\"Version\": \"2012-10-17\", \"Principal\": ${var.p}}"
}
`)
	_, isString := doc["policy"].(string)
	require.True(t, isString, "policy is %T", doc["policy"])
}
