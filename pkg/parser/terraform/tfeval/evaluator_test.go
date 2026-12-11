/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package tfeval

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math/rand"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DataDog/datadog-iac-scanner/pkg/policy"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
	"github.com/zclconf/go-cty/cty"
)

// writeModule lays down a module directory containing the given files (name ->
// content) under root and returns its path.
func writeModule(t *testing.T, root, name string, files map[string]string) string {
	t.Helper()
	dir := filepath.Join(root, name)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", dir, err)
	}
	for fname, content := range files {
		if err := os.WriteFile(filepath.Join(dir, fname), []byte(content), 0o644); err != nil {
			t.Fatalf("write %s: %v", fname, err)
		}
	}
	return dir
}

// findResource returns the first resolved resource matching type and name.
func findResource(t *testing.T, resources []ResolvedResource, typ, name string) ResolvedResource {
	t.Helper()
	for _, r := range resources {
		if r.Type == typ && r.Name == name {
			return r
		}
	}
	t.Fatalf("resource %s.%s not found in %d resources", typ, name, len(resources))
	return ResolvedResource{}
}

// requireString asserts that the attribute is a known string equal to want.
func requireString(t *testing.T, attrs map[string]cty.Value, key, want string) {
	t.Helper()
	v, ok := attrs[key]
	if !ok {
		t.Fatalf("attribute %q missing", key)
	}
	if !v.IsKnown() {
		t.Fatalf("attribute %q is unknown, want %q", key, want)
	}
	if v.Type() != cty.String {
		t.Fatalf("attribute %q is %s, want string", key, v.Type().FriendlyName())
	}
	if got := v.AsString(); got != want {
		t.Fatalf("attribute %q = %q, want %q", key, got, want)
	}
}

// requireUnknown asserts that the attribute exists and is not known.
func requireUnknown(t *testing.T, attrs map[string]cty.Value, key string) {
	t.Helper()
	v, ok := attrs[key]
	if !ok {
		t.Fatalf("attribute %q missing", key)
	}
	if v.IsKnown() {
		t.Fatalf("attribute %q = %#v, want unknown", key, v)
	}
}

func TestEvaluateModule_ResourceDeclarations(t *testing.T) {
	for _, tc := range []struct {
		name        string
		declaration string
		wantCount   int
	}{
		{"no labels", `resource {}`, 1},
		{"type only", `resource "test_resource" {}`, 1},
		{"type and name", `resource "test_resource" "other" {}`, 2},
		{"count-like resource name", `resource "test_resource" "other[0]" {}`, 2},
		{"for_each-like resource name", `resource "test_resource" "other[\"key\"]" {}`, 2},
		{"count expansion", `resource "test_resource" "other" { count = 1 }`, 2},
		{"for_each expansion", `resource "test_resource" "other" { for_each = { key = "value" } }`, 2},
		{"data name", `data "test_data" "other" {}`, 2},
		{"count-like data name", `data "test_data" "other[0]" {}`, 2},
		{"for_each-like data name", `data "test_data" "other[\"key\"]" {}`, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := writeModule(t, t.TempDir(), "mod", map[string]string{
				"main.tf": tc.declaration + `
resource "test_resource" "valid" {
  value = "retained"
}
output "value" {
  value = test_resource.valid.value
}
`,
			})
			resources, outputs, _, err := New().EvaluateModule(context.Background(), dir, nil)
			require.NoError(t, err)
			require.Len(t, resources, tc.wantCount)
			requireString(t, findResource(t, resources, "test_resource", "valid").Attributes, "value", "retained")
			require.True(t, outputs["value"].RawEquals(cty.StringVal("retained")))
		})
	}
}

func TestEvaluateModule_InputPropagatedToChildResource(t *testing.T) {
	root := t.TempDir()
	dir := writeModule(t, root, "mod", map[string]string{
		"main.tf": `
variable "bucket_name" {
  type = string
}

resource "aws_s3_bucket" "this" {
  bucket = var.bucket_name
}
`,
	})

	inputs := map[string]cty.Value{"bucket_name": cty.StringVal("my-bucket")}
	resources, _, _, err := New().EvaluateModule(context.Background(), dir, inputs)
	if err != nil {
		t.Fatalf("EvaluateModule: %v", err)
	}

	r := findResource(t, resources, "aws_s3_bucket", "this")
	requireString(t, r.Attributes, "bucket", "my-bucket")
}

func TestEvaluateModule_JSONConfigInputPropagated(t *testing.T) {
	root := t.TempDir()
	dir := writeModule(t, root, "mod", map[string]string{
		"main.tf.json": `{
  "variable": {
    "bucket_name": { "type": "string" }
  },
  "locals": {
    "prefixed": "${var.bucket_name}-json"
  },
  "resource": {
    "aws_s3_bucket": {
      "this": {
        "bucket": "${local.prefixed}",
        "selected": "${var.bucket_name == \"my-bucket\" ? \"selected\" : \"other\"}",
        "items": "${[var.bucket_name, \"second\"]}"
      }
    }
  }
}`,
	})

	inputs := map[string]cty.Value{"bucket_name": cty.StringVal("my-bucket")}
	resources, _, _, err := New().EvaluateModule(context.Background(), dir, inputs)
	if err != nil {
		t.Fatalf("EvaluateModule: %v", err)
	}

	r := findResource(t, resources, "aws_s3_bucket", "this")
	requireString(t, r.Attributes, "bucket", "my-bucket-json")
	requireString(t, r.Attributes, "selected", "selected")
	require.Equal(t, cty.TupleVal([]cty.Value{cty.StringVal("my-bucket"), cty.StringVal("second")}), r.Attributes["items"])
}

// A dynamic block in .tf.json expands like one in HCL: a known for_each generates
// its blocks, and an unknown one is one block of its content whose attributes
// reading the iterator are unknown.
// References in the content of a dynamic block with unknown for_each trace like
// references in any block: a certain target gives a confirmed edge under the
// generated block's path, and a known for_each keeps its content open.
func TestScopedRefs_UnknownDynamicContentIsTraced(t *testing.T) {
	dir := writeModule(t, t.TempDir(), "", map[string]string{"main.tf": `
variable "rules" {}

resource "aws_vpc" "main" {
  cidr_block = "10.0.0.0/16"
}

resource "aws_security_group" "sg" {
  dynamic "ingress" {
    for_each = var.rules
    content {
      from_port = 22
      security_group_id = aws_vpc.main.id
    }
  }
}
`})
	res, _, _, err := New().EvaluateModule(t.Context(), dir, nil)
	require.NoError(t, err)
	graph := resolveScopedRefs(t.Context(), res)
	for i := range res {
		if res[i].Type == "aws_security_group" {
			require.Equal(t, []string{"aws_vpc.main"}, graph.RefsByIndex[i]["aws_vpc"]["ingress.security_group_id"],
				"the reference in dynamic content must trace to the generated block's attribute")
		}
	}
}

// A literal name links to the resource it names with certainty only when the
// argument names that resource's type and, for AWS, both effective regions are
// known and equal. Otherwise the link is possible.
func TestScopedRefs_LiteralLinkCertainty(t *testing.T) {
	dir := writeModule(t, t.TempDir(), "", map[string]string{"main.tf": `
variable "region" {}

provider "aws" {
  region = "us-east-1"
}

resource "aws_cloudwatch_log_group" "same" {
  name = "app-logs"
}

resource "aws_cloudwatch_log_group" "elsewhere" {
  name   = "far-logs"
  region = "eu-west-1"
}

resource "aws_cloudwatch_log_group" "unknown_region" {
  name   = "unk-logs"
  region = var.region
}

resource "aws_cloudwatch_log_metric_filter" "certain" {
  name           = "f1"
  pattern        = "x"
  log_group_name = "app-logs"
}

resource "aws_cloudwatch_log_metric_filter" "other_region" {
  name           = "f2"
  pattern        = "x"
  log_group_name = "far-logs"
}

resource "aws_cloudwatch_log_metric_filter" "unknown_target_region" {
  name           = "f3"
  pattern        = "x"
  log_group_name = "unk-logs"
}

resource "aws_cloudwatch_log_metric_filter" "not_named" {
  name           = "f4"
  pattern        = "x"
  log_group_name = "app-logs"
  namespace      = "app-logs"
}
`})
	res, _, _, err := New().EvaluateModule(t.Context(), dir, nil)
	require.NoError(t, err)
	graph := resolveScopedRefs(t.Context(), res)
	edges := func(name string) (confirmed, inferred []string) {
		for i := range res {
			if res[i].Type == "aws_cloudwatch_log_metric_filter" && res[i].Name == name {
				return graph.RefsByIndex[i]["aws_cloudwatch_log_group"]["log_group_name"],
					graph.InferredRefsByIndex[i]["aws_cloudwatch_log_group"]["log_group_name"]
			}
		}
		t.Fatalf("no filter %s", name)
		return nil, nil
	}
	c, i := edges("certain")
	require.Equal(t, []string{"aws_cloudwatch_log_group.same"}, c)
	require.Empty(t, i)

	c, i = edges("other_region")
	require.Empty(t, c, "a same-named group in another region is not a certain link")
	require.Equal(t, []string{"aws_cloudwatch_log_group.elsewhere"}, i)

	c, i = edges("unknown_target_region")
	require.Empty(t, c)
	require.Equal(t, []string{"aws_cloudwatch_log_group.unknown_region"}, i)

	for i := range res {
		if res[i].Name == "not_named" {
			require.Equal(t, []string{"aws_cloudwatch_log_group.same"}, graph.InferredRefsByIndex[i]["aws_cloudwatch_log_group"]["namespace"],
				"an argument that does not name the group's type makes the link possible only")
		}
	}
}

// The legacy document of a .tf.json resource is what it was before the scoped
// contract: nested blocks keep their written shape, a one-object array stays an
// array, and dynamic keys stay as written, unexpanded and unchanged by the
// scoped view.
func TestAttributesToDocument_JSONLegacyUnchanged(t *testing.T) {
	dir := writeModule(t, t.TempDir(), "", map[string]string{"main.tf.json": `{
  "variable": {"rules": {}, "cidrs": {"default": ["10.0.0.0/8"]}},
  "resource": {
    "aws_security_group": {
      "known": {"name": "k", "dynamic": {"ingress": {"for_each": "${var.cidrs}", "iterator": "c",
        "content": {"from_port": 443, "cidr_blocks": ["${c.value}"]}}}},
      "unknown": {"name": "u", "dynamic": {"ingress": {"for_each": "${var.rules}",
        "content": {"from_port": "${ingress.value.port}", "to_port": 443}}}},
      "nested": {"dynamic": {"ingress": [{"for_each": "${var.rules}",
        "content": {"from_port": 22, "dynamic": {"egress": {"for_each": "${var.rules}", "content": {"to_port": 1}}}}}]}},
      "static": {"ingress": {"from_port": 80}},
      "listed": {"ingress": [{"from_port": 81}]}
    }
  }
}`})
	resources, _, _, err := New().EvaluateModule(t.Context(), dir, nil)
	require.NoError(t, err)
	got := make([]string, 0, len(resources))
	for i := range resources {
		doc, err := json.Marshal(AttributesToDocument(&resources[i]))
		require.NoError(t, err)
		got = append(got, resources[i].Name+" "+string(doc))
	}
	slices.Sort(got)
	require.Equal(t, []string{
		`known {"dynamic":{"ingress":{"content":{"cidr_blocks":["${c.value}"],"from_port":443},"for_each":["10.0.0.0/8"],"iterator":"c"}},"name":"k"}`,
		`listed {"ingress":[{"from_port":81}]}`,
		`nested {"dynamic":{"ingress":[{"content":{"dynamic":{"egress":{"content":{"to_port":1},"for_each":"${var.rules}"}},"from_port":22},"for_each":"${var.rules}"}]}}`,
		`static {"ingress":{"from_port":80}}`,
		`unknown {"dynamic":{"ingress":{"content":{"from_port":"${ingress.value.port}","to_port":443},"for_each":"${var.rules}"}},"name":"u"}`,
	}, got)
}

// An identity argument names a resource only with its type: a policy's name is
// not the role's name, but a bucket policy's bucket is the bucket.
func TestScopedRefs_IdentityArgumentNeedsItsType(t *testing.T) {
	dir := writeModule(t, t.TempDir(), "", map[string]string{"main.tf": `
resource "aws_iam_role" "r" {
  name = "shared"
}
resource "aws_iam_policy" "p" {
  name   = "shared"
  policy = "{}"
}
resource "aws_s3_bucket" "b" {
  bucket = "data-bucket"
}
resource "aws_s3_bucket_policy" "bp" {
  bucket = "data-bucket"
  policy = "{}"
}
`})
	res, _, _, err := New().EvaluateModule(t.Context(), dir, nil)
	require.NoError(t, err)
	graph := resolveScopedRefs(t.Context(), res)
	for i := range res {
		switch res[i].Name {
		case "p":
			require.Empty(t, graph.RefsByIndex[i]["aws_iam_role"]["name"], "a policy name is not a role's name")
			require.Equal(t, []string{"aws_iam_role.r"}, graph.InferredRefsByIndex[i]["aws_iam_role"]["name"])
		case "bp":
			require.Equal(t, []string{"aws_s3_bucket.b"}, graph.RefsByIndex[i]["aws_s3_bucket"]["bucket"])
		}
	}
}

// A labelled dynamic block with unknown for_each cannot be lifted (its labels
// are unknown), but its existence is unknown: the block is unknown, not absent.
// A raw dynamic key never reaches the scoped attributes, even with no schema.
// An object attribute holding a "dynamic" key is data, never lifted.
func TestScopedAttributes_UnknownDynamicShapes(t *testing.T) {
	dir := writeModule(t, t.TempDir(), "", map[string]string{"main.tf": `
variable "u" {}
variable "l" {}

resource "zz_unknown_type" "labelled" {
  dynamic "setting" {
    for_each = var.u
    labels   = [var.l]
    content {
      a = 1
    }
  }
}

resource "zz_unknown_type" "unlabelled" {
  dynamic "setting" {
    for_each = var.u
    content {
      a = 1
    }
  }
  nest {
    dynamic "inner" {
      for_each = var.u
      content {
        b = 2
      }
    }
  }
}

resource "terraform_data" "data" {
  input = { dynamic = { setting = { content = { enabled = true } } } }
}
`})
	res, _, _, err := New().EvaluateModule(t.Context(), dir, nil)
	require.NoError(t, err)

	labelled := findResource(t, res, "zz_unknown_type", "labelled")
	lab := ScopedAttributes(t.Context(), &labelled)
	require.NotContains(t, lab.Attrs, "setting", "no known block: its key is unknown")
	require.Equal(t, true, lab.Unknowns["setting"], "the block may exist, so it is unknown rather than absent")
	require.NotContains(t, lab.Attrs, "dynamic")

	unlabelled := findResource(t, res, "zz_unknown_type", "unlabelled")
	unl := ScopedAttributes(t.Context(), &unlabelled)
	require.Equal(t, []any{map[string]any{"a": int64(1)}}, unl.Attrs["setting"])
	require.Equal(t, []any{map[string]any{"inner": []any{map[string]any{"b": int64(2)}}}}, unl.Attrs["nest"],
		"a nested unknown dynamic block is lifted, not leaked as a dynamic key")
	require.NotContains(t, unl.Attrs, "dynamic")

	data := findResource(t, res, "terraform_data", "data")
	require.Equal(t, map[string]any{"dynamic": map[string]any{"setting": map[string]any{"content": map[string]any{"enabled": true}}}},
		ScopedAttributes(t.Context(), &data).Attrs["input"])
}

// A dynamic block the evaluation did not count (untracked: whether it exists is
// unknown) makes its references possible links, not certain ones. A block it
// counted with unknown for_each keeps them certain (see the test above).
func TestScopedRefs_UntrackedDynamicContentIsPossible(t *testing.T) {
	dir := writeModule(t, t.TempDir(), "", map[string]string{"main.tf": `
variable "rules" {}

resource "aws_vpc" "main" {
  cidr_block = "10.0.0.0/16"
}

resource "aws_security_group" "sg" {
  dynamic "ingress" {
    for_each = var.rules
    content {
      from_port = 22
      security_group_id = aws_vpc.main.id
    }
  }
}
`})
	res, _, _, err := New().EvaluateModule(t.Context(), dir, nil)
	require.NoError(t, err)
	for i := range res {
		if res[i].Type == "aws_security_group" {
			res[i].DynamicCounts = nil
		}
	}
	graph := resolveScopedRefs(t.Context(), res)
	for i := range res {
		if res[i].Type == "aws_security_group" {
			require.Empty(t, graph.RefsByIndex[i]["aws_vpc"]["ingress.security_group_id"], "an untracked block's reference is not certain")
			require.Equal(t, []string{"aws_vpc.main"}, graph.InferredRefsByIndex[i]["aws_vpc"]["ingress.security_group_id"])
		}
	}
}

// A resource whose count or for_each is known to be empty produces no instance,
// so it links to nothing, and a module call with count 0 produces no instance
// either: the VPC is referenced by none of them.
func TestScopedRefs_KnownEmptyInstancesHaveNoEdges(t *testing.T) {
	root := t.TempDir()
	writeModule(t, root, "fl", map[string]string{"main.tf": `
variable "vpc_id" {}
resource "aws_flow_log" "inner" {
  vpc_id = var.vpc_id
}
`})
	dir := writeModule(t, root, "root", map[string]string{"main.tf": `
variable "enable" {
  default = false
}
locals {
  enable_flow_log = var.enable
}
resource "aws_vpc" "v" {
  cidr_block = "10.0.0.0/16"
}
resource "aws_flow_log" "by_count" {
  count  = local.enable_flow_log ? 1 : 0
  vpc_id = aws_vpc.v.id
}
resource "aws_flow_log" "by_for_each" {
  for_each = {}
  vpc_id   = aws_vpc.v.id
}
module "fl" {
  source = "../fl"
  count  = 0
  vpc_id = aws_vpc.v.id
}
`})
	res, _, _, err := New().EvaluateModule(t.Context(), dir, nil)
	require.NoError(t, err)
	for i := range res {
		require.NotEqual(t, "aws_flow_log", res[i].Type, "no flow log instance is produced: %s %s", res[i].Type, res[i].Name)
	}
	graph := resolveScopedRefs(t.Context(), res)
	for i := range res {
		require.Empty(t, graph.ReferencedByIndex[i], "the VPC is referenced by no instance")
		require.Empty(t, graph.InferredReferencedByIndex[i], "nor possibly")
	}
}

// Each expression form selects the instances it names. A for expression, a
// splat, a tuple and an index into a tuple or a counted resource link with
// certainty to exactly those instances. A reference to an output of a registry
// module is a possible link to the output, never a certain one, and it leaves
// the reference open.
func TestScopedRefs_ExpressionFormsTrace(t *testing.T) {
	const subnets = `
resource "aws_subnet" "s" {
  count      = 2
  cidr_block = "10.0.${count.index}.0/24"
}

resource "aws_subnet" "named" {
  cidr_block = "10.0.9.0/24"
}
`
	for _, tc := range []struct {
		name      string
		decl      string
		expr      string
		confirmed []string
		inferred  []string
		open      bool
	}{
		{
			name:      "for expression over a counted resource",
			expr:      "[for x in aws_subnet.s : x.id]",
			confirmed: []string{"aws_subnet.s[0]", "aws_subnet.s[1]"},
		},
		{
			name:      "splat over a counted resource",
			expr:      "aws_subnet.s[*].id",
			confirmed: []string{"aws_subnet.s[0]", "aws_subnet.s[1]"},
		},
		{
			name:      "tuple of references",
			expr:      "[aws_subnet.named.id, aws_subnet.s[0].id]",
			confirmed: []string{"aws_subnet.named", "aws_subnet.s[0]"},
		},
		{
			name:      "index into a tuple selects one element",
			expr:      "[aws_subnet.named.id, aws_subnet.s[1].id][1]",
			confirmed: []string{"aws_subnet.s[1]"},
		},
		{
			name:      "integer index into a counted resource",
			expr:      "aws_subnet.s[1].id",
			confirmed: []string{"aws_subnet.s[1]"},
		},
		{
			name:     "output of a registry module is possible",
			decl:     `module "vpc" { source = "terraform-aws-modules/vpc/aws" }`,
			expr:     "[module.vpc.vpc_id]",
			inferred: []string{"module.vpc.output.vpc_id"},
			open:     true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := writeModule(t, t.TempDir(), "", map[string]string{"main.tf": subnets + tc.decl + `
resource "aws_autoscaling_group" "x" {
  vpc_zone_identifier = ` + tc.expr + `
}
`})
			res, _, _, err := New().EvaluateModule(t.Context(), dir, nil)
			require.NoError(t, err)
			graph := resolveScopedRefs(t.Context(), res)
			found := false
			for i := range res {
				if res[i].Type != "aws_autoscaling_group" {
					continue
				}
				found = true
				require.Equal(t, tc.confirmed, graph.RefsByIndex[i]["aws_subnet"]["vpc_zone_identifier"], "certain links")
				require.Equal(t, tc.inferred, graph.InferredRefsByIndex[i][ScopedTypeOutput]["vpc_zone_identifier"], "possible links")
				require.Equal(t, tc.open, graph.Incomplete.Refs["aws_autoscaling_group.vpc_zone_identifier"], "the reference is open")
			}
			require.True(t, found)
		})
	}
}

// An optional attribute of an object variable that the caller omits is null (or
// its declared default), not unknown, so merge with it is known: a spoke whose
// labels are omitted gets the module's spoke_labels.
func TestEvaluateModule_OptionalObjectAttributesAreNull(t *testing.T) {
	root := t.TempDir()
	writeModule(t, root, "net", map[string]string{"main.tf": `
variable "spoke_labels" {
  type    = map(string)
  default = {}
}
variable "spokes" {
  type = map(object({
    instances = set(object({
      virtual_machine = string
      ip_address      = string
    }))
    location                   = string
    site_to_site_data_transfer = optional(bool, false)
    labels                     = optional(map(string))
    group                      = optional(string, "default")
  }))
  default = {}
}
resource "aws_vpc" "x" {
  for_each   = var.spokes
  cidr_block = "10.0.0.0/16"
  tags       = merge(var.spoke_labels, each.value.labels)
  name       = each.value.group
}
`})
	dir := writeModule(t, root, "root", map[string]string{"main.tf": `
variable "region" {}
resource "aws_instance" "vm" {
  ami           = "ami-1"
  instance_type = "t3"
}
module "net" {
  source       = "../net"
  spoke_labels = { created = "x" }
  spokes = {
    "appliance-1" = {
      instances = [{ virtual_machine = aws_instance.vm.id, ip_address = aws_instance.vm.private_ip }]
      location  = var.region
    }
  }
}
`})
	res, _, _, err := New().EvaluateModule(t.Context(), dir, nil)
	require.NoError(t, err)
	vpc := findResource(t, res, "aws_vpc", `x["appliance-1"]`)
	require.True(t, vpc.Attributes["tags"].IsWhollyKnown(), "merge with an omitted optional map is known")
	require.Equal(t, cty.MapVal(map[string]cty.Value{"created": cty.StringVal("x")}), vpc.Attributes["tags"])
	require.Equal(t, cty.StringVal("default"), vpc.Attributes["name"], "an omitted optional with a default takes it")
}

func TestEvaluateModule_JSONDynamicBlocks(t *testing.T) {
	root := t.TempDir()
	dir := writeModule(t, root, "mod", map[string]string{
		"main.tf.json": `{
  "variable": {
    "rules": {},
    "cidrs": { "default": ["10.0.0.0/8"] }
  },
  "resource": {
    "aws_security_group": {
      "known": {
        "dynamic": {
          "ingress": {
            "for_each": "${var.cidrs}",
            "iterator": "c",
            "content": { "from_port": 443, "cidr_blocks": ["${c.value}"] }
          }
        }
      },
      "unknown": {
        "dynamic": {
          "ingress": {
            "for_each": "${var.rules}",
            "content": { "from_port": "${ingress.value.port}", "to_port": 443 }
          }
        }
      }
    }
  }
}`,
	})
	resources, _, _, err := New().EvaluateModule(t.Context(), dir, nil)
	require.NoError(t, err)

	known := findResource(t, resources, "aws_security_group", "known")
	knownScoped := ScopedAttributes(t.Context(), &known)
	require.Equal(t, []any{map[string]any{"from_port": int64(443), "cidr_blocks": []any{"10.0.0.0/8"}}},
		knownScoped.Attrs["ingress"])
	require.Nil(t, knownScoped.Unknowns["ingress"])

	unknown := findResource(t, resources, "aws_security_group", "unknown")
	unknownScoped := ScopedAttributes(t.Context(), &unknown)
	require.Equal(t, []any{map[string]any{"to_port": int64(443)}}, unknownScoped.Attrs["ingress"])
	require.Equal(t, []any{map[string]any{"from_port": true}}, unknownScoped.Unknowns["ingress"],
		"the attribute reading the iterator is unknown at [block, index, attr]")
	require.NotContains(t, unknownScoped.Attrs, "dynamic")
}

func TestEvaluateModule_JSONNullDefault(t *testing.T) {
	root := t.TempDir()
	dir := writeModule(t, root, "mod", map[string]string{
		"main.tf.json": `{
  "variable": {
    "acl": { "default": null }
  },
  "resource": {
    "aws_s3_bucket": {
      "this": {
        "acl": null
      }
    }
  }
}`,
	})

	resources, _, _, err := New().EvaluateModule(context.Background(), dir, nil)
	if err != nil {
		t.Fatalf("EvaluateModule: %v", err)
	}
	r := findResource(t, resources, "aws_s3_bucket", "this")
	v, ok := r.Attributes["acl"]
	if !ok {
		t.Fatal("attribute acl missing")
	}
	if !v.IsNull() {
		t.Fatalf("attribute acl = %#v, want null", v)
	}
}

func TestEvaluateModule_JSONChildModule(t *testing.T) {
	root := t.TempDir()
	writeModule(t, root, "child", map[string]string{
		"main.tf.json": `{
  "variable": { "name": { "type": "string" } },
  "resource": { "aws_s3_bucket": { "leaf": { "bucket": "${var.name}" } } }
}`,
	})
	rootDir := writeModule(t, root, "root", map[string]string{
		"main.tf.json": `{
  "module": { "child": { "source": "../child", "name": "from-json" } }
}`,
	})

	resources, _, _, err := New().EvaluateModule(context.Background(), rootDir, nil)
	if err != nil {
		t.Fatalf("EvaluateModule: %v", err)
	}
	r := findResource(t, resources, "aws_s3_bucket", "leaf")
	requireString(t, r.Attributes, "bucket", "from-json")
	if r.ModuleAddress != "module.child" {
		t.Fatalf("ModuleAddress = %q, want module.child", r.ModuleAddress)
	}
}

func TestEvaluateModule_TofuJSONShadowsTfJSON(t *testing.T) {
	root := t.TempDir()
	dir := writeModule(t, root, "mod", map[string]string{
		"main.tf.json":   `{"resource":{"aws_s3_bucket":{"shadowed":{"bucket":"from-tf"}}}}`,
		"main.tofu.json": `{"resource":{"aws_s3_bucket":{"live":{"bucket":"from-tofu"}}}}`,
	})

	resources, _, _, err := New().EvaluateModule(context.Background(), dir, nil)
	if err != nil {
		t.Fatalf("EvaluateModule: %v", err)
	}
	if len(resources) != 1 {
		t.Fatalf("got %d resources, want 1: %#v", len(resources), resources)
	}
	requireString(t, findResource(t, resources, "aws_s3_bucket", "live").Attributes, "bucket", "from-tofu")
}

func TestEvaluateModule_TofuShadowsTf(t *testing.T) {
	root := t.TempDir()
	dir := writeModule(t, root, "mod", map[string]string{
		"main.tf": `
resource "aws_s3_bucket" "shadowed" {
  bucket = "from-tf"
}
`,
		"main.tofu": `
resource "aws_s3_bucket" "live" {
  bucket = "from-tofu"
}
`,
		"other.tf": `
resource "aws_s3_bucket" "other" {
  bucket = "from-other"
}
`,
	})

	resources, _, _, err := New().EvaluateModule(context.Background(), dir, nil)
	if err != nil {
		t.Fatalf("EvaluateModule: %v", err)
	}
	if len(resources) != 2 {
		t.Fatalf("got %d resources, want 2 (shadowed twin dropped): %#v", len(resources), resources)
	}
	requireString(t, findResource(t, resources, "aws_s3_bucket", "live").Attributes, "bucket", "from-tofu")
	requireString(t, findResource(t, resources, "aws_s3_bucket", "other").Attributes, "bucket", "from-other")
	for _, r := range resources {
		if r.Name == "shadowed" {
			t.Fatal("main.tf resource must not be evaluated next to main.tofu")
		}
	}
}

func TestEvaluateModule_ExcludedTofuTwinKept(t *testing.T) {
	root := t.TempDir()
	dir := writeModule(t, root, "mod", map[string]string{
		"main.tf": `
resource "aws_s3_bucket" "tf" {
  bucket = "from-tf"
}
`,
		"main.tofu": `
resource "aws_s3_bucket" "tofu" {
  bucket = "from-tofu"
}
`,
	})

	e := New()
	e.SetMergeAllow(map[string]struct{}{
		filepath.ToSlash(filepath.Join(dir, "main.tf")): {},
	})
	resources, _, _, err := e.EvaluateModule(context.Background(), dir, nil)
	if err != nil {
		t.Fatalf("EvaluateModule: %v", err)
	}
	if len(resources) != 1 {
		t.Fatalf("got %d resources, want 1: %#v", len(resources), resources)
	}
	requireString(t, findResource(t, resources, "aws_s3_bucket", "tf").Attributes, "bucket", "from-tf")
}

func TestEvaluateModule_DefaultAppliedWhenInputOmitted(t *testing.T) {
	root := t.TempDir()
	dir := writeModule(t, root, "mod", map[string]string{
		"main.tf": `
variable "acl" {
  type    = string
  default = "private"
}

resource "aws_s3_bucket" "this" {
  acl = var.acl
}
`,
	})

	resources, _, _, err := New().EvaluateModule(context.Background(), dir, nil)
	if err != nil {
		t.Fatalf("EvaluateModule: %v", err)
	}

	r := findResource(t, resources, "aws_s3_bucket", "this")
	requireString(t, r.Attributes, "acl", "private")
}

func TestEvaluateModule_UnknownWhenNoInputNoDefault(t *testing.T) {
	root := t.TempDir()
	dir := writeModule(t, root, "mod", map[string]string{
		"main.tf": `
variable "acl" {
  type = string
}

resource "aws_s3_bucket" "this" {
  acl = var.acl
}
`,
	})

	resources, _, _, err := New().EvaluateModule(context.Background(), dir, nil)
	if err != nil {
		t.Fatalf("EvaluateModule: %v", err)
	}

	r := findResource(t, resources, "aws_s3_bucket", "this")
	requireUnknown(t, r.Attributes, "acl")
}

func TestEvaluateModule_WrappedInputsResolve(t *testing.T) {
	root := t.TempDir()
	dir := writeModule(t, root, "mod", map[string]string{
		"main.tf": `
variable "name" {
  type = string
}

variable "public" {
  type    = bool
  default = false
}

resource "aws_s3_bucket" "this" {
  bucket    = format("%s-bucket", var.name)
  upper_acl = upper(var.name)
  acl       = var.public ? "public-read" : "private"
}
`,
	})

	inputs := map[string]cty.Value{"name": cty.StringVal("data")}
	resources, _, _, err := New().EvaluateModule(context.Background(), dir, inputs)
	if err != nil {
		t.Fatalf("EvaluateModule: %v", err)
	}

	r := findResource(t, resources, "aws_s3_bucket", "this")
	requireString(t, r.Attributes, "bucket", "data-bucket")
	requireString(t, r.Attributes, "upper_acl", "DATA")
	requireString(t, r.Attributes, "acl", "private")
}

func TestEvaluateModule_ChainedLocalsReachFixedPoint(t *testing.T) {
	root := t.TempDir()
	dir := writeModule(t, root, "mod", map[string]string{
		"main.tf": `
variable "env" {
  type    = string
  default = "prod"
}

locals {
  prefix = "app-${var.env}"
  full   = "${local.prefix}-${local.suffix}"
  suffix = upper(var.env)
}

resource "aws_s3_bucket" "this" {
  bucket = local.full
}
`,
	})

	resources, _, _, err := New().EvaluateModule(context.Background(), dir, nil)
	if err != nil {
		t.Fatalf("EvaluateModule: %v", err)
	}

	r := findResource(t, resources, "aws_s3_bucket", "this")
	requireString(t, r.Attributes, "bucket", "app-prod-PROD")
}

func TestEvaluateModule_NestedLocalModules(t *testing.T) {
	root := t.TempDir()

	// B: leaf module using its input.
	writeModule(t, root, "b", map[string]string{
		"main.tf": `
variable "name" {
  type = string
}

resource "aws_s3_bucket" "leaf" {
  bucket = var.name
}
`,
	})

	// A: passes its input down to B.
	writeModule(t, root, "a", map[string]string{
		"main.tf": `
variable "name" {
  type = string
}

module "b" {
  source = "../b"
  name   = var.name
}
`,
	})

	// root: calls A with a concrete value.
	rootDir := writeModule(t, root, "root", map[string]string{
		"main.tf": `
module "a" {
  source = "../a"
  name   = "deep-value"
}
`,
	})

	resources, _, _, err := New().EvaluateModule(context.Background(), rootDir, nil)
	if err != nil {
		t.Fatalf("EvaluateModule: %v", err)
	}

	r := findResource(t, resources, "aws_s3_bucket", "leaf")
	requireString(t, r.Attributes, "bucket", "deep-value")
	if r.ModuleAddress != "module.a.module.b" {
		t.Fatalf("ModuleAddress = %q, want module.a.module.b", r.ModuleAddress)
	}
	if len(r.CallChain) != 2 {
		t.Fatalf("CallChain length = %d, want 2", len(r.CallChain))
	}
}

func TestEvaluateModule_OutputConsumedByCaller(t *testing.T) {
	root := t.TempDir()

	writeModule(t, root, "child", map[string]string{
		"main.tf": `
variable "name" {
  type = string
}

output "bucket_name" {
  value = "${var.name}-out"
}
`,
	})

	rootDir := writeModule(t, root, "root", map[string]string{
		"main.tf": `
module "child" {
  source = "../child"
  name   = "hello"
}

resource "aws_s3_bucket" "this" {
  bucket = module.child.bucket_name
}
`,
	})

	resources, _, _, err := New().EvaluateModule(context.Background(), rootDir, nil)
	if err != nil {
		t.Fatalf("EvaluateModule: %v", err)
	}

	r := findResource(t, resources, "aws_s3_bucket", "this")
	requireString(t, r.Attributes, "bucket", "hello-out")
}

func TestEvaluateModule_FilesystemContextValues(t *testing.T) {
	root := t.TempDir()
	writeModule(t, root, "child", map[string]string{
		"mod.txt": "module",
		"main.tf": `
resource "test_resource" "paths" {
  module_file = file("${path.module}/mod.txt")
  root_file   = file("${path.root}/root.txt")
  cwd         = path.cwd
  workspace   = terraform.workspace
}
`,
	})
	rootDir := writeModule(t, root, "root", map[string]string{
		"root.txt": "root",
		"main.tf": `
module "child" {
  source = "../child"
}
`,
	})

	resources, _, _, err := New().EvaluateModule(context.Background(), rootDir, nil)
	if err != nil {
		t.Fatalf("EvaluateModule: %v", err)
	}
	r := findResource(t, resources, "test_resource", "paths")
	requireString(t, r.Attributes, "module_file", "module")
	requireString(t, r.Attributes, "root_file", "root")
	requireString(t, r.Attributes, "cwd", filepath.ToSlash(rootDir))
	requireString(t, r.Attributes, "workspace", "default")
}

func TestEvaluateModule_TopLevelOutputsReturned(t *testing.T) {
	root := t.TempDir()
	dir := writeModule(t, root, "mod", map[string]string{
		"main.tf": `
variable "name" {
  type    = string
  default = "x"
}

output "name_out" {
  value = var.name
}
`,
	})

	_, outputs, _, err := New().EvaluateModule(context.Background(), dir, nil)
	if err != nil {
		t.Fatalf("EvaluateModule: %v", err)
	}

	v, ok := outputs["name_out"]
	if !ok {
		t.Fatalf("output name_out not returned")
	}
	if !v.IsKnown() || v.AsString() != "x" {
		t.Fatalf("output name_out = %#v, want \"x\"", v)
	}
}

func TestEvaluateModule_CycleTerminates(t *testing.T) {
	root := t.TempDir()

	// a -> b -> a (cycle). Each also declares a resource so we can confirm we
	// still materialize what we can before stopping.
	writeModule(t, root, "a", map[string]string{
		"main.tf": `
module "b" {
  source = "../b"
}

resource "aws_s3_bucket" "a_bucket" {
  bucket = "a"
}
`,
	})
	writeModule(t, root, "b", map[string]string{
		"main.tf": `
module "a" {
  source = "../a"
}

resource "aws_s3_bucket" "b_bucket" {
  bucket = "b"
}
`,
	})

	aDir := filepath.Join(root, "a")
	errCh := make(chan error, 1)
	go func() {
		_, _, _, err := New().EvaluateModule(context.Background(), aDir, nil)
		errCh <- err
	}()

	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("EvaluateModule: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("EvaluateModule did not terminate on a cyclic module graph")
	}
}

// cancellationCheckContext bounds failing cycle tests without limiting the
// evaluator: the real DiskFS still reads every path through the usual code.
type cancellationCheckContext struct {
	context.Context
	cancel    context.CancelFunc
	checks    atomic.Int64
	maxChecks int64
}

func (c *cancellationCheckContext) Err() error {
	limit := c.maxChecks
	if limit == 0 {
		limit = 128
	}
	if c.checks.Add(1) > limit {
		c.cancel()
	}
	return c.Context.Err()
}

func TestEvaluateModule_ModuleDirectoryCycles(t *testing.T) {
	for _, source := range []string{"./", "./self"} {
		t.Run(source, func(t *testing.T) {
			root := t.TempDir()
			dir := writeModule(t, root, "a", map[string]string{
				"main.tf": fmt.Sprintf(`module "self" {
  source = %q
  count = 2
}
resource "aws_s3_bucket" "a_bucket" {bucket = "a"}
`, source),
			})
			if source == "./self" {
				if err := os.Symlink(".", filepath.Join(dir, "self")); err != nil {
					t.Skipf("directory symlinks unavailable: %v", err)
				}
			}
			base, cancel := context.WithCancel(t.Context())
			defer cancel()
			ctx := &cancellationCheckContext{Context: base, cancel: cancel}
			evaluator := New()
			resources, _, visited, err := evaluator.EvaluateModule(ctx, dir, nil)
			require.NoError(t, err, "a physical cycle must stop before test cancellation")
			require.Len(t, resources, 1, "recursive instances must not duplicate the module resource")
			findResource(t, resources, "aws_s3_bucket", "a_bucket")
			require.Empty(t, visited, "the recursive child was not evaluated")
			require.Contains(t, evaluator.NotEvaluatedDirs(), filepath.Join(dir, source))
			require.Zero(t, evaluator.EvalCacheSize(), "a cycle-stopped subtree is not a complete cache entry")
		})
	}
	t.Run("injected filesystem owns directory identity", func(t *testing.T) {
		root := t.TempDir()
		if err := os.Symlink(".", filepath.Join(root, "self")); err != nil {
			t.Skipf("directory symlinks unavailable: %v", err)
		}
		fsys := vfs.NewMemFS(map[string][]byte{
			filepath.Join(root, "main.tf"): []byte(`resource "terraform_data" "root" {input=path.module}
module "self" {
 source="./self"
 count=2
}`),
			filepath.Join(root, "self", "main.tf"): []byte(`resource "terraform_data" "child" {input=path.module}`),
		})
		evaluator := NewWithFS(fsys)
		resources, _, visited, err := evaluator.EvaluateModule(t.Context(), root, nil)
		require.NoError(t, err)
		require.Len(t, resources, 3, "the two virtual directories are independent despite a host symlink")
		requireString(t, findResource(t, resources, "terraform_data", "child").Attributes, "input", filepath.ToSlash(filepath.Join(root, "self")))
		require.True(t, visited[filepath.Join(root, "self")])
		require.Empty(t, evaluator.NotEvaluatedDirs())
	})

}

func TestEvaluateModule_OverlaySynthesizedDirectory(t *testing.T) {
	root := t.TempDir()
	overlay, err := vfs.NewOverlay(vfs.DiskFS{}, map[string][]byte{
		filepath.Join(root, "virtual", "main.tf"):        []byte(`resource "terraform_data" "gen" { input = path.module }`),
		filepath.Join(root, "virtual", "sub", "main.tf"): []byte(`resource "terraform_data" "nested" { input = "n" }`),
	})
	require.NoError(t, err)

	t.Run("evaluated as a root", func(t *testing.T) {
		resources, _, _, err := NewWithFS(overlay).EvaluateModule(t.Context(), filepath.Join(root, "virtual"), nil)
		require.NoError(t, err)
		require.Len(t, resources, 1)
		findResource(t, resources, "terraform_data", "gen")
	})

	t.Run("called from a real module", func(t *testing.T) {
		require.NoError(t, os.WriteFile(filepath.Join(root, "main.tf"), []byte(`
module "v" { source = "./virtual" }
module "n" { source = "./virtual/sub" }
`), 0o600))
		resources, _, _, err := NewWithFS(overlay).EvaluateModule(t.Context(), root, nil)
		require.NoError(t, err)
		require.Len(t, resources, 2)
		findResource(t, resources, "terraform_data", "gen")
		findResource(t, resources, "terraform_data", "nested")
	})

	t.Run("physical symlink cycles are still detected", func(t *testing.T) {
		cyc := t.TempDir()
		if err := os.Symlink(".", filepath.Join(cyc, "self")); err != nil {
			t.Skipf("directory symlinks unavailable: %v", err)
		}
		require.NoError(t, os.WriteFile(filepath.Join(cyc, "main.tf"), []byte(`
resource "terraform_data" "root" { input = "r" }
module "self" {
  source = "./self"
  count  = 2
}
`), 0o600))
		over, err := vfs.NewOverlay(vfs.DiskFS{}, map[string][]byte{
			filepath.Join(cyc, "extra.tf"): []byte(`resource "terraform_data" "extra" { input = "e" }`),
		})
		require.NoError(t, err)
		e := NewWithFS(over)
		resources, _, _, err := e.EvaluateModule(t.Context(), cyc, nil)
		require.NoError(t, err)
		require.Len(t, resources, 2, "the root's resources, once")
		require.Contains(t, e.NotEvaluatedDirs(), filepath.Join(cyc, "self"))
	})
}

func TestEvaluateModule_UnresolvedReferenceIsUnknown(t *testing.T) {
	root := t.TempDir()
	dir := writeModule(t, root, "mod", map[string]string{
		"main.tf": `
data "aws_caller_identity" "current" {}

resource "aws_s3_bucket" "this" {
  bucket    = data.aws_caller_identity.current.account_id
  other_ref = aws_kms_key.example.arn
  literal   = "ok"
}
`,
	})

	resources, _, _, err := New().EvaluateModule(context.Background(), dir, nil)
	if err != nil {
		t.Fatalf("EvaluateModule: %v", err)
	}

	r := findResource(t, resources, "aws_s3_bucket", "this")
	requireUnknown(t, r.Attributes, "bucket")
	requireUnknown(t, r.Attributes, "other_ref")
	requireString(t, r.Attributes, "literal", "ok")
}

func TestEvaluateModule_RemoteModuleSkipped(t *testing.T) {
	root := t.TempDir()
	dir := writeModule(t, root, "root", map[string]string{
		"main.tf": `
module "remote" {
  source = "terraform-aws-modules/s3-bucket/aws"
  bucket = "remote-bucket"
}

resource "aws_s3_bucket" "local" {
  bucket = "local-bucket"
}
`,
	})

	resources, _, _, err := New().EvaluateModule(context.Background(), dir, nil)
	if err != nil {
		t.Fatalf("EvaluateModule: %v", err)
	}

	// The remote module is skipped; only the root resource is materialized.
	findResource(t, resources, "aws_s3_bucket", "local")
	for _, r := range resources {
		if r.ModuleAddress != "" {
			t.Fatalf("unexpected resource from remote module: %+v", r)
		}
	}
}

func TestEvaluateModule_ConfinesRemotePackageTraversal(t *testing.T) {
	base := t.TempDir()
	root := writeModule(t, base, "root", map[string]string{
		"main.tf": `
module "remote" {
  source = "example.com/acme/module/aws"
}
`,
	})
	packageRoot := filepath.Join(base, "package")
	selected := writeModule(t, packageRoot, "modules/selected", map[string]string{
		"main.tf": `
resource "test_resource" "selected" {}
module "shared" {
  source = "../shared"
}
module "escape" {
  source = "../../../outside"
}
`,
	})
	writeModule(t, packageRoot, "modules/shared", map[string]string{
		"main.tf": `resource "test_resource" "shared" {}`,
	})
	outside := writeModule(t, base, "outside", map[string]string{
		"main.tf": `resource "test_resource" "outside" {}`,
	})
	if err := os.Symlink(filepath.Join(outside, "main.tf"), filepath.Join(selected, "linked.tf")); err != nil {
		t.Fatal(err)
	}

	evaluator := New()
	evaluator.SetRemoteResolver(func(_, _, _, _ string) (string, string, bool) {
		return selected, packageRoot, true
	})
	resources, _, _, err := evaluator.EvaluateModule(t.Context(), root, nil)
	if err != nil {
		t.Fatalf("EvaluateModule: %v", err)
	}

	findResource(t, resources, "test_resource", "selected")
	findResource(t, resources, "test_resource", "shared")
	for _, resource := range resources {
		if resource.Name == "outside" {
			t.Fatalf("resource outside acquired package was evaluated: %+v", resource)
		}
	}
}

func TestEvaluateModule_RepeatedBlocksGroupedIntoTuple(t *testing.T) {
	root := t.TempDir()
	dir := writeModule(t, root, "mod", map[string]string{
		"main.tf": `
resource "aws_security_group" "this" {
  ingress {
    from_port = 80
  }
  ingress {
    from_port = 443
  }
}
`,
	})

	resources, _, _, err := New().EvaluateModule(context.Background(), dir, nil)
	if err != nil {
		t.Fatalf("EvaluateModule: %v", err)
	}

	r := findResource(t, resources, "aws_security_group", "this")
	ingress, ok := r.Attributes["ingress"]
	if !ok {
		t.Fatalf("ingress block group missing")
	}
	if !ingress.Type().IsTupleType() {
		t.Fatalf("ingress = %s, want tuple", ingress.Type().FriendlyName())
	}
	if got := ingress.LengthInt(); got != 2 {
		t.Fatalf("ingress tuple length = %d, want 2", got)
	}
}

func TestEvaluateModule_SiblingModuleOutputInInput(t *testing.T) {
	root := t.TempDir()

	writeModule(t, root, "naming", map[string]string{
		"main.tf": `
variable "env" { type = string }

output "suffix" {
  value = "-${var.env}"
}
`,
	})

	writeModule(t, root, "bucket", map[string]string{
		"main.tf": `
variable "suffix" { type = string }

resource "aws_s3_bucket" "this" {
  bucket = "logs${var.suffix}"
}
`,
	})

	rootDir := writeModule(t, root, "root", map[string]string{
		"main.tf": `
module "naming" {
  source = "../naming"
  env    = "prod"
}

module "bucket" {
  source = "../bucket"
  suffix = module.naming.suffix
}
`,
	})

	resources, _, _, err := New().EvaluateModule(context.Background(), rootDir, nil)
	if err != nil {
		t.Fatalf("EvaluateModule: %v", err)
	}

	r := findResource(t, resources, "aws_s3_bucket", "this")
	requireString(t, r.Attributes, "bucket", "logs-prod")
}

func TestEvaluateModule_CountExpansion(t *testing.T) {
	root := t.TempDir()
	dir := writeModule(t, root, "mod", map[string]string{
		"main.tf": `
resource "aws_s3_bucket" "this" {
  count  = 3
  bucket = "logs-${count.index}"
}
`,
	})

	resources, _, _, err := New().EvaluateModule(context.Background(), dir, nil)
	if err != nil {
		t.Fatalf("EvaluateModule: %v", err)
	}

	var got []ResolvedResource
	for _, r := range resources {
		if r.Type == "aws_s3_bucket" {
			got = append(got, r)
		}
	}
	if len(got) != 3 {
		t.Fatalf("got %d aws_s3_bucket instances, want 3", len(got))
	}
	names := make(map[string]bool)
	for _, r := range got {
		v := r.Attributes["bucket"]
		if v.IsKnown() && v.Type() == cty.String {
			names[v.AsString()] = true
		}
	}
	for _, want := range []string{"logs-0", "logs-1", "logs-2"} {
		if !names[want] {
			t.Fatalf("bucket %q not found in expanded instances; got %v", want, names)
		}
	}
}

func TestEvaluateModule_EmptyResourceExpansion(t *testing.T) {
	for _, meta := range []string{"count = 0", "count = module.empty.count", "for_each = module.empty.keys"} {
		t.Run(meta, func(t *testing.T) {
			root := t.TempDir()
			writeModule(t, root, "empty", map[string]string{"main.tf": `output "count" { value = 0 }
output "keys" { value = {} }`})
			source := fmt.Sprintf(`
module "empty" { source = "../empty" }
resource "aws_s3_bucket" "this" {
 %s
 bucket = "never"
}
output "size" { value = length(aws_s3_bucket.this) }
`, meta)
			dir := writeModule(t, root, "stack", map[string]string{"main.tf": source})
			rs, outputs, _, err := New().EvaluateModule(context.Background(), dir, nil)
			require.NoError(t, err)
			require.Empty(t, rs)
			require.True(t, outputs["size"].RawEquals(cty.NumberIntVal(0)))
		})
	}
}

func TestEvaluateModule_ForEachExpansion(t *testing.T) {
	root := t.TempDir()
	dir := writeModule(t, root, "mod", map[string]string{
		"main.tf": `
resource "aws_s3_bucket" "this" {
  for_each = { prod = "prod-bucket", staging = "staging-bucket" }
  bucket   = each.value
}
`,
	})

	resources, _, _, err := New().EvaluateModule(context.Background(), dir, nil)
	if err != nil {
		t.Fatalf("EvaluateModule: %v", err)
	}

	var got []ResolvedResource
	for _, r := range resources {
		if r.Type == "aws_s3_bucket" {
			got = append(got, r)
		}
	}
	if len(got) != 2 {
		t.Fatalf("got %d aws_s3_bucket instances, want 2", len(got))
	}
	buckets := make(map[string]bool)
	for _, r := range got {
		if v := r.Attributes["bucket"]; v.IsKnown() && v.Type() == cty.String {
			buckets[v.AsString()] = true
		}
	}
	for _, want := range []string{"prod-bucket", "staging-bucket"} {
		if !buckets[want] {
			t.Fatalf("bucket %q not found; got %v", want, buckets)
		}
	}
}

func TestEvaluateModule_ForEachEmptySkipped(t *testing.T) {
	root := t.TempDir()
	dir := writeModule(t, root, "mod", map[string]string{
		"main.tf": `
resource "aws_s3_bucket" "this" {
  for_each = {}
  bucket   = each.key
}
`,
	})

	resources, _, _, err := New().EvaluateModule(context.Background(), dir, nil)
	if err != nil {
		t.Fatalf("EvaluateModule: %v", err)
	}
	for _, r := range resources {
		if r.Type == "aws_s3_bucket" {
			t.Fatal("for_each={} resource should not be materialized")
		}
	}
}

func TestEvaluateModule_CountInChildModuleExpanded(t *testing.T) {
	root := t.TempDir()

	writeModule(t, root, "bucket_mod", map[string]string{
		"main.tf": `
variable "prefix" { type = string }

resource "aws_s3_bucket" "this" {
  count  = 2
  bucket = "${var.prefix}-${count.index}"
}
`,
	})

	rootDir := writeModule(t, root, "root", map[string]string{
		"main.tf": `
module "buckets" {
  source = "../bucket_mod"
  prefix = "logs"
}
`,
	})

	resources, _, _, err := New().EvaluateModule(context.Background(), rootDir, nil)
	if err != nil {
		t.Fatalf("EvaluateModule: %v", err)
	}

	var childBuckets []ResolvedResource
	for _, r := range resources {
		if r.Type == "aws_s3_bucket" && r.ModuleAddress != "" {
			childBuckets = append(childBuckets, r)
		}
	}
	if len(childBuckets) != 2 {
		t.Fatalf("got %d child aws_s3_bucket instances, want 2", len(childBuckets))
	}
	names := make(map[string]bool)
	for _, r := range childBuckets {
		if v := r.Attributes["bucket"]; v.IsKnown() && v.Type() == cty.String {
			names[v.AsString()] = true
		}
	}
	for _, want := range []string{"logs-0", "logs-1"} {
		if !names[want] {
			t.Fatalf("bucket %q not found in child module instances; got %v", want, names)
		}
	}
}

func TestEvaluateModule_CrossResourceRef(t *testing.T) {
	root := t.TempDir()
	dir := writeModule(t, root, "mod", map[string]string{
		"main.tf": `
resource "aws_kms_key" "key" {
  description = "my-key"
}

resource "aws_s3_bucket" "bucket" {
  kms_description = aws_kms_key.key.description
}
`,
	})

	resources, _, _, err := New().EvaluateModule(context.Background(), dir, nil)
	if err != nil {
		t.Fatalf("EvaluateModule: %v", err)
	}

	r := findResource(t, resources, "aws_s3_bucket", "bucket")
	requireString(t, r.Attributes, "kms_description", "my-key")
}

func TestEvaluateModule_CrossResourceRefViaLocal(t *testing.T) {
	root := t.TempDir()
	dir := writeModule(t, root, "mod", map[string]string{
		"main.tf": `
resource "aws_kms_key" "key" {
  description = "via-local"
}

locals {
  kms_desc = aws_kms_key.key.description
}

resource "aws_s3_bucket" "bucket" {
  label = local.kms_desc
}
`,
	})

	resources, _, _, err := New().EvaluateModule(context.Background(), dir, nil)
	if err != nil {
		t.Fatalf("EvaluateModule: %v", err)
	}

	r := findResource(t, resources, "aws_s3_bucket", "bucket")
	requireString(t, r.Attributes, "label", "via-local")
}

func TestEvaluateModule_CrossResourceRefCountExpanded(t *testing.T) {
	// A for_each resource that references a count-expanded sibling by index should
	// resolve the attribute from the correct instance.
	root := t.TempDir()
	dir := writeModule(t, root, "mod", map[string]string{
		"main.tf": `
resource "aws_kms_key" "k" {
  count       = 2
  description = "key-${count.index}"
}

resource "aws_s3_bucket" "b" {
  kms_desc = aws_kms_key.k[0].description
}
`,
	})

	resources, _, _, err := New().EvaluateModule(context.Background(), dir, nil)
	if err != nil {
		t.Fatalf("EvaluateModule: %v", err)
	}

	r := findResource(t, resources, "aws_s3_bucket", "b")
	requireString(t, r.Attributes, "kms_desc", "key-0")
}

func TestEvaluateModule_CrossResourceRefForEachExpanded(t *testing.T) {
	// A plain resource that references a for_each-expanded sibling by key should
	// resolve the attribute from the correct instance.
	root := t.TempDir()
	dir := writeModule(t, root, "mod", map[string]string{
		"main.tf": `
resource "aws_iam_role" "r" {
  for_each = { dev = "arn:dev", prod = "arn:prod" }
  arn      = each.value
}

resource "aws_s3_bucket" "b" {
  role_arn = aws_iam_role.r["dev"].arn
}
`,
	})

	resources, _, _, err := New().EvaluateModule(context.Background(), dir, nil)
	if err != nil {
		t.Fatalf("EvaluateModule: %v", err)
	}

	r := findResource(t, resources, "aws_s3_bucket", "b")
	requireString(t, r.Attributes, "role_arn", "arn:dev")
}

func TestEvaluateModule_BindsUndeclaredTfvarsInputs(t *testing.T) {
	dir := writeModule(t, t.TempDir(), "root", map[string]string{
		"main.tf":          `resource "aws_instance" "x" { user_data = var.undeclared_val }`,
		"terraform.tfvars": `undeclared_val = "from-tfvars"`,
	})
	e := New()
	resources, _, _, err := e.EvaluateModule(t.Context(), dir, e.LoadRootVarsWithContext(t.Context(), dir))
	require.NoError(t, err)
	r := findResource(t, resources, "aws_instance", "x")
	requireString(t, r.Attributes, "user_data", "from-tfvars")

	// Child modules must NOT invent undeclared variables from caller arguments.
	parent := t.TempDir()
	writeModule(t, parent, "child", map[string]string{
		"main.tf": `resource "aws_s3_bucket" "b" { count = try(var.undeclared_flag, false) ? 1 : 0 }`,
	})
	caller := writeModule(t, parent, "root", map[string]string{
		"main.tf": `module "c" { source = "../child"; undeclared_flag = true }`,
	})
	childRes, _, _, err := New().EvaluateModule(t.Context(), caller, nil)
	require.NoError(t, err)
	require.Empty(t, childRes, "undeclared caller arguments must not become child variables")
}

func TestCanonicalInputsKey_NullTypeDistinct(t *testing.T) {
	// cty.NullVal(cty.String) and cty.NullVal(cty.Number) must produce different
	// cache keys; before the fix both encoded to "x=null\n".
	k1 := canonicalInputsKey(map[string]cty.Value{"x": cty.NullVal(cty.String)})
	k2 := canonicalInputsKey(map[string]cty.Value{"x": cty.NullVal(cty.Number)})
	if k1 == k2 {
		t.Errorf("null(string) and null(number) produced the same cache key: %+v", k1)
	}
}

func TestEvaluateLocalModuleBlocksIgnoresNullOutputs(t *testing.T) {
	evalCtx := &hcl.EvalContext{Variables: map[string]cty.Value{
		"module": cty.NullVal(cty.EmptyObject),
	}}
	defer func() {
		if recovered := recover(); recovered != nil {
			t.Fatalf("evaluateLocalModuleBlocks panicked: %v", recovered)
		}
	}()

	_, outputs := New().evaluateLocalModuleBlocks(
		context.Background(), nil, nil, evalCtx, nil, nil, "", "", "", "", nil, nil, nil,
	)
	if len(outputs) != 0 {
		t.Fatalf("outputs = %#v, want empty", outputs)
	}
}

func TestEvaluateModule_OverrideFileSetsModuleInput(t *testing.T) {
	// A root module.tf call has no input, an override.tf sets one on the same
	// module name. Evaluation must apply the override the same way module
	// discovery does, regardless of how override.tf sorts against main.tf.
	root := t.TempDir()

	writeModule(t, root, "child", map[string]string{
		"main.tf": `
variable "x" { default = "base" }
resource "aws_s3_bucket" "r" { bucket = var.x }
`,
	})

	dir := writeModule(t, root, "root", map[string]string{
		"main.tf": `
module "child" {
  source = "../child"
}
`,
		"override.tf": `
module "child" {
  x = "from-override"
}
`,
	})

	resources, _, _, err := New().EvaluateModule(context.Background(), dir, nil)
	if err != nil {
		t.Fatalf("EvaluateModule: %v", err)
	}
	r := findResource(t, resources, "aws_s3_bucket", "r")
	requireString(t, r.Attributes, "bucket", "from-override")
}

func TestEvaluateModule_OverrideFileWinsRegardlessOfFileName(t *testing.T) {
	// override.tf sorts before zz_main.tf lexically, but Terraform always
	// applies override files last. A plain filename sort would let zz_main.tf
	// clobber the override's local value instead of the other way round.
	root := t.TempDir()

	dir := writeModule(t, root, "root", map[string]string{
		"zz_main.tf": `
locals { greeting = "base" }
resource "aws_s3_bucket" "r" { bucket = local.greeting }
`,
		"override.tf": `
locals { greeting = "from-override" }
`,
	})

	resources, _, _, err := New().EvaluateModule(context.Background(), dir, nil)
	if err != nil {
		t.Fatalf("EvaluateModule: %v", err)
	}
	r := findResource(t, resources, "aws_s3_bucket", "r")
	requireString(t, r.Attributes, "bucket", "from-override")
}

func TestEvaluateModule_LaterSiblingForwardDepNotDropped(t *testing.T) {
	// Module B reads C even though C is declared later; A has no outputs.
	// Declaration order must not drop a dependency's output.
	root := t.TempDir()

	writeModule(t, root, "a", map[string]string{
		"main.tf": `resource "r" "a" { value = "a-only" }`,
	})
	writeModule(t, root, "b", map[string]string{
		"main.tf": `
variable "x" {}
resource "aws_s3_bucket" "r" { bucket = var.x }
`,
	})
	writeModule(t, root, "c", map[string]string{
		"main.tf": `output "val" { value = "concrete" }`,
	})

	dir := writeModule(t, root, "root", map[string]string{
		"main.tf": `
module "a" {
  source = "../a"
}
module "b" {
  source = "../b"
  x      = module.c.val
}
module "c" {
  source = "../c"
}
`,
	})

	resources, _, _, err := New().EvaluateModule(context.Background(), dir, nil)
	if err != nil {
		t.Fatalf("EvaluateModule: %v", err)
	}
	r := findResource(t, resources, "aws_s3_bucket", "r")
	requireString(t, r.Attributes, "bucket", "concrete")
}

func TestEvaluateModule_SiblingModuleForwardDependency(t *testing.T) {
	// Module A inputs reference module C's output (forward dependency).
	// Module B inputs reference module A's output.
	// C reads A's independent constant output. A whole-call graph would
	// incorrectly classify this valid configuration as a cycle.
	root := t.TempDir()

	writeModule(t, root, "a", map[string]string{
		"main.tf": `
variable "x" {}
output "val" { value = var.x }
output "constant" { value = "concrete" }
`,
	})
	writeModule(t, root, "b", map[string]string{
		"main.tf": `
variable "y" {}
resource "aws_s3_bucket" "r" { bucket = var.y }
`,
	})
	writeModule(t, root, "c", map[string]string{
		"main.tf": `
variable "x" {}
output "val" { value = var.x }
`,
	})

	dir := writeModule(t, root, "root", map[string]string{
		"main.tf": `
module "a" {
  source = "../a"
  x      = module.c.val
}
module "b" {
  source = "../b"
  y      = module.a.val
}
module "c" {
  source = "../c"
  x = module.a.constant
}
`,
	})

	resources, _, _, err := New().EvaluateModule(context.Background(), dir, nil)
	if err != nil {
		t.Fatalf("EvaluateModule: %v", err)
	}
	r := findResource(t, resources, "aws_s3_bucket", "r")
	requireString(t, r.Attributes, "bucket", "concrete")
}

func TestEvaluateModule_ModuleInputReferenceSiblingResource(t *testing.T) {
	// module "child" { acl = aws_kms_key.key.description } — the module input
	// references a sibling resource. Without the early pre-injection pass the input
	// would evaluate to unknown and the child module's resource would never see it.
	root := t.TempDir()

	writeModule(t, root, "child", map[string]string{
		"main.tf": `
variable "acl" { type = string }

resource "aws_s3_bucket_acl" "a" {
  acl = var.acl
}
`,
	})

	dir := writeModule(t, root, "root", map[string]string{
		"main.tf": `
resource "aws_kms_key" "key" {
  description = "sibling-value"
}

module "child" {
  source = "../child"
  acl    = aws_kms_key.key.description
}
`,
	})

	resources, _, _, err := New().EvaluateModule(context.Background(), dir, nil)
	if err != nil {
		t.Fatalf("EvaluateModule: %v", err)
	}

	r := findResource(t, resources, "aws_s3_bucket_acl", "a")
	requireString(t, r.Attributes, "acl", "sibling-value")
}

func TestEvaluateModule_MemoizationOfDependentCalls(t *testing.T) {
	// Each call is memoized against its final inputs even when those inputs
	// depend on another call of the same child module.
	root := t.TempDir()

	writeModule(t, root, "shared", map[string]string{
		"main.tf": `
variable "tag" { type = string }

output "label" { value = "tag-${var.tag}" }

resource "aws_s3_bucket" "b" {
  bucket = "shared-${var.tag}"
}
`,
	})

	rootDir := writeModule(t, root, "root", map[string]string{
		"main.tf": `
module "a" {
  source = "../shared"
  tag    = "alpha"
}

module "b" {
  source = "../shared"
  tag    = module.a.label
}
`,
	})

	ev := New()
	resources, _, _, err := ev.EvaluateModule(context.Background(), rootDir, nil)
	if err != nil {
		t.Fatalf("EvaluateModule: %v", err)
	}

	// Two module instances → two aws_s3_bucket resources with known values.
	var buckets []string
	for _, r := range resources {
		if r.Type == "aws_s3_bucket" {
			if v := r.Attributes["bucket"]; v.IsKnown() && v.Type() == cty.String {
				buckets = append(buckets, v.AsString())
			}
		}
	}
	if len(buckets) != 2 {
		t.Fatalf("got %d aws_s3_bucket resources, want 2: %v", len(buckets), buckets)
	}

	// Two distinct child inputs plus the root produce three cached evaluations;
	// speculative calls with unresolved inputs must not create extra entries.
	if got := len(ev.cache); got != 3 {
		t.Fatalf("cache size = %d, want 3 (2 child instances + root)", got)
	}
}

func TestEvaluateModule_MemoizationAcrossRoots(t *testing.T) {
	// Two root modules calling the same child with the same inputs share a cache
	// entry; two roots with different inputs get independent correct results.
	root := t.TempDir()

	writeModule(t, root, "child", map[string]string{
		"main.tf": `
variable "name" { type = string }

resource "aws_s3_bucket" "b" {
  bucket = var.name
}
`,
	})

	rootA := writeModule(t, root, "rootA", map[string]string{
		"main.tf": `
module "m" {
  source = "../child"
  name   = "bucket-a"
}
`,
	})

	rootB := writeModule(t, root, "rootB", map[string]string{
		"main.tf": `
module "m" {
  source = "../child"
  name   = "bucket-b"
}
`,
	})

	ev := New()

	resA, _, _, err := ev.EvaluateModule(context.Background(), rootA, nil)
	if err != nil {
		t.Fatalf("rootA: %v", err)
	}
	resB, _, _, err := ev.EvaluateModule(context.Background(), rootB, nil)
	if err != nil {
		t.Fatalf("rootB: %v", err)
	}

	findBucket := func(resources []ResolvedResource) string {
		t.Helper()
		for _, r := range resources {
			if r.Type == "aws_s3_bucket" {
				if v := r.Attributes["bucket"]; v.IsKnown() && v.Type() == cty.String {
					return v.AsString()
				}
			}
		}
		t.Fatal("aws_s3_bucket not found")
		return ""
	}

	if got := findBucket(resA); got != "bucket-a" {
		t.Fatalf("rootA bucket = %q, want bucket-a", got)
	}
	if got := findBucket(resB); got != "bucket-b" {
		t.Fatalf("rootB bucket = %q, want bucket-b", got)
	}

	// Two roots with different inputs → 2 child entries (no cross-root collision)
	// plus 2 root entries = 4 cache entries total.
	if got := len(ev.cache); got != 4 {
		t.Fatalf("cache size = %d, want 4 (2 child + 2 root entries)", got)
	}
}

// Nested blocks have to reach a rule in the same shape a parsed Terraform file
// gives them, or a rule written for one will silently skip the other. The
// parser writes a block that appears once as an object and only a repeated one
// as a list, which is why `resource.ingress.cidr_blocks` is how rules are
// written.
func TestEvaluateModule_NestedBlockShapeMatchesParser(t *testing.T) {
	root := t.TempDir()
	dir := writeModule(t, root, "mod", map[string]string{
		"main.tf": `
resource "aws_s3_bucket" "single" {
  versioning {
    enabled = true
  }
}

resource "aws_security_group" "repeated" {
  ingress {
    from_port = 22
  }

  ingress {
    from_port = 443
  }
}

resource "google_sql_database_instance" "dynamic" {
  dynamic "ip_configuration" {
    for_each = ["private"]
    content {
      private_network = var.private_network
    }
  }

  dynamic "ip_configuration" {
    for_each = ["psc"]
    content {
      ipv4_enabled = false
    }
  }

  dynamic "backup_configuration" {
    for_each = ["enabled"]
    content {
      enabled = true
    }
  }
}
`,
	})

	resources, _, _, err := New().EvaluateModule(context.Background(), dir, nil)
	if err != nil {
		t.Fatalf("EvaluateModule: %v", err)
	}

	versioning := findResource(t, resources, "aws_s3_bucket", "single").Attributes["versioning"]
	if !versioning.Type().IsObjectType() {
		t.Fatalf("versioning = %s, want an object for a block written once",
			versioning.Type().FriendlyName())
	}
	if enabled := versioning.GetAttr("enabled"); !enabled.True() {
		t.Fatalf("versioning.enabled = %#v, want true", enabled)
	}

	ingress := findResource(t, resources, "aws_security_group", "repeated").Attributes["ingress"]
	if !ingress.Type().IsTupleType() || ingress.LengthInt() != 2 {
		t.Fatalf("ingress = %s (len %d), want a 2-tuple for a repeated block",
			ingress.Type().FriendlyName(), ingress.LengthInt())
	}

	dynamicResource := findResource(t, resources, "google_sql_database_instance", "dynamic")
	if _, ok := dynamicResource.Attributes["dynamic"]; ok {
		t.Fatal("dynamic blocks must be expanded into the blocks they generate")
	}
	ipConfiguration := dynamicResource.Attributes["ip_configuration"]
	if !ipConfiguration.Type().IsTupleType() || ipConfiguration.LengthInt() != 2 {
		t.Fatalf("ip_configuration = %s (len %d), want a 2-tuple",
			ipConfiguration.Type().FriendlyName(), ipConfiguration.LengthInt())
	}
	backup := dynamicResource.Attributes["backup_configuration"]
	if !backup.Type().IsObjectType() || !backup.GetAttr("enabled").True() {
		t.Fatalf("backup_configuration = %#v, want an object with enabled = true", backup)
	}

	doc := AttributesToDocument(&dynamicResource)
	ipConfigurationDoc := doc["ip_configuration"].([]interface{})
	first := ipConfigurationDoc[0].(map[string]interface{})
	if got := first["private_network"]; got != "${var.private_network}" {
		t.Fatalf("private_network = %#v, want source reference", got)
	}
	if got := ipConfigurationDoc[1].(map[string]interface{})["ipv4_enabled"]; got != false {
		t.Fatalf("ipv4_enabled = %#v, want false", got)
	}
}

func TestEvaluateModule_DynamicBlocks(t *testing.T) {
	root := t.TempDir()
	dir := writeModule(t, root, "mod", map[string]string{
		"main.tf": `
variable "rules" {
  default = {
    ssh   = { port = 22, cidr = "0.0.0.0/0" }
    https = { port = 443, cidr = "10.0.0.0/8" }
  }
}
variable "unknown_rules" {}

resource "aws_security_group" "sg" {
  ingress {
    from_port = 80
  }
  dynamic "ingress" {
    for_each = var.rules
    iterator = rule
    content {
      description = rule.key
      from_port   = rule.value.port
      cidr_blocks = [rule.value.cidr]
    }
  }
}

resource "aws_s3_bucket" "nested" {
  dynamic "lifecycle_rule" {
    for_each = ["logs"]
    content {
      prefix = lifecycle_rule.value
      dynamic "transition" {
        for_each = [30, 60]
        content {
          days   = transition.value
          prefix = lifecycle_rule.value
        }
      }
    }
  }
  dynamic "logging" {
    for_each = []
    content {
      target_bucket = "never"
    }
  }
}

resource "aws_security_group" "unknown" {
  dynamic "ingress" {
    for_each = var.unknown_rules
    content {
      from_port = ingress.value.port
      to_port   = 443
    }
  }
}
`,
	})

	resources, _, _, err := New().EvaluateModule(context.Background(), dir, nil)
	if err != nil {
		t.Fatalf("EvaluateModule: %v", err)
	}

	ingress := findResource(t, resources, "aws_security_group", "sg").Attributes["ingress"]
	if !ingress.Type().IsTupleType() || ingress.LengthInt() != 3 {
		t.Fatalf("ingress = %#v, want the static block and two generated ones", ingress)
	}
	elems := ingress.AsValueSlice()
	if got := elems[0].GetAttr("from_port"); !got.RawEquals(cty.NumberIntVal(80)) {
		t.Fatalf("static ingress from_port = %#v, want 80 first", got)
	}
	https := elems[1]
	if got := https.GetAttr("description"); !got.RawEquals(cty.StringVal("https")) {
		t.Fatalf("generated ingress description = %#v, want https (sorted key order)", got)
	}
	if got := https.GetAttr("cidr_blocks"); !got.RawEquals(cty.TupleVal([]cty.Value{cty.StringVal("10.0.0.0/8")})) {
		t.Fatalf("generated ingress cidr_blocks = %#v", got)
	}

	nested := findResource(t, resources, "aws_s3_bucket", "nested")
	if _, ok := nested.Attributes["logging"]; ok {
		t.Fatal("a dynamic block over an empty collection must generate nothing")
	}
	rule := nested.Attributes["lifecycle_rule"]
	if got := rule.GetAttr("prefix"); !got.RawEquals(cty.StringVal("logs")) {
		t.Fatalf("lifecycle_rule.prefix = %#v, want logs", got)
	}
	transitions := rule.GetAttr("transition")
	if !transitions.Type().IsTupleType() || transitions.LengthInt() != 2 {
		t.Fatalf("transition = %#v, want two generated blocks", transitions)
	}
	second := transitions.AsValueSlice()[1]
	if !second.GetAttr("days").RawEquals(cty.NumberIntVal(60)) ||
		!second.GetAttr("prefix").RawEquals(cty.StringVal("logs")) {
		t.Fatalf("transition[1] = %#v, want days 60 reading the outer iterator", second)
	}

	unknown := findResource(t, resources, "aws_security_group", "unknown")
	if _, ok := unknown.Attributes["ingress"]; ok {
		t.Fatal("a dynamic block over an unknown collection may generate nothing and must be kept as written")
	}
	content := unknown.Attributes["dynamic"].GetAttr("ingress").GetAttr("content")
	if got := content.GetAttr("to_port"); !got.RawEquals(cty.NumberIntVal(443)) {
		t.Fatalf("dynamic.ingress.content.to_port = %#v, want 443", got)
	}
	doc := AttributesToDocument(&unknown)
	rawContent := doc["dynamic"].(map[string]interface{})["ingress"].(map[string]interface{})["content"]
	if got := rawContent.(map[string]interface{})["from_port"]; got != "${ingress.value.port}" {
		t.Fatalf("dynamic.ingress.content.from_port = %#v, want its source reference", got)
	}
}

// A static block next to a dynamic block of the same type that generates none
// still maps back to its own source.
func TestAttributesToDocument_StaticBlockBesideEmptyDynamic(t *testing.T) {
	root := t.TempDir()
	dir := writeModule(t, root, "mod", map[string]string{
		"main.tf": `
resource "aws_security_group" "sg" {
  ingress {
    cidr_blocks = [aws_vpc.main.cidr_block]
  }
  dynamic "ingress" {
    for_each = []
    content {
      cidr_blocks = ["0.0.0.0/0"]
    }
  }
}
`,
	})
	resources, _, _, err := New().EvaluateModule(context.Background(), dir, nil)
	if err != nil {
		t.Fatalf("EvaluateModule: %v", err)
	}
	sg := findResource(t, resources, "aws_security_group", "sg")
	doc := AttributesToDocument(&sg)
	ingress, ok := doc["ingress"].(map[string]interface{})
	if !ok {
		t.Fatalf("ingress = %#v, want the static block alone", doc["ingress"])
	}
	cidrs := ingress["cidr_blocks"].([]interface{})
	if len(cidrs) != 1 || cidrs[0] != "${aws_vpc.main.cidr_block}" {
		t.Fatalf("cidr_blocks = %#v, want the static block's source reference", cidrs)
	}
}

// A static block followed by a dynamic block of the same type that generates
// several elements maps every element back to its own source.
func TestAttributesToDocument_StaticBlockBesideExpandedDynamic(t *testing.T) {
	root := t.TempDir()
	dir := writeModule(t, root, "mod", map[string]string{
		"main.tf": `
resource "aws_security_group" "sg" {
  ingress {
    cidr_blocks = [aws_vpc.main.cidr_block]
  }
  dynamic "ingress" {
    for_each = ["a", "b"]
    content {
      cidr_blocks = [aws_vpc.other.cidr_block]
    }
  }
}
`,
	})
	resources, _, _, err := New().EvaluateModule(context.Background(), dir, nil)
	if err != nil {
		t.Fatalf("EvaluateModule: %v", err)
	}
	sg := findResource(t, resources, "aws_security_group", "sg")
	doc := AttributesToDocument(&sg)
	ingress, ok := doc["ingress"].([]interface{})
	if !ok || len(ingress) != 3 {
		t.Fatalf("ingress = %#v, want the static block and two generated ones", doc["ingress"])
	}
	want := []string{"${aws_vpc.main.cidr_block}", "${aws_vpc.other.cidr_block}", "${aws_vpc.other.cidr_block}"}
	for i, block := range ingress {
		cidrs := block.(map[string]interface{})["cidr_blocks"].([]interface{})
		if len(cidrs) != 1 || cidrs[0] != want[i] {
			t.Fatalf("ingress[%d].cidr_blocks = %#v, want %q", i, cidrs, want[i])
		}
	}
}

// Several dynamic blocks of one type among static blocks map every element to
// the block that generated it, even when the counts add up by coincidence.
func TestAttributesToDocument_SeveralDynamicBlocksMapToTheirOwnSources(t *testing.T) {
	root := t.TempDir()
	dir := writeModule(t, root, "mod", map[string]string{
		"main.tf": `
resource "aws_security_group" "sg" {
  ingress {
    cidr_blocks = [aws_vpc.static_one.cidr_block]
  }
  dynamic "ingress" {
    for_each = []
    content {
      cidr_blocks = [aws_vpc.empty.cidr_block]
    }
  }
  ingress {
    cidr_blocks = [aws_vpc.static_two.cidr_block]
  }
  dynamic "ingress" {
    for_each = ["a", "b"]
    content {
      cidr_blocks = [aws_vpc.generated.cidr_block]
    }
  }
}
`,
	})
	resources, _, _, err := New().EvaluateModule(context.Background(), dir, nil)
	if err != nil {
		t.Fatalf("EvaluateModule: %v", err)
	}
	sg := findResource(t, resources, "aws_security_group", "sg")
	doc := AttributesToDocument(&sg)
	ingress, ok := doc["ingress"].([]interface{})
	if !ok || len(ingress) != 4 {
		t.Fatalf("ingress = %#v, want four blocks", doc["ingress"])
	}
	want := []string{
		"${aws_vpc.static_one.cidr_block}",
		"${aws_vpc.static_two.cidr_block}",
		"${aws_vpc.generated.cidr_block}",
		"${aws_vpc.generated.cidr_block}",
	}
	for i, block := range ingress {
		cidrs := block.(map[string]interface{})["cidr_blocks"].([]interface{})
		if len(cidrs) != 1 || cidrs[0] != want[i] {
			t.Fatalf("ingress[%d].cidr_blocks = %#v, want %q", i, cidrs, want[i])
		}
	}
}

// A nested dynamic block that generates a different number of blocks under each
// element of its parent keeps every generated block mapped to its source.
func TestAttributesToDocument_NestedDynamicWithVaryingCountsKeepsSources(t *testing.T) {
	root := t.TempDir()
	dir := writeModule(t, root, "mod", map[string]string{
		"main.tf": `
resource "aws_s3_bucket" "b" {
  dynamic "rule" {
    for_each = { one = ["x"], two = ["y", "z"] }
    content {
      dynamic "transition" {
        for_each = rule.value
        content {
          target = aws_vpc.main.id
        }
      }
    }
  }
}
`,
	})
	resources, _, _, err := New().EvaluateModule(context.Background(), dir, nil)
	if err != nil {
		t.Fatalf("EvaluateModule: %v", err)
	}
	b := findResource(t, resources, "aws_s3_bucket", "b")
	doc := AttributesToDocument(&b)
	rules, ok := doc["rule"].([]interface{})
	if !ok || len(rules) != 2 {
		t.Fatalf("rule = %#v, want two blocks", doc["rule"])
	}
	targets := 0
	for _, r := range rules {
		var transitions []interface{}
		switch tr := r.(map[string]interface{})["transition"].(type) {
		case []interface{}:
			transitions = tr
		case map[string]interface{}:
			transitions = []interface{}{tr}
		}
		for _, tr := range transitions {
			if got := tr.(map[string]interface{})["target"]; got != "${aws_vpc.main.id}" {
				t.Fatalf("transition target = %#v, want its source reference", got)
			}
			targets++
		}
	}
	if targets != 3 {
		t.Fatalf("got %d transitions, want 3", targets)
	}
}

// A dynamic block past the old per-block limit expands every block it
// generates, however many.
func TestEvaluateModule_DynamicBlockExpandsPastTheOldLimit(t *testing.T) {
	const blocks = 300
	dir := writeModule(t, t.TempDir(), "mod", map[string]string{
		"main.tf": dynamicIngressModule(blocks),
	})
	resources, _, _, err := New().EvaluateModule(context.Background(), dir, nil)
	if err != nil {
		t.Fatalf("EvaluateModule: %v", err)
	}
	sg := findResource(t, resources, "aws_security_group", "sg")
	ingress := sg.Attributes["ingress"].AsValueSlice()
	if len(ingress) != blocks {
		t.Fatalf("expanded %d ingress blocks, want %d", len(ingress), blocks)
	}
	for i, in := range ingress {
		port, _ := in.GetAttr("from_port").AsBigFloat().Int64()
		if int(port) != i {
			t.Fatalf("ingress %d has from_port %d", i, port)
		}
	}
}

// Nested dynamic blocks past the old per-resource total expand fully: every
// parent element carries every child block the nesting multiplies to.
func TestEvaluateModule_NestedDynamicBlocksExpandPastTheOldTotal(t *testing.T) {
	const outer, inner = 40, 30
	var sb strings.Builder
	sb.WriteString("resource \"aws_security_group\" \"sg\" {\n")
	sb.WriteString("  dynamic \"outer\" {\n    for_each = [")
	for i := 0; i < outer; i++ {
		if i > 0 {
			sb.WriteString(", ")
		}
		fmt.Fprintf(&sb, "%d", i)
	}
	sb.WriteString("]\n    content {\n")
	sb.WriteString("      dynamic \"inner\" {\n        for_each = [")
	for i := 0; i < inner; i++ {
		if i > 0 {
			sb.WriteString(", ")
		}
		fmt.Fprintf(&sb, "%d", i)
	}
	sb.WriteString("]\n        content {\n          port = inner.value\n        }\n      }\n")
	sb.WriteString("    }\n  }\n}\n")
	dir := writeModule(t, t.TempDir(), "mod", map[string]string{"main.tf": sb.String()})

	resources, _, _, err := New().EvaluateModule(context.Background(), dir, nil)
	if err != nil {
		t.Fatalf("EvaluateModule: %v", err)
	}
	sg := findResource(t, resources, "aws_security_group", "sg")
	outs := sg.Attributes["outer"].AsValueSlice()
	if len(outs) != outer {
		t.Fatalf("outer = %#v, want %d expanded blocks", sg.Attributes["outer"], outer)
	}
	expanded := 0
	for _, o := range outs {
		inners := o.GetAttr("inner").AsValueSlice()
		expanded += len(inners)
	}
	if expanded != outer*inner {
		t.Fatalf("expanded %d inner blocks, want %d", expanded, outer*inner)
	}
}

// Dynamic content reuses what does not read an iterator, but every expression
// reading its own or an enclosing iterator, or the resource's each, still varies.
func TestEvaluateModule_DynamicContentKeepsIterationValuesWithSharedOnes(t *testing.T) {
	dir := writeModule(t, t.TempDir(), "mod", map[string]string{
		"main.tf": `
locals {
  team = upper("platform")
}
resource "aws_s3_bucket" "b" {
  for_each = toset(["x", "y"])
  dynamic "rule" {
    for_each = ["a", "b"]
    content {
      owner    = local.team
      id       = "${each.key}-${rule.value}"
      dynamic "transition" {
        for_each = [1, 2]
        content {
          owner = local.team
          label = "${rule.value}-${transition.value}"
          who   = each.key
        }
      }
    }
  }
}
`,
	})
	resources, _, _, err := New().EvaluateModule(context.Background(), dir, nil)
	if err != nil {
		t.Fatalf("EvaluateModule: %v", err)
	}
	if len(resources) != 2 {
		t.Fatalf("got %d resources, want 2", len(resources))
	}
	for _, r := range resources {
		key := "x"
		if strings.Contains(r.Name, `"y"`) {
			key = "y"
		}
		rules := r.Attributes["rule"].AsValueSlice()
		if len(rules) != 2 {
			t.Fatalf("%s: %d rules, want 2", r.Name, len(rules))
		}
		for i, rule := range rules {
			value := []string{"a", "b"}[i]
			if got := rule.GetAttr("owner").AsString(); got != "PLATFORM" {
				t.Fatalf("%s rule[%d].owner = %q", r.Name, i, got)
			}
			if got := rule.GetAttr("id").AsString(); got != key+"-"+value {
				t.Fatalf("%s rule[%d].id = %q, want %q", r.Name, i, got, key+"-"+value)
			}
			transitions := rule.GetAttr("transition").AsValueSlice()
			if len(transitions) != 2 {
				t.Fatalf("%s rule[%d]: %d transitions, want 2", r.Name, i, len(transitions))
			}
			for j, tr := range transitions {
				if got := tr.GetAttr("label").AsString(); got != fmt.Sprintf("%s-%d", value, j+1) {
					t.Fatalf("%s rule[%d].transition[%d].label = %q", r.Name, i, j, got)
				}
				if got := tr.GetAttr("who").AsString(); got != key {
					t.Fatalf("%s rule[%d].transition[%d].who = %q, want %q", r.Name, i, j, got, key)
				}
				if got := tr.GetAttr("owner").AsString(); got != "PLATFORM" {
					t.Fatalf("%s transition owner = %q", r.Name, got)
				}
			}
		}
	}
}

func numberList(n int) string {
	items := make([]string, n)
	for i := range items {
		items[i] = strconv.Itoa(i)
	}
	return strings.Join(items, ", ")
}

func dynamicIngressModule(n int) string {
	return fmt.Sprintf(`
resource "aws_security_group" "sg" {
  dynamic "ingress" {
    for_each = [%s]
    content {
      from_port = ingress.value
    }
  }
}
`, numberList(n))
}

// A dynamic block with labels maps its generated blocks to their sources like a
// labeled static block does, including when a label equals an attribute name.
func TestAttributesToDocument_LabeledDynamicBlockKeepsSources(t *testing.T) {
	dir := writeModule(t, t.TempDir(), "mod", map[string]string{
		"main.tf": `
resource "aws_y" "b" {
  dynamic "setting" {
    for_each = ["k", "other", "k"]
    labels   = [setting.value]
    content {
      k    = aws_vpc.main.id
      name = aws_vpc.other.id
    }
  }
}
`,
	})
	resources, _, _, err := New().EvaluateModule(context.Background(), dir, nil)
	if err != nil {
		t.Fatalf("EvaluateModule: %v", err)
	}
	b := findResource(t, resources, "aws_y", "b")
	doc := AttributesToDocument(&b)
	settings, ok := doc["setting"].(map[string]interface{})
	if !ok {
		t.Fatalf("setting = %#v, want blocks keyed by label", doc["setting"])
	}
	check := func(block interface{}) {
		t.Helper()
		m := block.(map[string]interface{})
		if m["k"] != "${aws_vpc.main.id}" || m["name"] != "${aws_vpc.other.id}" {
			t.Fatalf("block = %#v, want its source references", m)
		}
	}
	check(settings["other"])
	switch k := settings["k"].(type) {
	case []interface{}:
		for _, block := range k {
			check(block)
		}
	default:
		check(k)
	}
}

func TestReleaseCachesAllowsReuse(t *testing.T) {
	root := t.TempDir()
	dir := writeModule(t, root, "mod", map[string]string{
		"main.tf": `
variable "name" { type = string }
resource "aws_s3_bucket" "this" {
  bucket = var.name
}
`,
	})

	e := New()
	resources1, _, _, err := e.EvaluateModule(context.Background(), dir, map[string]cty.Value{
		"name": cty.StringVal("first"),
	})
	if err != nil {
		t.Fatalf("first EvaluateModule: %v", err)
	}
	if len(resources1) != 1 {
		t.Fatalf("first eval: got %d resources, want 1", len(resources1))
	}

	e.ReleaseCaches()

	resources2, _, _, err := e.EvaluateModule(context.Background(), dir, map[string]cty.Value{
		"name": cty.StringVal("second"),
	})
	if err != nil {
		t.Fatalf("second EvaluateModule after ReleaseCaches: %v", err)
	}
	if len(resources2) != 1 {
		t.Fatalf("second eval: got %d resources, want 1", len(resources2))
	}
	requireString(t, resources2[0].Attributes, "bucket", "second")
}

func TestIsReportableModuleEvalError(t *testing.T) {
	if isReportableModuleEvalError(fmt.Errorf("reading module: %w", fs.ErrNotExist)) {
		t.Error("a missing local source is already reported by the module parser")
	}
	if isReportableModuleEvalError(fmt.Errorf("x: %w", ErrModuleNotEvaluated)) {
		t.Error("a module that was not evaluated is not an evaluation error")
	}
	if !isReportableModuleEvalError(errors.New("invalid expression")) {
		t.Error("other evaluation errors are reported")
	}
	if isReportableModuleEvalError(fmt.Errorf("x: %w", context.Canceled)) {
		t.Error("a canceled context is a scan cancellation, not an evaluation error")
	}
	if isReportableModuleEvalError(fmt.Errorf("x: %w", context.DeadlineExceeded)) {
		t.Error("an expired deadline is a scan cancellation, not an evaluation error")
	}
}

func TestEvaluateModule_KeepsScopesForAttribution(t *testing.T) {
	root := t.TempDir()
	writeModule(t, root, "child", map[string]string{
		"main.tf": `
variable "acl" {}

locals {
  default_acl = "private"
}

resource "aws_s3_bucket" "this" {
  count = 2
  acl   = coalesce(var.acl, local.default_acl)
}

resource "aws_s3_bucket" "single" {
  acl = var.acl
}
`,
	})
	dir := writeModule(t, root, "stack", map[string]string{
		"main.tf": `
locals {
  acl = "public-read"
}

module "bucket" {
  source = "../child"
  acl    = local.acl
}
`,
	})

	resources, _, _, err := New().EvaluateModule(context.Background(), dir, nil)
	if err != nil {
		t.Fatalf("EvaluateModule: %v", err)
	}

	first := findResource(t, resources, "aws_s3_bucket", "this[0]")
	second := findResource(t, resources, "aws_s3_bucket", "this[1]")
	single := findResource(t, resources, "aws_s3_bucket", "single")
	if first.Scope == nil || first.Scope != single.Scope {
		t.Fatalf("resources of one module evaluation must share its scope")
	}
	if _, ok := first.Scope.Locals["default_acl"]; !ok {
		t.Fatalf("scope locals = %#v, want default_acl", first.Scope.Locals)
	}
	requireString(t, first.Scope.Var.AsValueMap(), "acl", "public-read")
	requireString(t, first.Scope.Local.AsValueMap(), "default_acl", "private")
	if len(first.Scope.Bodies) == 0 {
		t.Fatalf("scope must keep the module's files so referenced blocks can be read")
	}
	if single.Iteration != nil {
		t.Fatalf("a block without count or for_each has no iteration, got %#v", single.Iteration)
	}
	index := func(r ResolvedResource) int64 {
		v, _ := r.Iteration["count"].GetAttr("index").AsBigFloat().Int64()
		return v
	}
	if index(first) != 0 || index(second) != 1 {
		t.Fatalf("iteration indexes = %d, %d, want 0, 1", index(first), index(second))
	}

	if len(first.CallChain) != 1 {
		t.Fatalf("call chain = %d hops, want 1", len(first.CallChain))
	}
	site := first.CallChain[0]
	if site.Body == nil || site.Body.Attributes["acl"] == nil {
		t.Fatalf("call site must keep the module block body")
	}
	if site.Caller == nil || site.Caller.Locals["acl"] == nil {
		t.Fatalf("call site must keep the calling module's scope")
	}
	requireString(t, site.Caller.Local.AsValueMap(), "acl", "public-read")
}

// A dynamic block with a label that does not resolve for one element is kept as
// written rather than expanded without that element's labels.
func TestEvaluateModule_DynamicBlockWithUnresolvedLabelStaysAsWritten(t *testing.T) {
	dir := writeModule(t, t.TempDir(), "mod", map[string]string{
		"main.tf": `
resource "aws_y" "b" {
  dynamic "setting" {
    for_each = [{ name = "a" }, { name = null }, { name = "c" }]
    labels   = [setting.value.name]
    content {
      value = setting.value.name
    }
  }
}
`,
	})
	resources, _, _, err := New().EvaluateModule(context.Background(), dir, nil)
	if err != nil {
		t.Fatalf("EvaluateModule: %v", err)
	}
	b := findResource(t, resources, "aws_y", "b")
	if _, expanded := b.Attributes["setting"]; expanded {
		t.Fatalf("setting was expanded in part: %#v", b.Attributes["setting"])
	}
	if _, kept := b.Attributes["dynamic"]; !kept {
		t.Fatalf("attributes = %#v, want the dynamic block kept as written", b.Attributes)
	}
}

// A dynamic block in a module call is kept as written, however deeply nested,
// instead of being expanded outside any budget.
func TestEvalBody_ModuleCallKeepsNestedDynamicBlocksAsWritten(t *testing.T) {
	src := `
dynamic "a" {
  for_each = [1, 2, 3]
  content {
    dynamic "b" {
      for_each = [1, 2, 3]
      content {
        x = b.value
      }
    }
  }
}
`
	file, diags := hclsyntax.ParseConfig([]byte(src), "m.tf", hcl.InitialPos)
	if diags.HasErrors() {
		t.Fatal(diags)
	}
	out := New().evalBody(context.Background(), file.Body.(*hclsyntax.Body), &hcl.EvalContext{}, nil)
	if _, expanded := out["a"]; expanded {
		t.Fatalf("a was expanded: %#v", out["a"])
	}
	if _, kept := out["dynamic"]; !kept {
		t.Fatalf("out = %#v, want the dynamic block kept as written", out)
	}
}

// Each for_each instance keeps only its own element of the collection, and
// references to an instance do not expose the meta-arguments, as in Terraform.
func TestEvaluateModule_ForEachInstanceKeepsItsOwnElement(t *testing.T) {
	root := t.TempDir()
	writeModule(t, root, "mod", map[string]string{
		"main.tf": `
resource "aws_s3_bucket" "set" {
  for_each = toset(["a", "b", "c"])
  bucket   = each.key
}
resource "aws_s3_bucket" "map" {
  for_each = { x = "one", y = "two" }
  bucket   = each.value
}
resource "aws_s3_bucket_versioning" "v" {
  for_each = aws_s3_bucket.set
  bucket   = each.value.bucket
  note     = length(aws_s3_bucket.set["a"])
}
`,
	})
	stack := writeModule(t, root, "stack", map[string]string{
		"main.tf": `
module "m" {
  source = "../mod"
}
`,
	})

	resources, _, _, err := New().EvaluateModule(context.Background(), stack, nil)
	require.NoError(t, err)

	byName := make(map[string]ResolvedResource)
	for _, r := range resources {
		byName[r.Type+"."+r.Name] = r
	}

	set := byName[`aws_s3_bucket.set["b"]`].Attributes["for_each"]
	require.True(t, set.Type().IsSetType())
	require.True(t, set.RawEquals(cty.SetVal([]cty.Value{cty.StringVal("b")})))

	m := byName[`aws_s3_bucket.map["y"]`].Attributes["for_each"]
	require.True(t, m.RawEquals(cty.ObjectVal(map[string]cty.Value{"y": cty.StringVal("two")})))

	// for_each over a resource still sees every instance, and an instance
	// reference has only the resource's own attributes.
	v := byName[`aws_s3_bucket_versioning.v["c"]`]
	require.Equal(t, cty.StringVal("c"), v.Attributes["bucket"])
	require.Equal(t, cty.NumberIntVal(1), v.Attributes["note"])
	require.Len(t, resources, 8)
}

func TestReferenceAttributesDropsMetaArguments(t *testing.T) {
	attrs := map[string]cty.Value{
		"bucket":   cty.StringVal("b"),
		"for_each": cty.SetVal([]cty.Value{cty.StringVal("b")}),
		"count":    cty.NumberIntVal(2),
	}
	got := referenceAttributes(attrs)
	require.Equal(t, map[string]cty.Value{"bucket": cty.StringVal("b")}, got)
	require.Len(t, attrs, 3, "the instance attributes are left unchanged")

	plain := map[string]cty.Value{"bucket": cty.StringVal("b")}
	require.Equal(t, plain, referenceAttributes(plain))
}

// Siblings reading earlier siblings, directly or through locals, see their
// outputs, and calls nobody reads still reach the module's outputs.
func TestEvaluateModule_SiblingModuleOutputs(t *testing.T) {
	root := t.TempDir()
	writeModule(t, root, "leaf", map[string]string{
		"main.tf": `
variable "name" { type = string }
resource "aws_s3_bucket" "b" { bucket = var.name }
output "id" { value = var.name }
`,
	})
	stack := writeModule(t, root, "stack", map[string]string{
		"main.tf": `
module "m0" {
  source = "../leaf"
  name   = "zero"
}
module "m1" {
  source = "../leaf"
  name   = "one"
}
locals {
  first = module.m0.id
  ids   = [module.m0.id, module.m1.id, module.m2.id]
}
module "m2" {
  source = "../leaf"
  name   = "${local.first}-two"
}
module "m3" {
  source = "../leaf"
  name   = module.m2.id
}
output "ids" { value = local.ids }
`,
	})

	resources, outputs, _, err := New().EvaluateModule(context.Background(), stack, nil)
	require.NoError(t, err)
	buckets := map[string]string{}
	for _, r := range resources {
		buckets[r.ModuleAddress] = r.Attributes["bucket"].AsString()
	}
	require.Equal(t, map[string]string{
		"module.m0": "zero", "module.m1": "one", "module.m2": "zero-two", "module.m3": "zero-two",
	}, buckets)
	require.True(t, outputs["ids"].RawEquals(cty.TupleVal([]cty.Value{
		cty.StringVal("zero"), cty.StringVal("one"), cty.StringVal("zero-two"),
	})))
}

// Acyclic sibling input/output chains resolve independently of declaration order,
// including local aliases and module instance expansion.
func TestEvaluateModule_SiblingDependencyChains(t *testing.T) {
	for _, reverse := range []bool{false, true} {
		for _, viaLocal := range []bool{false, true} {
			for _, expansion := range []string{"single", "count", "for_each"} {
				t.Run(fmt.Sprintf("reverse=%t/local=%t/%s", reverse, viaLocal, expansion), func(t *testing.T) {
					root := t.TempDir()
					writeModule(t, root, "leaf", map[string]string{"main.tf": `
variable "value" {}
resource "terraform_data" "node" { input = var.value }
output "value" { value = var.value }
`})
					ref := func(i int) string {
						address := fmt.Sprintf("module.m%d", i)
						switch expansion {
						case "count":
							address += "[0]"
						case "for_each":
							address += `["only"]`
						}
						return address + ".value"
					}
					const length = 6
					calls := make([]string, length)
					for i := range length {
						value, ready := `"seed"`, "true"
						if i > 0 {
							value = ref(i - 1)
							ready = value + ` == "seed"`
						}
						prefix := ""
						if viaLocal {
							prefix = fmt.Sprintf("locals { value%d = %s }\n", i, value)
							value = fmt.Sprintf("local.value%d", i)
						}
						meta := ""
						switch expansion {
						case "count":
							meta = "count = " + ready + " ? 1 : 0\n"
						case "for_each":
							meta = "for_each = " + ready + ` ? { only = true } : {}` + "\n"
						}
						provider := "aws"
						if i%2 == 0 {
							provider = "aws.replica"
						}
						meta += "providers = { aws = " + provider + " }\n"
						calls[i] = prefix + fmt.Sprintf("module \"m%d\" {\n source = \"../leaf\"\n %s value = %s\n}\n", i, meta, value)
					}
					if reverse {
						for i, j := 0, len(calls)-1; i < j; i, j = i+1, j-1 {
							calls[i], calls[j] = calls[j], calls[i]
						}
					}
					files := map[string]string{"main.tf": strings.Join(calls, "\n")}
					if reverse {
						files = map[string]string{}
						for i, call := range calls {
							files[fmt.Sprintf("%02d.tf", i)] = call
						}
					}
					files["outputs.tf"] = "output \"result\" { value = " + ref(length-1) + " }\n"
					stack := writeModule(t, root, "stack", files)
					resources, outputs, _, err := New().EvaluateModule(context.Background(), stack, nil)
					require.NoError(t, err)
					require.Len(t, resources, length)
					require.Equal(t, cty.StringVal("seed"), outputs["result"])
					for i, resource := range resources {
						requireString(t, resource.Attributes, "input", "seed")
						moduleIndex := i
						if reverse {
							moduleIndex = length - 1 - i
						}
						require.Equal(t, strings.TrimSuffix(ref(moduleIndex), ".value"), resource.ModuleAddress)
					}
				})
			}
		}
	}
}

// Mutually referenced module calls can have acyclic output dependencies:
// b reads a.constant, which is independent of a's input from b.value.
func TestEvaluateModule_SiblingOutputDependencies(t *testing.T) {
	for _, cycle := range []bool{false, true} {
		for _, reverse := range []bool{false, true} {
			t.Run(fmt.Sprintf("cycle=%t/reverse=%t", cycle, reverse), func(t *testing.T) {
				root := t.TempDir()
				writeModule(t, root, "leaf", map[string]string{"main.tf": `
variable "value" {}
resource "terraform_data" "node" { input = var.value }
output "value" { value = var.value }
output "constant" { value = "seed" }
`})
				dependency := "constant"
				if cycle {
					dependency = "value"
				}
				calls := []string{
					"module \"a\" {\n source = \"../leaf\"\n value = module.b.value\n}\n",
					"module \"b\" {\n source = \"../leaf\"\n value = module.a." + dependency + "\n}\n",
				}
				if reverse {
					calls[0], calls[1] = calls[1], calls[0]
				}
				stack := writeModule(t, root, "stack", map[string]string{"main.tf": strings.Join(calls, "\n") + `
output "result" { value = module.a.value }
`})
				resources, outputs, _, err := New().EvaluateModule(context.Background(), stack, nil)
				require.NoError(t, err)
				require.Len(t, resources, 2)
				if cycle {
					require.False(t, outputs["result"].IsKnown())
				} else {
					require.Equal(t, cty.StringVal("seed"), outputs["result"])
				}
			})
		}
	}
}

// Each call of a chain sees the output of the call before it, read directly,
// through a chain of locals, by index or inside a constructed object. A call
// reading a later declaration still receives its final output.
func TestEvaluateModule_ChainedSiblingModuleOutputs(t *testing.T) {
	root := t.TempDir()
	writeModule(t, root, "leaf", map[string]string{
		"main.tf": `
variable "in" {}
resource "aws_s3_bucket" "b" { bucket = var.in }
output "out" { value = var.in }
`,
	})
	stack := writeModule(t, root, "stack", map[string]string{
		"main.tf": `
module "m0" {
  source = "../leaf"
  in     = "a"
}
module "m1" {
  source = "../leaf"
  in     = "${module.m0.out}b"
}
locals {
  via   = module.m1.out
  twice = "${local.via}c"
  fixed = "f"
}
module "m2" {
  source = "../leaf"
  in     = "${local.twice}-${local.fixed}"
}
module "m3" {
  source = "../leaf"
  in     = "${module["m2"].out}d"
}
module "m4" {
  source = "../leaf"
  in     = "${length(keys({first = module.m0.out, second = module.m1.out}))}-${module.m3.out}"
}
module "m5" {
  source = "../leaf"
  in     = "${module.m6.out}-${module.m4.out}"
}
module "m6" {
  source = "../leaf"
  in     = "late"
}
module "m7" {
  source = "../leaf"
  in     = module.missing.out
}
output "last" { value = module.m5.out }
output "via" { value = local.twice }
`,
	})

	resources, outputs, _, err := New().EvaluateModule(context.Background(), stack, nil)
	require.NoError(t, err)
	buckets := map[string]cty.Value{}
	for _, r := range resources {
		buckets[r.ModuleAddress] = r.Attributes["bucket"]
	}
	want := map[string]string{
		"module.m0": "a", "module.m1": "ab", "module.m2": "abc-f", "module.m3": "abc-fd",
		"module.m4": "2-abc-fd", "module.m5": "late-2-abc-fd", "module.m6": "late",
	}
	for addr, value := range want {
		require.True(t, buckets[addr].RawEquals(cty.StringVal(value)), "%s = %#v, want %q", addr, buckets[addr], value)
	}
	require.False(t, buckets["module.m7"].IsKnown())
	require.True(t, outputs["last"].RawEquals(cty.StringVal("late-2-abc-fd")))
	require.True(t, outputs["via"].RawEquals(cty.StringVal("abc")))
}

// A local re-resolved because it follows a sibling output keeps the value of a
// local it reads that does not follow one. The call reads only the combined
// local, so that value has to be present during the re-resolution.
func TestEvaluateModule_ReResolvedLocalKeepsStableLocal(t *testing.T) {
	root := t.TempDir()
	writeModule(t, root, "leaf", map[string]string{
		"main.tf": `
variable "in" {}
resource "aws_s3_bucket" "b" { bucket = var.in }
output "out" { value = var.in }
`,
	})
	stack := writeModule(t, root, "stack", map[string]string{
		"main.tf": `
module "m0" {
  source = "../leaf"
  in     = "a"
}
locals {
  fixed = "f"
  via   = module.m0.out
  both  = "${local.via}-${local.fixed}"
}
module "m1" {
  source = "../leaf"
  in     = local.both
}
`,
	})

	resources, _, _, err := New().EvaluateModule(context.Background(), stack, nil)
	require.NoError(t, err)
	buckets := map[string]cty.Value{}
	for _, r := range resources {
		buckets[r.ModuleAddress] = r.Attributes["bucket"]
	}
	require.True(t, buckets["module.m0"].RawEquals(cty.StringVal("a")))
	require.True(t, buckets["module.m1"].RawEquals(cty.StringVal("a-f")), "module.m1 = %#v", buckets["module.m1"])
}

// nestedBlocks builds the same value addNestedBlock does one block at a time,
// for any mix of unlabeled and labeled blocks and attributes of the same name.
func TestNestedBlocksMatchesAddNestedBlock(t *testing.T) {
	paths := [][]string{{"ingress"}, {"egress"}, {"ingress", "x"}, {"rule", "a"}, {"rule", "a", "b"}, {"rule"}}
	rng := rand.New(rand.NewSource(1))
	for run := 0; run < 2000; run++ {
		want := map[string]cty.Value{}
		got := map[string]cty.Value{}
		if rng.Intn(3) == 0 {
			attr := cty.TupleVal([]cty.Value{cty.StringVal("attr")})
			want["ingress"], got["ingress"] = attr, attr
		}
		blocks := nestedBlocks{out: got}
		for i, n := 0, rng.Intn(12); i < n; i++ {
			path := paths[rng.Intn(len(paths))]
			value := cty.ObjectVal(map[string]cty.Value{"i": cty.NumberIntVal(int64(i))})
			addNestedBlock(want, path, value)
			blocks.add(path, value)
		}
		blocks.flushAll()
		require.Equal(t, len(want), len(got), "run %d", run)
		for k, v := range want {
			require.True(t, v.RawEquals(got[k]), "run %d key %s: %#v != %#v", run, k, v, got[k])
		}
	}
}

func evaluateRoot(t *testing.T, ctx context.Context, src string) map[string]ResolvedResource {
	t.Helper()
	stack := writeModule(t, t.TempDir(), "stack", map[string]string{"main.tf": src})
	resources, _, _, err := New().EvaluateModule(ctx, stack, nil)
	require.NoError(t, err)
	return resourcesByAddress(resources)
}

// chainSource declares l0 = start and each lN reading l(N-1), in reverse so
// declaration order does not help.
func chainSource(length int, start string) string {
	var b strings.Builder
	b.WriteString("locals {\n")
	for l := length - 1; l > 0; l-- {
		fmt.Fprintf(&b, "  l%d = \"${local.l%d}x\"\n", l, l-1)
	}
	fmt.Fprintf(&b, "  l0 = %s\n}\n", start)
	return b.String()
}

// A chain of locals longer than any number of passes resolves, whatever its
// start reads: a constant, a resource, a module output, data, or a variable
// of each instance of a module loop.
func TestResolveLocals_LongChainResolves(t *testing.T) {
	const length = 60
	suffix := strings.Repeat("x", length-1)
	reader := fmt.Sprintf("resource \"aws_sqs_queue\" \"q\" { name = local.l%d }\n", length-1)
	t.Run("constant", func(t *testing.T) {
		byAddr := evaluateRoot(t, context.Background(), chainSource(length, `"v"`)+reader)
		requireString(t, byAddr["/aws_sqs_queue.q"].Attributes, "name", "v"+suffix)
	})
	t.Run("resource attribute", func(t *testing.T) {
		byAddr := evaluateRoot(t, context.Background(), chainSource(length, "aws_s3_bucket.src.bucket")+
			"resource \"aws_s3_bucket\" \"src\" { bucket = \"b\" }\n"+reader)
		requireString(t, byAddr["/aws_sqs_queue.q"].Attributes, "name", "b"+suffix)
	})
	t.Run("module output", func(t *testing.T) {
		root := t.TempDir()
		writeModule(t, root, "leaf", map[string]string{"main.tf": `
variable "in" {}
output "out" { value = var.in }
`})
		stack := writeModule(t, root, "stack", map[string]string{"main.tf": chainSource(length, "module.m.out") +
			"module \"m\" {\n  source = \"../leaf\"\n  in     = \"m\"\n}\n" + reader})
		resources, _, _, err := New().EvaluateModule(context.Background(), stack, nil)
		require.NoError(t, err)
		requireString(t, resourcesByAddress(resources)["/aws_sqs_queue.q"].Attributes, "name", "m"+suffix)
	})
	t.Run("data", func(t *testing.T) {
		byAddr := evaluateRoot(t, context.Background(), chainSource(length, "data.aws_iam_policy_document.p.json")+`
data "aws_iam_policy_document" "p" {
  statement {
    actions = ["sqs:SendMessage"]
  }
}
`+reader)
		name := byAddr["/aws_sqs_queue.q"].Attributes["name"]
		require.True(t, name.IsKnown())
		require.Contains(t, name.AsString(), "sqs:SendMessage")
		require.True(t, strings.HasSuffix(name.AsString(), suffix))
	})
	t.Run("module loop", func(t *testing.T) {
		root := t.TempDir()
		writeModule(t, root, "leaf", map[string]string{"main.tf": "variable \"name\" { type = string }\n" +
			chainSource(length, "var.name") + reader})
		stack := writeModule(t, root, "stack", map[string]string{"main.tf": `
module "leaf" {
  source   = "../leaf"
  for_each = toset(["a", "b"])
  name     = each.key
}
`})
		resources, _, _, err := New().EvaluateModule(context.Background(), stack, nil)
		require.NoError(t, err)
		byAddr := resourcesByAddress(resources)
		for _, key := range []string{"a", "b"} {
			requireString(t, byAddr[fmt.Sprintf("module.leaf[%q]/aws_sqs_queue.q", key)].Attributes, "name", key+suffix)
		}
	})
}

// A module call reading a local that follows an earlier call's output through
// a long chain declared out of order sees the chain resolved against that
// output, without the outputs being published before the call.
func TestResolveLocals_SiblingReadsLongChainOfModuleOutput(t *testing.T) {
	const length = 30
	root := t.TempDir()
	writeModule(t, root, "leaf", map[string]string{"main.tf": `
variable "in" {}
resource "aws_s3_bucket" "b" { bucket = var.in }
output "out" { value = var.in }
`})
	stack := writeModule(t, root, "stack", map[string]string{"main.tf": chainSource(length, "module.m0.out") + `
locals {
  fixed = "f"
}
module "m0" {
  source = "../leaf"
  in     = "a"
}
module "m1" {
  source = "../leaf"
  in     = "${local.l` + strconv.Itoa(length-1) + `}-${local.fixed}"
}
`})
	resources, _, _, err := New().EvaluateModule(context.Background(), stack, nil)
	require.NoError(t, err)
	byAddr := resourcesByAddress(resources)
	requireString(t, byAddr["module.m1/aws_s3_bucket.b"].Attributes, "bucket", "a"+strings.Repeat("x", length-1)+"-f")
}

// try and can over a local declared later see that local's value, not its
// absence.
func TestResolveLocals_TryAndCanReadLaterLocal(t *testing.T) {
	byAddr := evaluateRoot(t, context.Background(), `
locals {
  a     = try(local.z, "fallback")
  known = can(local.z) ? "yes" : "no"
  z     = "real"
}
resource "aws_sqs_queue" "q" { tags = { a = local.a, known = local.known } }
`)
	tags := byAddr["/aws_sqs_queue.q"].Attributes["tags"]
	require.Equal(t, "real", tags.GetAttr("a").AsString())
	require.Equal(t, "yes", tags.GetAttr("known").AsString())
}

func TestResolveLocals_UnknownLocalStaysUnknownToReaders(t *testing.T) {
	byAddr := evaluateRoot(t, context.Background(), `
variable "unset" {}
locals {
  unknown  = var.unset
  fallback = try(local.unknown, "fallback")
  partial  = { known = "k", unknown = local.unknown }
}
resource "aws_sqs_queue" "q" {
  name = local.fallback
  tags = local.partial
}
`)
	attrs := byAddr["/aws_sqs_queue.q"].Attributes
	require.False(t, attrs["name"].IsKnown())
	require.Equal(t, "k", attrs["tags"].GetAttr("known").AsString())
	require.False(t, attrs["tags"].GetAttr("unknown").IsKnown())
}

// Terraform rejects a cycle among locals. Its locals, even one with a
// fallback, and the locals reading them are unknown; the others resolve, and
// each cycle is reported once per directory on one evaluator, however many
// instances reach it.
func TestResolveLocals_CyclesAreUnknownAndWarnedOnce(t *testing.T) {
	var logs bytes.Buffer
	ctx := zerolog.New(&logs).Level(zerolog.WarnLevel).WithContext(context.Background())
	root := t.TempDir()
	writeModule(t, root, "leaf", map[string]string{"main.tf": `
variable "n" {}
locals {
  a    = "${local.b}-a"
  b    = "${local.a}-b"
  self = "${local.self}-s"
  x    = try(local.y, "xs")
  y    = local.x
  ok   = "fine-${var.n}"
  next = "${local.a}-${local.ok}"
}
resource "aws_sqs_queue" "q" {
  name = local.ok
  tags = { a = local.a, self = local.self, next = local.next, x = local.x }
}
`})
	stack := writeModule(t, root, "stack", map[string]string{"main.tf": `
module "leaf" {
  source   = "../leaf"
  for_each = toset(["a", "b", "c"])
  n        = each.key
}
`})
	e := New()
	for range 2 {
		resources, _, _, err := e.EvaluateModule(ctx, stack, nil)
		require.NoError(t, err)
		attrs := resourcesByAddress(resources)[`module.leaf["a"]/aws_sqs_queue.q`].Attributes
		requireString(t, attrs, "name", "fine-a")
		for _, name := range []string{"a", "self", "next", "x"} {
			require.False(t, attrs["tags"].GetAttr(name).IsKnown(), name)
		}
	}
	require.Equal(t, 3, strings.Count(logs.String(), "cycle among locals"), logs.String())
	require.Contains(t, logs.String(), `"locals":["local.a","local.b"]`)
	require.Contains(t, logs.String(), `"locals":["local.self"]`)
	require.Contains(t, logs.String(), `"locals":["local.x","local.y"]`)
}

// A directory with a cycle among its locals and a data block reading its own
// result through a local reports both, once.
func TestResolveLocals_LocalAndDataCyclesWarnedTogether(t *testing.T) {
	var logs bytes.Buffer
	ctx := zerolog.New(&logs).Level(zerolog.WarnLevel).WithContext(context.Background())
	stack := writeModule(t, t.TempDir(), "stack", map[string]string{"main.tf": `
locals {
  a    = local.b
  b    = local.a
  loop = data.aws_iam_policy_document.p.json
}
data "aws_iam_policy_document" "p" {
  source_policy_documents = [local.loop]
}
`})
	e := New()
	for range 2 {
		_, _, _, err := e.EvaluateModule(ctx, stack, nil)
		require.NoError(t, err)
	}
	require.Equal(t, 1, strings.Count(logs.String(), "cycle among locals"), logs.String())
	require.Equal(t, 1, strings.Count(logs.String(), "data reference cycle"), logs.String())
}

// A read of local as a whole sees the locals that do not read it back, and
// is not a cycle with a local reading its result.
func TestResolveLocals_WholeLocalRead(t *testing.T) {
	var logs bytes.Buffer
	ctx := zerolog.New(&logs).Level(zerolog.WarnLevel).WithContext(context.Background())
	byAddr := evaluateRoot(t, ctx, `
locals {
  pick = lookup(local, "real", "d")
  real = "r"
  next = local.pick
  z    = "zz"
  y    = keys(local)
  b    = [length(local), local.y]
}
resource "aws_sqs_queue" "q" { name = local.next }
resource "aws_sqs_queue" "keys" { name = join(",", local.b[1]) }
`)
	requireString(t, byAddr["/aws_sqs_queue.q"].Attributes, "name", "r")
	requireString(t, byAddr["/aws_sqs_queue.keys"].Attributes, "name", "real,z")
	require.NotContains(t, logs.String(), "cycle among locals")
}

func parseLocals(t *testing.T, src string) *localGraph {
	t.Helper()
	file, diags := hclsyntax.ParseConfig([]byte(src), "main.tf", hcl.Pos{Line: 1, Column: 1})
	require.False(t, diags.HasErrors(), diags.Error())
	bodies := []*hclsyntax.Body{file.Body.(*hclsyntax.Body)}
	_, localExprs, _, resourceBlocks, _ := collectBlocks(bodies)
	return newLocalGraph(localExprs, declaredResourceTypes(resourceBlocks), collectDataBlocks(bodies))
}

func TestLocalGraph(t *testing.T) {
	g := parseLocals(t, `
locals {
  d     = "${local.c}${local.b}"
  c     = local.b
  b     = local.a
  a     = aws_s3_bucket.x.id
  e     = "${local.f}${local.a}"
  f     = local.e
  g     = local["a"]
  h     = local.undeclared
  m     = module.x.out
  n     = [local.m, local.h]
  p     = data.aws_iam_policy_document.p.json
  q     = local.p
  whole = keys(local)
  other = "x"
}
resource "aws_s3_bucket" "x" {}
data "aws_iam_policy_document" "p" {}
`)
	for v, reads := range g.reads {
		for _, w := range reads {
			if !g.cyclic[v] {
				require.Less(t, g.rank[w], g.rank[v], "%s reads %s", g.names[v], g.names[w])
			}
		}
	}
	require.Equal(t, [][]string{{"local.e", "local.f"}}, g.cycles)
	for _, name := range []string{"other", "a", "b", "c", "d", "g", "h", "m", "n", "p", "q"} {
		require.Less(t, g.rank[g.index[name]], g.rank[g.index["whole"]], "whole waits for %s", name)
	}
	following := func(pick func(localDeps) bool) []string {
		var out []string
		for v, deps := range g.deps {
			if pick(deps) {
				out = append(out, g.names[v])
			}
		}
		return out
	}
	require.Equal(t, []string{"a", "b", "c", "d", "e", "f", "g", "whole"}, following(func(d localDeps) bool { return d.resources }))
	require.Equal(t, []string{"m", "n", "whole"}, following(func(d localDeps) bool { return d.modules }))
	require.Equal(t, map[string]bool{"p": true, "q": true, "whole": true}, g.dataLocals)
	require.Equal(t, []int{g.index["p"], g.index["q"], g.index["whole"]}, g.dataOrder)
	require.True(t, g.readsResources)
	require.True(t, g.readsModules)
	require.Equal(t, []string{"x"}, g.siblings[g.index["m"]].modules)
	require.True(t, g.siblings[g.index["whole"]].opaque)
	require.True(t, g.siblings[g.index["p"]].opaque)
	require.Empty(t, g.cyclicData)
}

// numberChainSource declares n0 = 0 and each nN = n(N-1) + 1, in reverse, with
// a resource reading the last: every local is the same size, so evaluating
// the module costs the same per local whatever the chain's length.
func numberChainSource(length int) string {
	var b strings.Builder
	b.WriteString("locals {\n")
	for l := length - 1; l > 0; l-- {
		fmt.Fprintf(&b, "  n%d = local.n%d + 1\n", l, l-1)
	}
	fmt.Fprintf(&b, "  n0 = 0\n}\nresource \"aws_sqs_queue\" \"q\" { delay_seconds = local.n%d }\n", length-1)
	return b.String()
}

// Resolving a chain of locals declared out of order costs the same per local
// whatever its length: ns/local stays flat as the chain doubles.
func BenchmarkResolveLocalsChain(b *testing.B) {
	for _, length := range []int{50, 100, 200, 400, 800} {
		stack := filepath.Join(b.TempDir(), "stack")
		if err := os.MkdirAll(stack, 0o755); err != nil {
			b.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(stack, "main.tf"), []byte(numberChainSource(length)), 0o644); err != nil {
			b.Fatal(err)
		}
		b.Run(fmt.Sprintf("locals=%d", length), func(b *testing.B) {
			for b.Loop() {
				resources, _, _, err := New().EvaluateModule(context.Background(), stack, nil)
				if err != nil || len(resources) != 1 {
					b.Fatalf("resources = %d, err = %v", len(resources), err)
				}
			}
			b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N)/float64(length), "ns/local")
		})
	}
}

func TestEvaluateModule_SharedContextKeepsFilesystemRoots(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"a", "b"} {
		writeModule(t, root, name, map[string]string{
			"config.txt": name,
			"main.tf": `
variable "name" { type = string }
resource "aws_s3_bucket" "this" {
  bucket = var.name
  tags = {
    module = file("config.txt")
    root = file("${path.root}/config.txt")
  }
}
`,
		})
	}
	e := New()
	for _, name := range []string{"first", "second"} {
		stack := writeModule(t, root, name, map[string]string{
			"config.txt": name,
			"main.tf": fmt.Sprintf(`
module "a" {
  source = "../a"
  count = 2
  name = "%s-a-${count.index}"
}
module "b" {
  source = "../b"
  name = "%s-b"
}
`, name, name),
		})
		resources, _, _, err := e.EvaluateModule(context.Background(), stack, nil)
		require.NoError(t, err)
		require.Len(t, resources, 3)
		for _, r := range resources {
			module := r.CallChain[0].ModuleName
			require.Equal(t, module, r.Attributes["tags"].GetAttr("module").AsString())
			require.Equal(t, name, r.Attributes["tags"].GetAttr("root").AsString())
		}
		require.True(t, sharesStorage(resources[0].Attributes["tags"], resources[1].Attributes["tags"]),
			"instances in one directory and root share equal file-derived attributes")
	}
}

// Resource chains resolve through direct references and locals, with or
// without counted instances, independently of declaration order.
func TestEvaluateModule_BlockDependencies(t *testing.T) {
	for _, kind := range []string{"resources", "locals", "count"} {
		t.Run(kind, func(t *testing.T) {
			root := t.TempDir()
			for _, reverse := range []bool{false, true} {
				t.Run(fmt.Sprint(reverse), func(t *testing.T) {
					var source strings.Builder
					for pos := range 12 {
						i := pos
						if reverse {
							i = 11 - pos
						}
						value := `"resolved"`
						if i < 11 {
							value = fmt.Sprintf("r.n%02d.value", i+1)
						}
						meta := ""
						switch kind {
						case "locals":
							fmt.Fprintf(&source, "locals { v%02d = %s }\n", i, value)
							value = fmt.Sprintf("local.v%02d", i)
						case "count":
							meta = "count = 2\n"
							if i < 11 {
								value = fmt.Sprintf("r.n%02d[count.index].value", i+1)
							}
						}
						fmt.Fprintf(&source, "resource \"r\" \"n%02d\" {\n%svalue = %s\n}\n", i, meta, value)
					}
					result := "r.n00.value"
					if kind == "count" {
						result = "r.n00[1].value"
					}
					fmt.Fprintf(&source, "locals { result = %s }\noutput \"result\" { value = local.result }\n", result)
					dir := writeModule(t, root, fmt.Sprint(reverse), map[string]string{"main.tf": source.String()})
					rs, outputs, _, err := New().EvaluateModule(context.Background(), dir, nil)
					require.NoError(t, err)
					require.Equal(t, cty.StringVal("resolved"), outputs["result"])
					for _, r := range rs {
						require.Equal(t, cty.StringVal("resolved"), r.Attributes["value"])
					}
				})
			}
		})
	}
}

// Cycles have no final Terraform value. A fallback must not turn an invalid
// cyclic dependency into a concrete result, and independent blocks still run.
func TestEvaluateModule_BlockCycles(t *testing.T) {
	for name, source := range map[string]string{
		"resources": `resource "r" "a" { value = try(r.b.value,"fallback") }
resource "r" "b" { value = try(r.a.value,"fallback") }`,
		"data": `data "aws_ami" "x" { name = r.a.value }
resource "r" "a" { value = try(data.aws_ami.x.name,"fallback") }`,
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			source += `
resource "r" "independent" { value = "known" }
output "result" { value = try(r.a.value,"fallback") }
`
			dir := writeModule(t, root, "stack", map[string]string{"main.tf": source})
			resources, outputs, _, err := New().EvaluateModule(context.Background(), dir, nil)
			require.NoError(t, err)
			require.False(t, outputs["result"].IsKnown())
			a := findResource(t, resources, "r", "a")
			requireUnknown(t, a.Attributes, "value")
			independent := findResource(t, resources, "r", "independent")
			requireString(t, independent.Attributes, "value", "known")
		})
	}
}

// Provider-owned attributes absent from configuration remain unknown when
// referenced, while ordinary missing object keys retain HCL error semantics.
func TestEvaluateModule_ResourceAttributeAccess(t *testing.T) {
	for _, tc := range []struct {
		name, read string
		want       cty.Value
		can        cty.Value
	}{
		{"configured", `terraform_data.single.input.known`, cty.StringVal("configured"), cty.True},
		{"computed", `terraform_data.single.output`, cty.DynamicVal, cty.UnknownVal(cty.Bool)},
		{"local_alias", `local.alias.output`, cty.DynamicVal, cty.UnknownVal(cty.Bool)},
		{"chained_alias", `local.chained.output`, cty.DynamicVal, cty.UnknownVal(cty.Bool)},
		{"indexed_alias", `local.alias["output"]`, cty.DynamicVal, cty.UnknownVal(cty.Bool)},
		{"count_instance", `terraform_data.counted[0].output`, cty.DynamicVal, cty.UnknownVal(cty.Bool)},
		{"each_attribute_key", `terraform_data.keyed.a.output`, cty.DynamicVal, cty.UnknownVal(cty.Bool)},
		{"each_missing_key", `terraform_data.keyed.missing`, cty.StringVal("fallback"), cty.False},
		{"each_instance", `terraform_data.keyed["a"].output`, cty.DynamicVal, cty.UnknownVal(cty.Bool)},
		{"singleton_splat", `terraform_data.single[*].output`, cty.DynamicVal, cty.UnknownVal(cty.Bool)},
		{"splat", `terraform_data.counted[*].output`, cty.DynamicVal, cty.UnknownVal(cty.Bool)},
		{"ordinary_object", `local.object.missing`, cty.StringVal("fallback"), cty.False},
		{"nested_object", `terraform_data.single.input.missing`, cty.StringVal("fallback"), cty.False},
		{"count_meta_argument", `terraform_data.counted[0].count`, cty.StringVal("fallback"), cty.False},
		{"for_each_meta_argument", `terraform_data.keyed["a"].for_each`, cty.StringVal("fallback"), cty.False},
		{"provider_meta_argument", `terraform_data.single.provider`, cty.StringVal("fallback"), cty.False},
		{"lifecycle_meta_block", `terraform_data.single.lifecycle`, cty.StringVal("fallback"), cty.False},
		{"missing_instance", `terraform_data.counted[9].output`, cty.StringVal("fallback"), cty.False},
		{"configured_null", `terraform_data.single.input.empty`, cty.NullVal(cty.DynamicPseudoType), cty.True},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := `
resource "terraform_data" "single" { input = { known = "configured", empty = null } }
resource "terraform_data" "counted" { count = 2 }
resource "terraform_data" "keyed" { for_each = {a = true} }
locals {
 alias = terraform_data.single
 chained = local.alias
 object = {known = "configured"}
}
resource "terraform_data" "result" {
 input = { value = try(` + tc.read + `, "fallback"), readable = can(` + tc.read + `) }
}
`
			resources := evaluateRoot(t, context.Background(), source)
			result := resources["/terraform_data.result"].Attributes["input"]
			if tc.want.IsKnown() {
				require.True(t, tc.want.RawEquals(result.GetAttr("value")), "got %s", result.GoString())
			} else {
				require.False(t, result.GetAttr("value").IsKnown(), result.GoString())
			}
			require.True(t, tc.can.RawEquals(result.GetAttr("readable")), "got %s", result.GoString())
			require.NotContains(t, resources["/terraform_data.single"].Attributes, "output", "reference-only attributes must not become written configuration")
		})
	}
}

// Result collection preserves call and instance order, emitting each available
// declaration prefix and releasing its buffered slices as soon as it completes.
func TestModuleCallResources(t *testing.T) {
	for _, order := range [][]int{nil, {0, 1, 2, 3}, {0, 2, 1, 3}, {3, 2, 1, 0}, {1, 0, 3, 2}} {
		t.Run(fmt.Sprint(order), func(t *testing.T) {
			r := newModuleCallResources[ResolvedResource](order)
			sequence := order
			if sequence == nil {
				sequence = []int{0, 1, 2, 3}
			}
			complete := make([]bool, len(sequence))
			prefix := 0
			for _, call := range sequence {
				// Call 1 is empty, as with a skipped call or a zero count.
				if call != 1 {
					for instance := range 3 {
						r.add(call, []ResolvedResource{{Name: fmt.Sprintf("%d:%d", call, instance)}})
						if r.pending != nil && call == r.next {
							require.Empty(t, r.pending[call].instances)
						}
					}
				}
				r.finish(call)
				complete[call] = true
				for prefix < len(complete) && complete[prefix] {
					prefix++
				}
				want := []string{}
				for c := range prefix {
					if c != 1 {
						for i := range 3 {
							want = append(want, fmt.Sprintf("%d:%d", c, i))
						}
					}
					if r.pending != nil {
						require.Empty(t, r.pending[c].instances)
					}
				}
				got := []string{}
				for _, resource := range r.values() {
					got = append(got, resource.Name)
				}
				require.Equal(t, want, got)
			}
		})
	}
}

func TestNativePolicyValueReads(t *testing.T) {
	value := cty.ObjectVal(map[string]cty.Value{
		"unknown_scalar": cty.UnknownVal(cty.String), "nonnull_scalar": cty.UnknownVal(cty.String).RefineNotNull(),
		"dynamic":    cty.DynamicVal,
		"known_list": cty.ListVal([]cty.Value{cty.StringVal("value"), cty.NullVal(cty.String), cty.UnknownVal(cty.String)}),
		"known_map":  cty.MapVal(map[string]cty.Value{"present": cty.StringVal("value"), "null": cty.NullVal(cty.String), "unknown": cty.UnknownVal(cty.String)}),
		"null":       cty.NullVal(cty.String), "flag": cty.False, "number": cty.MustParseNumberVal("123456789012345678901234567890"),
		"object":         cty.ObjectVal(map[string]cty.Value{"0": cty.StringVal("key")}),
		"list":           cty.TupleVal([]cty.Value{cty.StringVal("index"), cty.DynamicVal}),
		"unknown":        cty.UnknownVal(cty.Object(map[string]cty.Type{"field": cty.String})),
		"nonnull_object": cty.UnknownVal(cty.Object(map[string]cty.Type{"field": cty.String})).RefineNotNull(),
		"map":            cty.UnknownVal(cty.Map(cty.String)), "set": cty.SetVal([]cty.Value{cty.StringVal("a")}),
		"bounded_list":      cty.UnknownVal(cty.List(cty.String)).Refine().NotNull().CollectionLengthLowerBound(1).CollectionLengthUpperBound(2).NewValue(),
		"nullable_list":     cty.UnknownVal(cty.List(cty.String)).Refine().CollectionLengthLowerBound(1).CollectionLengthUpperBound(2).NewValue(),
		"positive_infinity": cty.PositiveInfinity, "negative_infinity": cty.NegativeInfinity,
		"nonempty_map":       cty.UnknownVal(cty.Map(cty.String)).Refine().NotNull().CollectionLengthLowerBound(1).NewValue(),
		"empty_map":          cty.UnknownVal(cty.Map(cty.String)).Refine().NotNull().CollectionLengthUpperBound(0).NewValue(),
		"nullable_empty_map": cty.UnknownVal(cty.Map(cty.String)).Refine().CollectionLengthUpperBound(0).NewValue(),
	})
	for _, test := range []struct {
		name                        string
		path                        policy.Path
		state                       policy.State
		want                        any
		maybe, nonNull, unsupported bool
	}{
		{"present null", policy.Path{policy.Key("null")}, policy.Null, nil, false, false, false},
		{"present false", policy.Path{policy.Key("flag")}, policy.Known, false, false, true, false},
		{"number precision", policy.Path{policy.Key("number")}, policy.Known, json.Number("123456789012345678901234567890"), false, true, false},
		{"absent", policy.Path{policy.Key("missing")}, policy.Absent, nil, false, false, false},
		{"null descendants", policy.Path{policy.Key("null"), policy.Key("x")}, policy.Absent, nil, false, false, false},
		{"numeric key", policy.Path{policy.Key("object"), policy.Key("0")}, policy.Known, "key", false, true, false},
		{"numeric index", policy.Path{policy.Key("list"), policy.Index(0)}, policy.Known, "index", false, true, false},
		{"unknown element", policy.Path{policy.Key("list"), policy.Index(1)}, policy.Unknown, nil, false, false, false},
		{"unknown ancestor nullable", policy.Path{policy.Key("unknown"), policy.Key("field")}, policy.Unknown, nil, true, false, false},
		{"unknown ancestor nonnull", policy.Path{policy.Key("nonnull_object"), policy.Key("field")}, policy.Unknown, nil, false, false, false},
		{"unknown ancestor absent attribute", policy.Path{policy.Key("unknown"), policy.Key("missing")}, policy.Absent, nil, false, false, false},
		{"unknown map presence", policy.Path{policy.Key("map"), policy.Key("field")}, policy.Unknown, nil, true, false, false},
		{"nonempty map key presence", policy.Path{policy.Key("nonempty_map"), policy.Key("field")}, policy.Unknown, nil, true, false, false},
		{"empty map key absence", policy.Path{policy.Key("empty_map"), policy.Key("field")}, policy.Absent, nil, false, false, false},
		{"nullable empty map key absence", policy.Path{policy.Key("nullable_empty_map"), policy.Key("field")}, policy.Absent, nil, false, false, false},
		{"list required member", policy.Path{policy.Key("bounded_list"), policy.Index(0)}, policy.Unknown, nil, false, false, false},
		{"list optional member", policy.Path{policy.Key("bounded_list"), policy.Index(1)}, policy.Unknown, nil, true, false, false},
		{"list excluded member", policy.Path{policy.Key("bounded_list"), policy.Index(2)}, policy.Absent, nil, false, false, false},
		{"nullable list required member", policy.Path{policy.Key("nullable_list"), policy.Index(0)}, policy.Unknown, nil, true, false, false},
		{"nullable list excluded member", policy.Path{policy.Key("nullable_list"), policy.Index(2)}, policy.Absent, nil, false, false, false},
		{"unknown nullable scalar", policy.Path{policy.Key("unknown_scalar")}, policy.Unknown, nil, false, false, false},
		{"unknown nonnull scalar", policy.Path{policy.Key("nonnull_scalar")}, policy.Unknown, nil, false, true, false},
		{"known list present", policy.Path{policy.Key("known_list"), policy.Index(0)}, policy.Known, "value", false, true, false},
		{"known list null", policy.Path{policy.Key("known_list"), policy.Index(1)}, policy.Null, nil, false, false, false},
		{"known list unknown", policy.Path{policy.Key("known_list"), policy.Index(2)}, policy.Unknown, nil, false, false, false},
		{"known list absent", policy.Path{policy.Key("known_list"), policy.Index(3)}, policy.Absent, nil, false, false, false},
		{"known map present", policy.Path{policy.Key("known_map"), policy.Key("present")}, policy.Known, "value", false, true, false},
		{"known map null", policy.Path{policy.Key("known_map"), policy.Key("null")}, policy.Null, nil, false, false, false},
		{"known map unknown", policy.Path{policy.Key("known_map"), policy.Key("unknown")}, policy.Unknown, nil, false, false, false},
		{"known map absent", policy.Path{policy.Key("known_map"), policy.Key("missing")}, policy.Absent, nil, false, false, false},
		{"dynamic property", policy.Path{policy.Key("dynamic"), policy.Key("field")}, policy.Unknown, nil, true, false, false},
		{"dynamic index", policy.Path{policy.Key("dynamic"), policy.Index(0)}, policy.Unknown, nil, true, false, false},
		{"whole unknown object", policy.Path{policy.Key("unknown")}, policy.Invalid, nil, false, false, true},
		{"positive infinity", policy.Path{policy.Key("positive_infinity")}, policy.Invalid, nil, false, false, true},
		{"negative infinity", policy.Path{policy.Key("negative_infinity")}, policy.Invalid, nil, false, false, true},
		{"whole object", policy.Path{policy.Key("object")}, policy.Invalid, nil, false, false, true},
		{"set index", policy.Path{policy.Key("set"), policy.Index(0)}, policy.Invalid, nil, false, false, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := ReadValue(value, test.path)
			_, jsonErr := json.Marshal(got)
			require.NoError(t, jsonErr)
			if test.unsupported {
				var unsupported *policy.Unsupported
				require.ErrorAs(t, err, &unsupported)
				require.Zero(t, got)
				return
			}
			require.NoError(t, err)
			require.Equal(t, test.state, got.State)
			require.Equal(t, test.want, got.Value)
			require.Equal(t, test.maybe, got.MaybeAbsent)
			require.Equal(t, test.nonNull, got.NonNull)
		})
	}
	_, err := ReadValue(cty.NilVal, nil)
	require.Error(t, err)

	t.Run("evaluation unit inventory", func(t *testing.T) {
		failure := errors.New("native evaluation failed")
		subjects := map[string]ValueSubject{
			"b": {Kind: "resource", Type: "bucket", Value: cty.True},
			"a": {Kind: "resource", Type: "bucket", Err: failure},
		}
		reader := NewValueReader(subjects, true)
		delete(subjects, "b")
		ids, err := reader.Entities("resource", "bucket")
		require.NoError(t, err)
		require.Equal(t, []string{"a", "b"}, ids)
		// Returned inventories are owned by the caller, independently of the snapshot.
		ids[0] = "local-change"
		ids = append(ids, "local-addition")
		ids = ids[:0]
		ids = append(ids, "local-filter")
		require.Equal(t, []string{"local-filter"}, ids)
		fresh, err := reader.Entities("resource", "bucket")
		require.NoError(t, err)
		require.Equal(t, []string{"a", "b"}, fresh)
		for _, name := range []string{"left", "right"} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				owned, err := reader.Entities("resource", "bucket")
				require.NoError(t, err)
				owned[0] = name
				owned = append(owned, name)
				require.Len(t, owned, 3)
			})
		}
		require.NoError(t, reader.CheckSubject("b"))
		got, err := reader.Read("b", nil)
		require.NoError(t, err)
		require.Equal(t, true, got.Value)
		_, err = reader.Read("a", nil)
		require.ErrorIs(t, err, failure)
		_, err = reader.Read("unregistered", nil)
		require.Error(t, err)
		require.Error(t, reader.CheckSubject("unregistered"))
		_, err = NewValueReader(nil, false).Entities("resource", "bucket")
		var unsupported *policy.Unsupported
		require.ErrorAs(t, err, &unsupported)
		otherRoot := NewValueReader(map[string]ValueSubject{"b": {Kind: "resource", Type: "bucket", Value: cty.False}}, true)
		got, err = otherRoot.Read("b", nil)
		require.NoError(t, err)
		require.Equal(t, false, got.Value)
	})
}

func TestEvaluateModule_FunctionFilesystem(t *testing.T) {
	for _, backend := range []string{"memory", "disk"} {
		t.Run(backend, func(t *testing.T) {
			dir := t.TempDir()
			source := `output "content" {value=file("${path.module}/payload.txt")}
output "template" {value=templatefile("${path.module}/message.tftpl",{value="value"})}
output "hash" {value=filesha256("${path.module}/payload.txt")}
output "files" {value=join(",",sort(tolist(fileset(path.module,"*.txt"))))}
output "host_only" {value=try(file("${path.module}/host-only.txt"),"caught")}
output "exists" {value=fileexists("${path.module}/host-only.txt")}
output "missing" {value=try(file("${path.module}/missing.txt"),"caught")}`
			disk := map[string]string{"main.tf": source, "payload.txt": "host", "host-only.txt": "host-only", "message.tftpl": "host ${value}"}
			for name, content := range disk {
				require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(content), 0600))
			}
			var fsys vfs.FS = vfs.DiskFS{}
			content, template, files, hostOnly, exists := "host", "host value", "host-only.txt,payload.txt", "host-only", cty.True
			if backend == "memory" {
				fsys = vfs.NewMemFS(map[string][]byte{
					filepath.Join(dir, "main.tf"):       []byte(source),
					filepath.Join(dir, "payload.txt"):   []byte("owned"),
					filepath.Join(dir, "message.tftpl"): []byte("owned ${value}"),
				})
				content, template, files, hostOnly, exists = "owned", "owned value", "payload.txt", "caught", cty.False
			}
			evaluator := NewWithFS(fsys)
			for _, phase := range []string{"initial", "fork", "reset", "reset fork"} {
				t.Run(phase, func(t *testing.T) {
					current := evaluator
					switch phase {
					case "fork", "reset fork":
						current = evaluator.Fork()
					case "reset":
						evaluator.ReleaseCaches()
					}
					_, outputs, _, err := current.EvaluateModule(context.Background(), dir, nil)
					require.NoError(t, err)
					expected := map[string]cty.Value{
						"content": cty.StringVal(content), "template": cty.StringVal(template),
						"hash":  cty.StringVal(fmt.Sprintf("%x", sha256.Sum256([]byte(content)))),
						"files": cty.StringVal(files), "host_only": cty.StringVal(hostOnly),
						"exists": exists, "missing": cty.StringVal("caught"),
					}
					for name, want := range expected {
						require.True(t, want.RawEquals(outputs[name]), "%s: got %#v want %#v", name, outputs[name], want)
					}
				})
			}
		})
	}
}

func TestEvaluateModule_SkipRootResourcesChildParity(t *testing.T) {
	tests := []struct {
		name      string
		rootFiles map[string]string
		modFiles  map[string]string
		wantAttr  string
		wantVal   string
	}{
		{
			name: "independent root resources",
			modFiles: map[string]string{
				"main.tf": `
variable "bucket_name" { type = string }
resource "aws_s3_bucket" "b" { bucket = var.bucket_name }
`,
			},
			rootFiles: map[string]string{
				"main.tf":      "module \"storage\" {\n  source = \"../mod\"\n  bucket_name = \"my-bucket\"\n}\n",
				"resources.tf": "resource \"aws_vpc\" \"unused\" {\n  cidr_block = \"10.0.0.0/16\"\n}\n",
			},
			wantAttr: "bucket",
			wantVal:  "my-bucket",
		},
		{
			name: "root resource referenced by module call",
			modFiles: map[string]string{
				"main.tf": `
variable "cidr" { type = string }
resource "aws_subnet" "s" { cidr_block = var.cidr }
`,
			},
			rootFiles: map[string]string{
				"main.tf": "module \"net\" {\n  source = \"../mod\"\n  cidr = aws_vpc.main.cidr_block\n}\n",
				"vpc.tf":  "resource \"aws_vpc\" \"main\" {\n  cidr_block = \"10.42.0.0/16\"\n}\n",
			},
			wantAttr: "cidr_block",
			wantVal:  "10.42.0.0/16",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tmp := t.TempDir()
			writeModule(t, tmp, "mod", tt.modFiles)
			root := writeModule(t, tmp, "root", tt.rootFiles)

			fullEval := New()
			fullRes, _, fullDirs, err := fullEval.EvaluateModule(context.Background(), root, nil)
			require.NoError(t, err)

			skipEval := New()
			skipEval.SetSkipRootResources(true)
			skipRes, _, skipDirs, err := skipEval.EvaluateModule(context.Background(), root, nil)
			require.NoError(t, err)

			var expectedChild []ResolvedResource
			for _, r := range fullRes {
				if r.ModuleAddress != "" {
					expectedChild = append(expectedChild, r)
				}
			}
			require.Len(t, skipRes, len(expectedChild))
			require.Equal(t, tt.wantVal, skipRes[0].Attributes[tt.wantAttr].AsString())
			require.Equal(t, fullDirs, skipDirs)

			fullEval.SetSkipRootResources(true)
			cachedRes, _, _, err := fullEval.EvaluateModule(t.Context(), root, nil)
			require.NoError(t, err)
			require.Len(t, cachedRes, len(expectedChild), "the full root cache must not override skip mode")
		})
	}
}

func TestEvaluateModule_RuntimeFunctionsStayUnknown(t *testing.T) {
	dir := writeModule(t, t.TempDir(), "m", map[string]string{"main.tf": `
resource "aws_s3_bucket" "this" {
  acl     = can(uuid()) ? "public-read" : "private"
  created = try(timestamp(), "never")
  hash    = bcrypt("secret")
}

resource "aws_s3_bucket" "known" {
  not_null   = try(uuid() != null, true) ? "public-read" : "private"
  bad_rsa    = try(rsadecrypt("!", "invalid"), "public-read")
  bad_bcrypt = try(bcrypt("s", 10, 10), "public-read")
}
`})
	resources, _, _, err := New().EvaluateModule(context.Background(), dir, nil)
	if err != nil {
		t.Fatalf("EvaluateModule: %v", err)
	}
	r := findResource(t, resources, "aws_s3_bucket", "this")
	for _, name := range []string{"acl", "created", "hash"} {
		v, ok := r.Attributes[name]
		if !ok {
			t.Fatalf("attribute %s missing", name)
		}
		if v.IsWhollyKnown() {
			t.Fatalf("attribute %s = %#v, want unknown: the function only has a value when Terraform runs", name, v)
		}
	}
	// What Terraform knows about these calls without running them.
	known := findResource(t, resources, "aws_s3_bucket", "known")
	for _, name := range []string{"not_null", "bad_rsa", "bad_bcrypt"} {
		if v := known.Attributes[name]; !v.RawEquals(cty.StringVal("public-read")) {
			t.Fatalf("attribute %s = %#v, want \"public-read\" as Terraform", name, v)
		}
	}
}

func TestSetRootResourceFilter_PrunesUntargetedLeavesAndRetainsDeps(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "main.tf"), []byte(`
resource "null_resource" "unused_leaf" {
  triggers = { a = "b" }
}
resource "random_id" "dep" {
  byte_length = 4
}
resource "aws_s3_bucket" "target" {
  bucket = "b-${random_id.dep.byte_length}"
}
data "aws_iam_policy_document" "base" {
  statement {
    actions   = ["s3:GetObject"]
    resources = ["*"]
  }
}
data "aws_iam_policy_document" "combined" {
  source_policy_documents = [data.aws_iam_policy_document.base.json]
}
`), 0o600))

	eval := New()
	eval.SetRootResourceFilter(func(typ string) bool { return typ == "aws_s3_bucket" })
	resources, _, _, err := eval.EvaluateModule(context.Background(), dir, nil)
	require.NoError(t, err)

	has := func(typ, name string, data bool) bool {
		for i := range resources {
			if resources[i].Type == typ && resources[i].Name == name && resources[i].Data == data {
				return true
			}
		}
		return false
	}
	require.True(t, has("aws_s3_bucket", "target", false), "targeted resource must be evaluated")
	require.True(t, has("random_id", "dep", false), "transitive dependency of targeted resource must be retained")
	require.True(t, has("aws_iam_policy_document", "combined", true), "data-to-data reader must be retained")
	require.False(t, has("null_resource", "unused_leaf", false), "untargeted leaf resource must be pruned")

	// Changing the filter invalidates cached root evaluation.
	eval.SetRootResourceFilter(func(typ string) bool { return typ == "null_resource" })
	resources2, _, _, err := eval.EvaluateModule(context.Background(), dir, nil)
	require.NoError(t, err)
	foundLeaf := false
	for i := range resources2 {
		if resources2[i].Type == "null_resource" && resources2[i].Name == "unused_leaf" {
			foundLeaf = true
		}
	}
	require.True(t, foundLeaf, "changing root resource filter must invalidate cached root evaluation")

	t.Run("retains provider, output, module, file-input, local-indirected, and overridden roots", func(t *testing.T) {
		root := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(root, "custom.tfvars"), []byte(`file_tag = "selected"`+"\n"), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(root, "selected.tf"), []byte(`
// kics_terraform_vars: custom.tfvars
resource "null_resource" "for_file_input" { triggers = { t = var.file_tag } }
`), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(root, "main.tf"), []byte(`
variable "file_tag" { default = "default" }
resource "random_id" "for_provider" { byte_length = 2 }
resource "random_id" "for_output" { byte_length = 3 }
resource "random_id" "for_module" { byte_length = 4 }
resource "null_resource" "unused_leaf" { triggers = { a = "b" } }
locals {
  mod_len = random_id.for_module.byte_length
}
provider "aws" {
  region = "us-east-${random_id.for_provider.byte_length}"
}
module "remote_stub" {
  source = "terraform-aws-modules/s3-bucket/aws"
  len    = local.mod_len
}
output "out_len" {
  value = random_id.for_output.byte_length
}
`), 0o600))

		ev := New()
		ev.SetRootResourceFilter(func(typ string) bool { return typ == "aws_s3_bucket" })
		res, outs, _, evalErr := ev.EvaluateModule(context.Background(), root, nil)
		require.NoError(t, evalErr)
		hasSeed := func(typ, name string) bool {
			for i := range res {
				if res[i].Type == typ && res[i].Name == name {
					return true
				}
			}
			return false
		}
		require.True(t, hasSeed("random_id", "for_provider"), "provider dependency must be retained")
		require.True(t, hasSeed("random_id", "for_output"), "output dependency must be retained")
		require.True(t, hasSeed("random_id", "for_module"), "local-indirected module argument dependency must be retained")
		require.True(t, hasSeed("null_resource", "for_file_input"), "file-input resource must be retained")
		require.False(t, hasSeed("null_resource", "unused_leaf"), "untargeted leaf must still be pruned")
		require.True(t, outs["out_len"].Equals(cty.NumberIntVal(3)).True())

		// Adding an override file disables root pruning so overridden blocks stay live.
		require.NoError(t, os.WriteFile(filepath.Join(root, "override.tf"), []byte(`
resource "null_resource" "unused_leaf" { triggers = { a = "overridden" } }
`), 0o600))
		evOverride := New()
		evOverride.SetRootResourceFilter(func(typ string) bool { return typ == "aws_s3_bucket" })
		resOverride, _, _, errOverride := evOverride.EvaluateModule(context.Background(), root, nil)
		require.NoError(t, errOverride)
		foundOverridden := false
		for i := range resOverride {
			if resOverride[i].Type == "null_resource" && resOverride[i].Name == "unused_leaf" {
				foundOverridden = true
			}
		}
		require.True(t, foundOverridden, "roots with override files must disable leaf pruning")
	})
}

func TestEvaluateModule_RefusedFileReadsStayUnknown(t *testing.T) {
	base := t.TempDir()
	if err := os.WriteFile(filepath.Join(base, "outside.txt"), []byte("public-read"), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := writeModule(t, base, "m", map[string]string{"main.tf": `
resource "aws_s3_bucket" "refused" {
  tried = try(file("../outside.txt"), "private")
  can   = can(file("../outside.txt")) ? "public-read" : "private"
}

resource "aws_s3_bucket" "missing" {
  acl = try(file("nope.txt"), "public-read")
}
`})
	resources, _, _, err := New().EvaluateModule(context.Background(), dir, nil)
	if err != nil {
		t.Fatalf("EvaluateModule: %v", err)
	}
	// Terraform reads the file, so the scanner must not pick the fallback.
	refused := findResource(t, resources, "aws_s3_bucket", "refused")
	for _, name := range []string{"tried", "can"} {
		if v, ok := refused.Attributes[name]; !ok || v.IsWhollyKnown() {
			t.Fatalf("attribute %s = %#v, want unknown", name, v)
		}
	}
	// A missing file is an error in Terraform too, so try() falls back.
	missing := findResource(t, resources, "aws_s3_bucket", "missing")
	if v := missing.Attributes["acl"]; !v.RawEquals(cty.StringVal("public-read")) {
		t.Fatalf("acl = %#v, want the fallback", v)
	}
}

func TestEvaluator_ScopeComplete(t *testing.T) {
	t.Run("complete root and resolved local child", func(t *testing.T) {
		root := t.TempDir()
		writeModule(t, root, "mod", map[string]string{
			"main.tf": `resource "aws_s3_bucket" "child" { bucket = "ok" }`,
		})
		stack := writeModule(t, root, "stack", map[string]string{
			"main.tf": `module "m" { source = "../mod" }`,
		})
		e := New()
		_, _, _, err := e.EvaluateModule(t.Context(), stack, nil)
		require.NoError(t, err)
		require.True(t, e.ScopeComplete())
		require.True(t, e.ParseComplete())
	})

	t.Run("incomplete when a sibling file has a syntax error", func(t *testing.T) {
		stack := writeModule(t, t.TempDir(), "stack", map[string]string{
			"main.tf":   `resource "aws_s3_bucket" "ok" { bucket = "ok" }`,
			"broken.tf": `resource "aws_s3_bucket" "bad" { bucket = `,
		})
		e := New()
		resources, _, _, err := e.EvaluateModule(t.Context(), stack, nil)
		require.NoError(t, err)
		require.Len(t, resources, 1)
		require.False(t, e.ScopeComplete())
		require.False(t, e.ParseComplete())
	})

	// An unresolved module leaves the scope incomplete only when the call can
	// have instances: one that provably expands to none contributes nothing.
	for _, tc := range []struct {
		name, expansion string
		wantComplete    bool
	}{
		{name: "single instance"},
		{name: "known count", expansion: "count = 2"},
		{name: "unknown count", expansion: "count = var.n"},
		{name: "unknown for_each", expansion: "for_each = var.names"},
		{name: "zero count", expansion: "count = 0", wantComplete: true},
		{name: "empty for_each", expansion: "for_each = toset([])", wantComplete: true},
		{name: "conditional count resolving to zero", expansion: "count = false ? 1 : 0", wantComplete: true},
	} {
		t.Run("unresolved remote module with "+tc.name, func(t *testing.T) {
			stack := writeModule(t, t.TempDir(), "stack", map[string]string{
				"main.tf": `variable "n" {}
variable "names" {}
module "remote" {
  source = "terraform-aws-modules/s3-bucket/aws"
  ` + tc.expansion + `
}`,
			})
			e := New()
			_, _, _, err := e.EvaluateModule(t.Context(), stack, nil)
			require.NoError(t, err)
			require.Equal(t, tc.wantComplete, e.ScopeComplete())
			require.True(t, e.ParseComplete(), "a module the scan does not have is no parse failure")
		})
	}

	t.Run("a child module's parse failure propagates through the cache", func(t *testing.T) {
		root := t.TempDir()
		writeModule(t, root, "child", map[string]string{
			"main.tf":   `resource "aws_s3_bucket" "ok" { bucket = "ok" }`,
			"broken.tf": `resource "aws_s3_bucket" "bad" { bucket = `,
		})
		stackA := writeModule(t, root, "stack-a", map[string]string{
			"main.tf": `module "c" { source = "../child" }`,
		})
		stackB := writeModule(t, root, "stack-b", map[string]string{
			"main.tf": `module "c" { source = "../child" }`,
		})
		e := New()
		for _, stack := range []string{stackA, stackB} {
			_, _, _, err := e.EvaluateModule(t.Context(), stack, nil)
			require.NoError(t, err)
			require.False(t, e.ParseComplete(), stack)
		}
	})

	t.Run("incomplete propagates through cached child module", func(t *testing.T) {
		root := t.TempDir()
		writeModule(t, root, "child", map[string]string{
			"main.tf": `module "remote" { source = "terraform-aws-modules/vpc/aws" }`,
		})
		stackA := writeModule(t, root, "stack-a", map[string]string{
			"main.tf": `module "c" { source = "../child" }`,
		})
		stackB := writeModule(t, root, "stack-b", map[string]string{
			"main.tf": `module "c" { source = "../child" }`,
		})
		e := New()
		_, _, _, err := e.EvaluateModule(t.Context(), stackA, nil)
		require.NoError(t, err)
		require.False(t, e.ScopeComplete())
		_, _, _, err = e.EvaluateModule(t.Context(), stackB, nil)
		require.NoError(t, err)
		require.False(t, e.ScopeComplete(), "second caller hitting cache must still observe incomplete child scope")
	})

	t.Run("incomplete when skip-root-resources encounters malformed sibling file", func(t *testing.T) {
		root := t.TempDir()
		writeModule(t, root, "mod", map[string]string{
			"main.tf": `resource "aws_s3_bucket" "child" { bucket = "ok" }`,
		})
		stack := writeModule(t, root, "stack", map[string]string{
			"main.tf":   `module "m" { source = "../mod" }`,
			"broken.tf": `resource "aws_s3_bucket" "bad" { bucket = `,
		})
		e := New()
		e.SetSkipRootResources(true)
		_, _, _, err := e.EvaluateModule(t.Context(), stack, nil)
		require.NoError(t, err)
		require.False(t, e.ScopeComplete())
	})
}

func TestEvaluator_ProviderResolution(t *testing.T) {
	root := t.TempDir()
	writeModule(t, root, "child", map[string]string{
		"main.tf": `
resource "aws_s3_bucket" "in_child" {
  bucket = "child-bucket"
}
`,
	})
	stack := writeModule(t, root, "stack", map[string]string{
		"variables.tf": `
variable "team" { default = "platform" }
variable "west_team" { default = "west-sec" }
`,
		"providers.tf": `
provider "aws" {
  region = "us-east-1"
  default_tags {
    tags = { Team = var.team }
  }
}
provider "aws" {
  alias  = "west"
  region = "us-west-2"
  default_tags {
    tags = { Team = var.west_team }
  }
}
`,
		"main.tf": `
resource "aws_s3_bucket" "default_region" {
  bucket = "east"
}
resource "aws_s3_bucket" "west_region" {
  provider = aws.west
  bucket   = "west"
}
module "sub" {
  source    = "../child"
  providers = { aws = aws.west }
}
`,
	})

	e := New()
	resources, _, _, err := e.EvaluateModule(t.Context(), stack, nil)
	require.NoError(t, err)
	require.Len(t, e.RootProviders(), 2)

	east := findResource(t, resources, "aws_s3_bucket", "default_region")
	require.NotNil(t, east.Provider)
	require.Equal(t, "aws", east.Provider.Key())
	require.Equal(t, cty.StringVal("us-east-1"), east.Provider.Attributes["region"])

	west := findResource(t, resources, "aws_s3_bucket", "west_region")
	require.NotNil(t, west.Provider)
	require.Equal(t, "aws.west", west.Provider.Key())
	require.Equal(t, cty.StringVal("us-west-2"), west.Provider.Attributes["region"])

	child := findResource(t, resources, "aws_s3_bucket", "in_child")
	require.NotNil(t, child.Provider)
	require.Equal(t, "aws.west", child.Provider.Key())

	// Repeated evaluation hitting the cache must preserve RootProviders and Provider bindings.
	cachedResources, _, _, err := e.EvaluateModule(t.Context(), stack, nil)
	require.NoError(t, err)
	require.Len(t, e.RootProviders(), 2)
	cachedChild := findResource(t, cachedResources, "aws_s3_bucket", "in_child")
	require.NotNil(t, cachedChild.Provider)
	require.Equal(t, "aws.west", cachedChild.Provider.Key())

	t.Run("dynamic blocks, file-selected vars, and filtered data dependencies in providers", func(t *testing.T) {
		dir := writeModule(t, t.TempDir(), "stack", map[string]string{
			"selected.tfvars": `region = "eu-central-1"`,
			"variables.tf": `
variable "region" { default = "us-east-1" }
variable "add_tags" { default = true }
`,
			"providers.tf": `// kics_terraform_vars: selected.tfvars
provider "aws" {
  region = var.region
  dynamic "default_tags" {
    for_each = var.add_tags ? [1] : []
    content {
      tags = { Team = "sec" }
    }
  }
  assume_role {
    policy = data.aws_iam_policy_document.session.json
  }
}
`,
			"main.tf": `
data "aws_iam_policy_document" "session" {
  statement {
    actions   = ["s3:GetObject"]
    resources = ["*"]
  }
}
resource "aws_s3_bucket" "this" {
  bucket = "app"
}
`,
		})
		ev := New()
		ev.SetRootResourceFilter(func(typ string) bool { return typ == "aws_s3_bucket" })
		_, _, _, evalErr := ev.EvaluateModule(t.Context(), dir, nil)
		require.NoError(t, evalErr)
		require.Len(t, ev.RootProviders(), 1)
		doc := ProviderToDocument(t.Context(), ev.RootProviders()[0])
		require.Equal(t, "eu-central-1", doc["region"])
		dt, ok := doc["default_tags"].(map[string]interface{})
		require.True(t, ok, "dynamic default_tags must expand into provider document, got %#v", doc["default_tags"])
		require.Equal(t, map[string]interface{}{"Team": "sec"}, dt["tags"])
		ar, ok := doc["assume_role"].(map[string]interface{})
		require.True(t, ok)
		require.Contains(t, ar["policy"], `"Action":"s3:GetObject"`)
	})

	t.Run("child module provider overrides inherited root provider across cache reuse", func(t *testing.T) {
		dir := t.TempDir()
		writeModule(t, dir, "eu-mod", map[string]string{
			"main.tf": `
provider "aws" {
  region = "eu-west-1"
}
resource "aws_s3_bucket" "local_prov" {
  bucket = "eu-bucket"
}
`,
		})
		stack := writeModule(t, dir, "stack", map[string]string{
			"main.tf": `
provider "aws" {
  region = "us-east-1"
}
module "first" {
  source = "../eu-mod"
}
module "second" {
  source = "../eu-mod"
}
`,
		})
		ev := New()
		res, _, _, evalErr := ev.EvaluateModule(t.Context(), stack, nil)
		require.NoError(t, evalErr)
		seen := 0
		for _, r := range res {
			if r.Name == "local_prov" {
				require.NotNil(t, r.Provider)
				require.Equal(t, cty.StringVal("eu-west-1"), r.Provider.Attributes["region"], "child module provider must win at %s", r.ModuleAddress)
				seen++
			}
		}
		require.Equal(t, 2, seen, "both first and cached second module calls must bind child provider")
	})

	t.Run("nested module with dotted for_each key inherits parent provider", func(t *testing.T) {
		dir := t.TempDir()
		writeModule(t, dir, "leaf", map[string]string{
			"main.tf": `resource "aws_s3_bucket" "leaf_bucket" { bucket = "leaf" }`,
		})
		writeModule(t, dir, "parent", map[string]string{
			"main.tf": `
provider "aws" { region = "eu-west-1" }
module "child" {
  for_each = toset(["a.module.b"])
  source   = "../leaf"
}
`,
		})
		stack := writeModule(t, dir, "stack", map[string]string{
			"main.tf": `
provider "aws" { region = "us-east-1" }
module "outer" { source = "../parent" }
`,
		})
		ev := New()
		res, _, _, evalErr := ev.EvaluateModule(t.Context(), stack, nil)
		require.NoError(t, evalErr)
		leaf := findResource(t, res, "aws_s3_bucket", "leaf_bucket")
		require.NotNil(t, leaf.Provider)
		require.Equal(t, cty.StringVal("eu-west-1"), leaf.Provider.Attributes["region"])
	})
}

func TestEvaluator_RootResourceFilterSkipsUntargetedLeavesKeepsDeps(t *testing.T) {
	stack := writeModule(t, t.TempDir(), "stack", map[string]string{
		"main.tf": `
resource "random_id" "unused_leaf" {
  byte_length = 8
}
resource "random_id" "bucket_suffix" {
  byte_length = 4
  keepers     = { env = "prod" }
}
resource "aws_s3_bucket" "this" {
  bucket = "app-${random_id.bucket_suffix.keepers.env}"
}
`,
	})
	e := New()
	e.SetRootResourceFilter(func(typ string) bool { return typ == "aws_s3_bucket" })
	resources, _, _, err := e.EvaluateModule(t.Context(), stack, nil)
	require.NoError(t, err)

	bucket := findResource(t, resources, "aws_s3_bucket", "this")
	require.Equal(t, cty.StringVal("app-prod"), bucket.Attributes["bucket"])

	for _, r := range resources {
		require.NotEqual(t, "unused_leaf", r.Name, "untargeted leaf resource must be skipped")
	}

	t.Run("root filter preserves root outputs and invalidates cache on change", func(t *testing.T) {
		stack2 := writeModule(t, t.TempDir(), "stack", map[string]string{
			"main.tf": `
resource "aws_s3_bucket" "b" { bucket = "app" }
resource "random_id" "r" { byte_length = 4 }
output "bucket_name" { value = aws_s3_bucket.b.bucket }
`,
		})
		ev := New()
		ev.SetRootResourceFilter(func(typ string) bool { return typ == "aws_s3_bucket" })
		res1, outs1, _, err1 := ev.EvaluateModule(t.Context(), stack2, nil)
		require.NoError(t, err1)
		require.Equal(t, cty.StringVal("app"), outs1["bucket_name"], "root filter must preserve root outputs")
		require.Len(t, res1, 1)
		require.Equal(t, "aws_s3_bucket", res1[0].Type)

		ev.SetRootResourceFilter(func(typ string) bool { return typ == "random_id" })
		res2, _, _, err2 := ev.EvaluateModule(t.Context(), stack2, nil)
		require.NoError(t, err2)
		types := make([]string, 0, len(res2))
		for _, r := range res2 {
			types = append(types, r.Type)
		}
		require.Contains(t, types, "random_id", "changing root filter must invalidate stale cached root results")
	})

	t.Run("provider override merges attributes and retains base default_tags", func(t *testing.T) {
		stack2 := writeModule(t, t.TempDir(), "stack", map[string]string{
			"main.tf": `
provider "aws" {
  alias  = "west"
  region = "us-west-1"
  default_tags {
    tags = { Env = "prod" }
  }
}
resource "aws_s3_bucket" "b" {
  provider = aws.west
  bucket   = "app"
}
`,
			"override.tf": `
provider "aws" {
  alias  = "west"
  region = "us-west-2"
}
`,
		})
		ev := New()
		res, _, _, err := ev.EvaluateModule(t.Context(), stack2, nil)
		require.NoError(t, err)
		b := findResource(t, res, "aws_s3_bucket", "b")
		require.NotNil(t, b.Provider)
		require.Equal(t, cty.StringVal("us-west-2"), b.Provider.Attributes["region"])
		doc := ProviderToDocument(t.Context(), b.Provider)
		dt, ok := doc["default_tags"].(map[string]interface{})
		require.True(t, ok, "provider override must retain base default_tags, got %#v", doc["default_tags"])
		require.Equal(t, map[string]interface{}{"Env": "prod"}, dt["tags"])
	})

	t.Run("dangling symlink config marks ScopeComplete false", func(t *testing.T) {
		stack2 := writeModule(t, t.TempDir(), "stack", map[string]string{
			"main.tf": `resource "aws_s3_bucket" "b" { bucket = "ok" }`,
		})
		require.NoError(t, os.Symlink(filepath.Join(stack2, "does-not-exist.tf"), filepath.Join(stack2, "other.tf")))
		ev := New()
		_, _, _, err := ev.EvaluateModule(t.Context(), stack2, nil)
		require.NoError(t, err)
		require.False(t, ev.ScopeComplete(), "dangling symlink config file must mark scope incomplete")
	})
}

func TestScopedAttributesAndRefs(t *testing.T) {
	dir := t.TempDir()
	writeModule(t, dir, "bucket_mod", map[string]string{
		"main.tf": `
resource "aws_s3_bucket" "mod_bucket" {
  bucket = "shared-mod-bucket"
}
output "bucket_id" {
  value = aws_s3_bucket.mod_bucket.id
}
`,
	})
	stack := writeModule(t, dir, "stack", map[string]string{
		"main.tf": `
variable "unknown_arn" {}
variable "unknown_rules" {}
variable "unknown_bucket" {}

provider "aws" {
  region = "us-east-1"
  default_tags {
    tags = {
      Owner = "platform"
    }
  }
}

module "storage" {
  source = "../bucket_mod"
}

locals {
  target_bucket = module.storage.bucket_id
}

resource "aws_s3_bucket_versioning" "mod_ver" {
  bucket = local.target_bucket
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_versioning" "open_ver" {
  bucket = var.unknown_bucket
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_iam_role" "partial_policy" {
  name = "app"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { AWS = var.unknown_arn }
    }]
  })
  dynamic "inline_policy" {
    for_each = var.unknown_rules
    content {
      name = "dyn"
    }
  }
}
`,
	})

	ev := New()
	resources, _, _, err := ev.EvaluateModule(t.Context(), stack, nil)
	require.NoError(t, err)

	graph := resolveScopedRefs(t.Context(), resources)
	require.True(t, graph.Incomplete.Refs["aws_s3_bucket_versioning.bucket"], "unknown variable ref must record incomplete.refs")
	refsByAddr := make(map[string]TypedEdgeMap, len(resources))
	revByAddr := make(map[string]TypedEdgeMap, len(resources))
	for i := range resources {
		addr := CanonicalAddress(&resources[i])
		if len(graph.RefsByIndex[i]) > 0 {
			refsByAddr[addr] = graph.RefsByIndex[i]
		}
		if len(graph.ReferencedByIndex[i]) > 0 {
			revByAddr[addr] = graph.ReferencedByIndex[i]
		}
	}
	require.Equal(
		t,
		[]string{"module.storage.aws_s3_bucket.mod_bucket"},
		refsByAddr["aws_s3_bucket_versioning.mod_ver"]["aws_s3_bucket"]["bucket"],
		"local -> module output -> child resource ref must resolve with canonical address and target type",
	)
	require.Equal(
		t,
		[]string{"aws_s3_bucket_versioning.mod_ver"},
		revByAddr["module.storage.aws_s3_bucket.mod_bucket"]["aws_s3_bucket_versioning"]["bucket"],
		"reverse adjacency must invert confirmed edges cleanly",
	)

	role := findResource(t, resources, "aws_iam_role", "partial_policy")
	scoped := ScopedAttributes(t.Context(), &role)
	require.Equal(t, "app", scoped.Attrs["name"])
	require.Equal(t, map[string]any{"Owner": "platform"}, scoped.Computed["effective_tags"])
	require.True(t, scoped.OpenBlocks["inline_policy"], "unknown-count dynamic block must set open_blocks")

	policyDoc, ok := scoped.Computed["assume_role_policy_doc"].(map[string]any)
	require.True(t, ok, "partial jsonencode must still decode known fields into computed")
	stmts, ok := policyDoc["Statement"].([]any)
	require.True(t, ok && len(stmts) == 1)
	stmt := stmts[0].(map[string]any)
	require.Equal(t, []any{"sts:AssumeRole"}, stmt["Action"], "normalized IAM Action must be a list")
	require.Equal(t, "Allow", stmt["Effect"], "normalized IAM Effect must preserve exact AWS casing")
	require.NotNil(t, scoped.ComputedUnknowns["assume_role_policy_doc"], "policy unknowns must live in ComputedUnknowns, not Unknowns")
	require.Nil(t, scoped.Unknowns["assume_role_policy_doc"], "computed unknowns must not pollute attr Unknowns")

	ver := findResource(t, resources, "aws_s3_bucket_versioning", "mod_ver")
	verScoped := ScopedAttributes(t.Context(), &ver)
	vc, ok := verScoped.Attrs["versioning_configuration"].([]any)
	require.True(t, ok && len(vc) == 1, "nested HCL blocks must emit uniformly as arrays")
	require.Equal(t, "Enabled", vc[0].(map[string]any)["status"])

	t.Run("conditional branches, indexed modules, and resource-free wrappers", func(t *testing.T) {
		subDir := t.TempDir()
		writeModule(t, subDir, "bucket_mod", map[string]string{
			"main.tf": `
resource "aws_s3_bucket" "b" { bucket = "b" }
output "id" { value = aws_s3_bucket.b.id }
`,
		})
		writeModule(t, subDir, "ver_mod", map[string]string{
			"main.tf": `
variable "bucket_id" {}
resource "aws_s3_bucket_versioning" "v" {
  bucket = var.bucket_id
  versioning_configuration { status = "Enabled" }
}
`,
		})
		wrapperRoot := writeModule(t, subDir, "root", map[string]string{
			"main.tf": `
variable "use_a" { default = true }
module "storage" {
  for_each = toset(["a", "b"])
  source   = "../bucket_mod"
}
module "controls" {
  source    = "../ver_mod"
  bucket_id = var.use_a ? module.storage["a"].id : module.storage["b"].id
}
`,
		})
		ev2 := New()
		res2, _, _, err2 := ev2.EvaluateModule(t.Context(), wrapperRoot, nil)
		require.NoError(t, err2)

		graph2 := resolveScopedRefs(t.Context(), res2)
		refs2 := make(map[string]TypedEdgeMap, len(res2))
		for i := range res2 {
			if len(graph2.RefsByIndex[i]) > 0 {
				refs2[CanonicalAddress(&res2[i])] = graph2.RefsByIndex[i]
			}
		}
		require.Equal(
			t,
			[]string{`module.storage["a"].aws_s3_bucket.b`},
			refs2["module.controls.aws_s3_bucket_versioning.v"]["aws_s3_bucket"]["bucket"],
			"must follow selected conditional branch through resource-free wrapper and indexed module",
		)
	})

	t.Run("local object field selectors, each.* open refs, and positional list unknowns", func(t *testing.T) {
		subDir := t.TempDir()
		stack2 := writeModule(t, subDir, "stack", map[string]string{
			"main.tf": `
variable "unknown_cidr" {}

resource "aws_s3_bucket" "a" { bucket = "a" }
resource "aws_s3_bucket" "b" { bucket = "b" }

locals {
  ids = {
    a = aws_s3_bucket.a.id
    b = aws_s3_bucket.b.id
  }
}

resource "aws_s3_bucket_versioning" "only_a" {
  bucket = local.ids.a
  versioning_configuration { status = "Enabled" }
}

resource "aws_s3_bucket_versioning" "via_each" {
  for_each = toset(["x"])
  bucket   = each.value
  versioning_configuration { status = "Enabled" }
}

resource "aws_security_group" "pos" {
  name = "pos"
  ingress {
    cidr_blocks = [var.unknown_cidr, "0.0.0.0/0"]
  }
}
`,
		})
		ev2 := New()
		res2, _, _, err2 := ev2.EvaluateModule(t.Context(), stack2, nil)
		require.NoError(t, err2)

		graph2 := resolveScopedRefs(t.Context(), res2)
		refs2 := make(map[string]TypedEdgeMap, len(res2))
		for i := range res2 {
			if len(graph2.RefsByIndex[i]) > 0 {
				refs2[CanonicalAddress(&res2[i])] = graph2.RefsByIndex[i]
			}
		}
		require.Equal(t, []string{"aws_s3_bucket.a"}, refs2["aws_s3_bucket_versioning.only_a"]["aws_s3_bucket"]["bucket"])
		require.True(t, graph2.Incomplete.Refs["aws_s3_bucket_versioning.bucket"], "each.* ref must conservatively mark incomplete.refs")

		sg := findResource(t, res2, "aws_security_group", "pos")
		sgScoped := ScopedAttributes(t.Context(), &sg)
		ing := sgScoped.Attrs["ingress"].([]any)[0].(map[string]any)
		cidrs := ing["cidr_blocks"].([]any)
		require.Len(t, cidrs, 2, "unknown list element must stay as nil placeholder to preserve indices")
		require.Nil(t, cidrs[0])
		require.Equal(t, "0.0.0.0/0", cidrs[1])
		unkIng := sgScoped.Unknowns["ingress"].([]any)[0].(map[string]any)
		unkCidrs := unkIng["cidr_blocks"].([]any)
		require.Equal(t, true, unkCidrs[0])
		require.Nil(t, unkCidrs[1])
	})

	t.Run("selectors across vars/outputs/chained locals, opaque merge open, indexed module args, and literal dynamic tag", func(t *testing.T) {
		subDir := t.TempDir()
		writeModule(t, subDir, "ver_mod", map[string]string{
			"main.tf": `
variable "ids" {}
variable "bucket_id" { default = "" }
variable "enable_direct" { default = false }
resource "aws_s3_bucket_versioning" "sel" {
  bucket = var.ids.a
  versioning_configuration { status = "Enabled" }
}
resource "aws_s3_bucket_versioning" "direct" {
  count  = var.enable_direct ? 1 : 0
  bucket = var.bucket_id
  versioning_configuration { status = "Enabled" }
}
`,
		})
		stack2 := writeModule(t, subDir, "stack", map[string]string{
			"main.tf": `
resource "aws_s3_bucket" "a" {
  bucket = "a"
  tags   = { dynamic = "keep" }
}
resource "aws_s3_bucket" "b" { bucket = "b" }
resource "aws_s3_bucket" "logs" {
  count  = 2
  bucket = "log-${count.index}"
}
locals {
  ids   = { a = aws_s3_bucket.a.id, b = aws_s3_bucket.b.id }
  alias = local.ids
}
module "child" {
  source = "../ver_mod"
  ids    = local.alias
}
module "indexed" {
  count         = 2
  source        = "../ver_mod"
  ids           = local.alias
  enable_direct = true
  bucket_id     = aws_s3_bucket.logs[count.index].id
}
resource "aws_s3_bucket_versioning" "opaque" {
  bucket = merge({ chosen = aws_s3_bucket.a.id }, { chosen = aws_s3_bucket.b.id }).chosen
  versioning_configuration { status = "Enabled" }
}
`,
		})
		ev2 := New()
		res2, _, _, err2 := ev2.EvaluateModule(t.Context(), stack2, nil)
		require.NoError(t, err2)

		graphIdx := resolveScopedRefs(t.Context(), res2)
		refsByAddr := make(map[string]TypedEdgeMap, len(res2))
		for i := range res2 {
			if len(graphIdx.RefsByIndex[i]) > 0 {
				refsByAddr[CanonicalAddress(&res2[i])] = graphIdx.RefsByIndex[i]
			}
		}
		require.Equal(t, []string{"aws_s3_bucket.a"}, refsByAddr["module.child.aws_s3_bucket_versioning.sel"]["aws_s3_bucket"]["bucket"], "var.ids.a through chained local alias must resolve only to bucket a")
		require.Equal(t, []string{"aws_s3_bucket.logs[0]"}, refsByAddr["module.indexed[0].aws_s3_bucket_versioning.direct[0]"]["aws_s3_bucket"]["bucket"])
		require.Equal(t, []string{"aws_s3_bucket.logs[1]"}, refsByAddr["module.indexed[1].aws_s3_bucket_versioning.direct[0]"]["aws_s3_bucket"]["bucket"])
		require.False(t, HasTypedEdgeForAttr(refsByAddr["aws_s3_bucket_versioning.opaque"], "bucket"), "opaque merge().chosen must not emit definite targets")
		require.True(t, graphIdx.Incomplete.Refs["aws_s3_bucket_versioning.bucket"], "opaque merge().chosen must mark incomplete.refs")

		bucketA := findResource(t, res2, "aws_s3_bucket", "a")
		aScoped := ScopedAttributes(t.Context(), &bucketA)
		require.Equal(t, "keep", aScoped.Attrs["tags"].(map[string]any)["dynamic"], "literal map key named dynamic must be preserved")
	})

	t.Run("foreign-key attribute tracing, output-only modules, and truncated literal caps", func(t *testing.T) {
		subDir := t.TempDir()
		writeModule(t, subDir, "pass", map[string]string{
			"main.tf": `
variable "bucket_id" {}
output "bucket_id" { value = var.bucket_id }
`,
		})
		root := writeModule(t, subDir, "root", map[string]string{
			"main.tf": `
resource "aws_vpc" "main" {
  cidr_block = "10.0.0.0/16"
}
resource "aws_subnet" "private" {
  vpc_id     = aws_vpc.main.id
  cidr_block = "10.0.1.0/24"
}
resource "aws_flow_log" "net" {
  vpc_id = aws_subnet.private.vpc_id
}

resource "aws_s3_bucket" "b" {}
resource "aws_s3_bucket_public_access_block" "p" {
  bucket = aws_s3_bucket.b.id
}
resource "aws_s3_bucket_versioning" "via_pab" {
  bucket = aws_s3_bucket_public_access_block.p.bucket
}

module "pass" {
  source    = "../pass"
  bucket_id = aws_s3_bucket.b.id
}
resource "aws_s3_bucket_logging" "via_pass" {
  bucket = module.pass.bucket_id
}

resource "aws_s3_bucket" "dup" { bucket = "shared-name" }
resource "aws_s3_bucket_versioning" "v1" { bucket = "shared-name" }
resource "aws_s3_bucket_versioning" "v2" { bucket = "shared-name" }
resource "aws_s3_bucket_versioning" "v3" { bucket = "shared-name" }
resource "aws_s3_bucket_versioning" "v4" { bucket = "shared-name" }
resource "aws_s3_bucket_versioning" "v5" { bucket = "shared-name" }
`,
		})
		ev := New()
		res, _, _, err := ev.EvaluateModule(t.Context(), root, nil)
		require.NoError(t, err)
		graph := resolveScopedRefs(t.Context(), res)
		refsByAddr := make(map[string]TypedEdgeMap, len(res))
		for i := range res {
			if len(graph.RefsByIndex[i]) > 0 {
				refsByAddr[CanonicalAddress(&res[i])] = graph.RefsByIndex[i]
			}
		}
		require.Equal(t, []string{"aws_vpc.main"}, refsByAddr["aws_flow_log.net"]["aws_vpc"]["vpc_id"],
			"foreign-key attribute aws_subnet.private.vpc_id must trace to aws_vpc.main, not aws_subnet.private")
		require.Equal(t, []string{"aws_s3_bucket.b"}, refsByAddr["aws_s3_bucket_versioning.via_pab"]["aws_s3_bucket"]["bucket"],
			"foreign-key attribute aws_s3_bucket_public_access_block.p.bucket must trace to aws_s3_bucket.b")
		require.Equal(t, []string{"aws_s3_bucket.b"}, refsByAddr["aws_s3_bucket_logging.via_pass"]["aws_s3_bucket"]["bucket"],
			"output-only child module must preserve reference forwarding")
		require.True(t, graph.Incomplete.Refs["aws_s3_bucket_versioning.bucket"],
			"truncated literal-name candidate list must mark incomplete.refs instead of silently dropping")
	})

	t.Run("nested-block refs, argument-only null stripping, effective_tags masking, provider alias isolation, and policy normalization", func(t *testing.T) {
		subDir := t.TempDir()
		writeModule(t, subDir, "child", map[string]string{
			"main.tf": `
resource "aws_s3_bucket" "aliased" {
  provider = aws.west
}
`,
		})
		root := writeModule(t, subDir, "root", map[string]string{
			"main.tf": `
variable "unk_team" {}
variable "unk_count" {}

provider "aws" {
  region = "us-east-1"
  default_tags {
    tags = {
      Team = "default-team"
      Env  = "prod"
    }
  }
}

provider "aws" {
  alias  = "west"
  region = "us-west-2"
  default_tags {
    tags = {
      Region = "west"
    }
  }
}

module "child" {
  source = "../child"
}

resource "aws_s3_bucket" "logs" {
  bucket = "logs-bucket"
}

resource "aws_s3_bucket" "app" {
  acl = null
  logging {
    target_bucket = aws_s3_bucket.logs.id
    target_prefix = null
  }
  tags = {
    Team   = var.unk_team
    Keep   = null
  }
}

resource "aws_s3_bucket" "conditional" {
  count = var.unk_count
}
`,
		})
		ev := New()
		res, _, _, err := ev.EvaluateModule(t.Context(), root, nil)
		require.NoError(t, err)

		graph := resolveScopedRefs(t.Context(), res)
		refsByAddr := make(map[string]TypedEdgeMap, len(res))
		for i := range res {
			if len(graph.RefsByIndex[i]) > 0 {
				refsByAddr[CanonicalAddress(&res[i])] = graph.RefsByIndex[i]
			}
		}
		require.Equal(t, []string{"aws_s3_bucket.logs"}, refsByAddr["aws_s3_bucket.app"]["aws_s3_bucket"]["logging.target_bucket"],
			"nested HCL block attribute reference must resolve under dotted path")
		require.True(t, graph.Incomplete.Types["aws_s3_bucket"], "unknown cardinality must set incomplete.types[type]")

		app := findResource(t, res, "aws_s3_bucket", "app")
		appScoped := ScopedAttributes(t.Context(), &app)
		_, hasACL := appScoped.Attrs["acl"]
		require.False(t, hasACL, "explicit null on top-level resource argument must be stripped")
		require.Nil(t, appScoped.Unknowns["acl"], "stripped explicit null must not be marked unknown")
		logBlock := appScoped.Attrs["logging"].([]any)[0].(map[string]any)
		_, hasPrefix := logBlock["target_prefix"]
		require.False(t, hasPrefix, "explicit null on HCL block field must be stripped")
		rawTags := appScoped.Attrs["tags"].(map[string]any)
		valKeep, hasKeep := rawTags["Keep"]
		require.True(t, hasKeep && valKeep == nil, "explicit null inside map attribute must be preserved")

		effTags := appScoped.Computed["effective_tags"].(map[string]any)
		require.Equal(t, "prod", effTags["Env"], "known provider default tag must survive")
		_, hasTeam := effTags["Team"]
		require.False(t, hasTeam, "unknown resource tag key must mask known provider default")
		effUnk := appScoped.ComputedUnknowns["effective_tags"].(map[string]any)
		require.Equal(t, true, effUnk["Team"], "masked unknown tag key must appear in computed_unknowns.effective_tags")

		cond := findResource(t, res, "aws_s3_bucket", "conditional")
		condScoped := ScopedAttributes(t.Context(), &cond)
		require.True(t, condScoped.Conditional, "unknown cardinality must set top-level Conditional")
		require.Nil(t, condScoped.Unknowns["_instance"], "_instance must never leak into attr Unknowns")

		aliased := findResource(t, res, "aws_s3_bucket", "aliased")
		require.Nil(t, aliased.Provider, "unmapped child alias aws.west must not implicitly inherit root aws.west")

		norm, ok := DecodePolicyJSONString(`{"Statement":{"Effect":"Allow","Action":"s3:*","Principal":"*","Condition":{"Bool":{"aws:SecureTransport":"false"}}}}`)
		require.True(t, ok)
		stmts := norm["Statement"].([]any)
		require.Len(t, stmts, 1)
		st := stmts[0].(map[string]any)
		require.Equal(t, "Allow", st["Effect"])
		require.Equal(t, []any{"s3:*"}, st["Action"])
		require.Equal(t, "*", st["Principal"], "bare wildcard Principal must stay distinct from {\"AWS\": [\"*\"]}")
		require.Equal(t, []any{"false"}, st["Condition"].(map[string]any)["Bool"].(map[string]any)["aws:SecureTransport"])
	})

	t.Run("partial-template policy normalization, CloudWatch computed.filter_expr, and route53 zone_id identity", func(t *testing.T) {
		subDir := t.TempDir()
		writeModule(t, subDir, "", map[string]string{
			"main.tf": `
variable "pat" { type = string }

resource "aws_api_gateway_rest_api" "api" { name = "demo" }

resource "aws_api_gateway_rest_api_policy" "pol" {
  rest_api_id = aws_api_gateway_rest_api.api.id
  policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": "*",
      "Action": "execute-api:*",
      "Resource": "${aws_api_gateway_rest_api.api.execution_arn}/*"
    }
  ]
}
EOF
}

resource "aws_cloudwatch_log_metric_filter" "known" {
  name           = "cmk"
  pattern        = "{ ($.eventSource = kms.amazonaws.com) && ($.eventName = DisableKey) }"
  log_group_name = "lg"
}

resource "aws_cloudwatch_log_metric_filter" "unk" {
  name           = "unk"
  pattern        = var.pat
  log_group_name = "lg"
}

resource "aws_route53_zone" "z" { name = "example.com" }
resource "aws_route53_query_log" "q" {
  zone_id                  = aws_route53_zone.z.zone_id
  cloudwatch_log_group_arn = "arn:aws:logs:us-east-1:123456789012:log-group:/aws/route53/q"
}
`,
		})
		res, _, _, err := New().EvaluateModule(t.Context(), subDir, nil)
		require.NoError(t, err)

		pol := findResource(t, res, "aws_api_gateway_rest_api_policy", "pol")
		polScoped := ScopedAttributes(t.Context(), &pol)
		polDoc := polScoped.Computed["policy_doc"].(map[string]any)
		st := polDoc["Statement"].([]any)[0].(map[string]any)
		require.Equal(t, "Allow", st["Effect"])
		require.Equal(t, "*", st["Principal"])
		require.Equal(t, []any{"execute-api:*"}, st["Action"])
		require.Empty(t, st["Resource"], "interpolated Resource with unknown ref must be stripped from policy_doc")
		polUnk := polScoped.ComputedUnknowns["policy_doc"].(map[string]any)
		stUnk := polUnk["Statement"].([]any)[0].(map[string]any)
		require.Equal(t, true, stUnk["Resource"], "interpolated Resource must be marked unknown in computed_unknowns")

		knownMF := findResource(t, res, "aws_cloudwatch_log_metric_filter", "known")
		knownScoped := ScopedAttributes(t.Context(), &knownMF)
		filterAST := knownScoped.Computed["filter_expr"].(map[string]any)
		require.Equal(t, "&&", filterAST["_op"])

		unkMF := findResource(t, res, "aws_cloudwatch_log_metric_filter", "unk")
		unkScoped := ScopedAttributes(t.Context(), &unkMF)
		require.Nil(t, unkScoped.Computed["filter_expr"])
		require.Equal(t, true, unkScoped.ComputedUnknowns["filter_expr"])

		graph := resolveScopedRefs(t.Context(), res)
		require.False(t, graph.Incomplete.Refs["aws_route53_query_log.zone_id"], "aws_route53_zone.zone_id must resolve as a self-identity attribute")
	})

	// A principal with an unknown account keeps its known literal text, so a
	// role ARN is still recognizable; the unknown leaf is marked unknown.
	// Resource strings with unknown parts are still dropped.
	t.Run("partially unknown principal keeps known text", func(t *testing.T) {
		dir := t.TempDir()
		writeModule(t, dir, "", map[string]string{"main.tf": `
variable "account" { type = string }

resource "aws_kms_key" "k" {
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "kms:*"
      Principal = { AWS = ["arn:aws:iam::${var.account}:role/app", "arn:aws:iam::123456789012:root"] }
      Resource  = "*"
    }, {
      Effect    = "Allow"
      Action    = "kms:*"
      Principal = { AWS = "arn:aws:iam::${var.account}:root" }
      Resource  = "arn:aws:kms:::${var.account}"
    }]
  })
}

resource "aws_kms_key" "h" {
  policy = <<POLICY
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": "kms:*",
    "Principal": {"AWS": "arn:aws:iam::${var.account}:role/app"},
    "Resource": "${var.account}/*"
  }]
}
POLICY
}
`})
		res, _, _, err := New().EvaluateModule(t.Context(), dir, nil)
		require.NoError(t, err)

		jkRes := findResource(t, res, "aws_kms_key", "k")
		jk := ScopedAttributes(t.Context(), &jkRes)
		stmts := jk.Computed["policy_doc"].(map[string]any)["Statement"].([]any)
		first := stmts[0].(map[string]any)
		require.Equal(t, []any{"arn:aws:iam:::role/app", "arn:aws:iam::123456789012:root"}, first["Principal"].(map[string]any)["AWS"],
			"known text around an unknown account must survive for principals")
		unkFirst := jk.ComputedUnknowns["policy_doc"].(map[string]any)["Statement"].([]any)[0].(map[string]any)
		require.Equal(t, []any{true, nil}, unkFirst["Principal"].(map[string]any)["AWS"], "only the unknown principal element is marked")
		second := stmts[1].(map[string]any)
		require.Equal(t, []any{"arn:aws:iam:::root"}, second["Principal"].(map[string]any)["AWS"])
		require.Nil(t, second["Resource"], "a non-principal template with an unknown part stays dropped")

		hkRes := findResource(t, res, "aws_kms_key", "h")
		hk := ScopedAttributes(t.Context(), &hkRes)
		hst := hk.Computed["policy_doc"].(map[string]any)["Statement"].([]any)[0].(map[string]any)
		require.Equal(t, []any{"arn:aws:iam:::role/app"}, hst["Principal"].(map[string]any)["AWS"],
			"heredoc principals keep known text too")
		require.Nil(t, hst["Resource"])
	})

	// A reference to the attribute naming a resource is an edge to it; one to
	// another attribute of the resource is not.
	t.Run("references to identity attributes are edges", func(t *testing.T) {
		dir := t.TempDir()
		writeModule(t, dir, "", map[string]string{"main.tf": `
resource "azuread_invitation" "guest" {
  user_email_address = "guest@example.com"
  redirect_url       = "https://portal.azure.com"
}
resource "azuread_user" "member" {
  user_principal_name = "member@example.com"
  display_name        = "member"
}
resource "azurerm_role_assignment" "guest" {
  scope        = "/subscriptions/x"
  principal_id = azuread_invitation.guest.user_id
}
resource "azurerm_role_assignment" "member" {
  scope        = "/subscriptions/x"
  principal_id = azuread_user.member.object_id
}
resource "azurerm_role_assignment" "redirect" {
  scope        = "/subscriptions/x"
  principal_id = azuread_invitation.guest.redirect_url
}
`})
		res, _, _, err := New().EvaluateModule(t.Context(), dir, nil)
		require.NoError(t, err)
		graph := resolveScopedRefs(t.Context(), res)
		edges := map[string]TypedEdgeMap{}
		for i := range res {
			edges[CanonicalAddress(&res[i])] = graph.RefsByIndex[i]
		}
		require.Equal(t, []string{"azuread_invitation.guest"}, edges["azurerm_role_assignment.guest"]["azuread_invitation"]["principal_id"])
		require.Equal(t, []string{"azuread_user.member"}, edges["azurerm_role_assignment.member"]["azuread_user"]["principal_id"])
		require.Empty(t, edges["azurerm_role_assignment.redirect"]["azuread_invitation"]["principal_id"])
	})
}

// Attributes are typed by the provider schema as Terraform types them, and a
// resource's meta-arguments are not attributes.
func TestScopedAttributes_ProviderSchemaTypes(t *testing.T) {
	stack := writeModule(t, t.TempDir(), "stack", map[string]string{
		"main.tf": `
variable "unknown" {}

resource "aws_db_instance" "db" {
  publicly_accessible = "0"
  deletion_protection = "1"
  multi_az            = "yes"
  storage_encrypted   = var.unknown
  allocated_storage   = "20"
}

resource "aws_instance" "vm" {
  count                  = 1
  depends_on             = [aws_db_instance.db]
  vpc_security_group_ids = ["sg-b", "sg-a"]
  security_groups        = [1]
  root_block_device {
    encrypted = "true"
  }
  lifecycle {
    create_before_destroy = true
  }
  provisioner "local-exec" {
    command = "echo"
  }
}

resource "aws_security_group" "sg" {
  ingress {
    from_port = "22"
    to_port   = 22
    protocol  = "tcp"
  }
}

resource "google_compute_instance" "gce" {
  metadata = {
    count = 1
  }
}

resource "aws_ebs_volume" "omitted" {
  availability_zone = "us-east-1a"
}

resource "aws_ebs_volume" "explicit" {
  availability_zone = "us-east-1a"
  encrypted         = false
}

resource "alicloud_instance" "untyped" {
  internet_max_bandwidth_out = "1"
}

data "aws_ami" "ami" {
  most_recent = "true"
}

resource "aws_dynamodb_table" "dyn" {
  name     = "t"
  hash_key = "id"
  dynamic "server_side_encryption" {
    for_each = var.unknown
    content {
      enabled = "false"
    }
  }
}

resource "aws_cloudfront_distribution" "cdn" {
  default_cache_behavior {
    lambda_function_association {
      include_body = "false"
    }
    lambda_function_association {
      include_body = "true"
    }
  }
}
`,
		"filter.tf.json": `{"resource": {"aws_cloudwatch_log_metric_filter": {"f": {
  "name": "f", "pattern": "", "log_group_name": "g",
  "metric_transformation": {"name": "m", "namespace": "ns", "value": "1"}
}}}}`,
	})
	resources, _, _, err := New().EvaluateModule(t.Context(), stack, nil)
	require.NoError(t, err)
	scoped := map[string]ScopedResourceData{}
	for i := range resources {
		scoped[CanonicalAddress(&resources[i])] = ScopedAttributes(t.Context(), &resources[i])
	}
	for _, tc := range []struct {
		name, addr string
		path       []any
		want       any
	}{
		{"string 0 is false", "aws_db_instance.db", []any{"publicly_accessible"}, false},
		{"string 1 is true", "aws_db_instance.db", []any{"deletion_protection"}, true},
		{"a string Terraform cannot convert stays", "aws_db_instance.db", []any{"multi_az"}, "yes"},
		{"string number", "aws_db_instance.db", []any{"allocated_storage"}, int64(20)},
		{"set elements keep their written order", "aws_instance.vm[0]", []any{"vpc_security_group_ids"}, []any{"sg-b", "sg-a"}},
		{"number in a list of strings", "aws_instance.vm[0]", []any{"security_groups", 0}, "1"},
		{"bool in a nested block", "aws_instance.vm[0]", []any{"root_block_device", 0, "encrypted"}, true},
		{"number in a block-style object attribute", "aws_security_group.sg", []any{"ingress", 0, "from_port"}, int64(22)},
		{"number in a map of strings", "google_compute_instance.gce", []any{"metadata", "count"}, "1"},
		{"explicit encryption", "aws_ebs_volume.explicit", []any{"encrypted"}, false},
		{"type outside the embedded providers", "alicloud_instance.untyped", []any{"internet_max_bandwidth_out"}, "1"},
		{"data source", "data.aws_ami.ami", []any{"most_recent"}, true},
		{"blocks repeated in a block of a list", "aws_cloudfront_distribution.cdn",
			[]any{"default_cache_behavior", 0, "lambda_function_association", 1, "include_body"}, true},
		{"a single block Terraform JSON writes as an object is a list of one", "aws_cloudwatch_log_metric_filter.f",
			[]any{"metric_transformation", 0, "namespace"}, "ns"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data, ok := scoped[tc.addr]
			require.True(t, ok, "resource %s", tc.addr)
			var got any = data.Attrs
			for _, seg := range tc.path {
				switch s := seg.(type) {
				case string:
					got = got.(map[string]any)[s]
				case int:
					got = got.([]any)[s]
				}
			}
			require.Equal(t, tc.want, got)
		})
	}

	t.Run("unknown values stay unknown", func(t *testing.T) {
		require.Equal(t, true, scoped["aws_db_instance.db"].Unknowns["storage_encrypted"])
	})
	t.Run("omitted EBS encryption is unknown, as in a plan", func(t *testing.T) {
		data := scoped["aws_ebs_volume.omitted"]
		require.NotContains(t, data.Attrs, "encrypted")
		require.Equal(t, true, data.Unknowns["encrypted"])
	})
	t.Run("dynamic block content is typed like attributes", func(t *testing.T) {
		block := scoped["aws_dynamodb_table.dyn"].Attrs["server_side_encryption"].([]any)[0].(map[string]any)
		require.Equal(t, false, block["enabled"])
	})
	t.Run("meta-arguments are not attributes", func(t *testing.T) {
		attrs := scoped["aws_instance.vm[0]"].Attrs
		for _, meta := range []string{"count", "depends_on", "lifecycle", "provisioner"} {
			require.NotContains(t, attrs, meta)
		}
	})
}

// literalArgNamesType: an argument names a resource type by its short name,
// singular or plural, with or without an identifier, name, ARN or URL suffix,
// spelled out for an abbreviated type, and by the identity arguments; an
// argument naming something else does not.
func TestLiteralArgNamesType(t *testing.T) {
	for _, tc := range []struct {
		attr, resType string
		want          bool
	}{
		{"subnet_id", "azurerm_subnet", true},
		{"virtual_network_subnet_ids", "azurerm_subnet", true},
		{"log_group_name", "aws_cloudwatch_log_group", true},
		{"role", "aws_iam_role", true},
		{"role_arns", "aws_iam_role", true},
		{"bucket", "aws_s3_bucket", true},
		{"namespace", "aws_cloudwatch_log_group", false},
		{"destination", "aws_iam_role", false},
		{"name", "aws_iam_role", false},
		{"id", "aws_s3_bucket", false},
		{"role_definition_resource_id", "azurerm_role_definition", true},
		{"load_balancer_arn", "aws_lb", true},
		{"load_balancer_arn", "aws_alb", true},
		{"storage_share_url", "azurerm_storage_share", true},
		{"load_balancer_arn", "aws_iam_role", false},
		{"load_balancer", "aws_lb", false},
	} {
		require.Equal(t, tc.want, literalArgNamesType(tc.attr, tc.resType), "%s for %s", tc.attr, tc.resType)
	}
}

// resolveScopedRefs assigns the scoped IDs of one root and resolves its references.
func resolveScopedRefs(ctx context.Context, resources []ResolvedResource) ScopedEdgeGraph {
	ids, hasDups := AssignScopedIDs(resources)
	return ResolveScopedRefsWithIDs(ctx, ids, hasDups, resources)
}
