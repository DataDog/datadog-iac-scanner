/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package resourcemeta

import (
	"fmt"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/unknownval"
	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
)

func parseBody(t *testing.T, src string) *hclsyntax.Body {
	t.Helper()
	f, diags := hclsyntax.ParseConfig([]byte(src), "main.tf", hcl.InitialPos)
	if diags.HasErrors() {
		t.Fatalf("parse: %v", diags)
	}
	return f.Body.(*hclsyntax.Body)
}

// resourceBody returns the body of the first resource block of src.
func resourceBody(t *testing.T, src string) *hclsyntax.Body {
	t.Helper()
	b := parseBody(t, src)
	for _, blk := range b.Blocks {
		if blk.Type == "resource" || blk.Type == "data" {
			return blk.Body
		}
	}
	t.Fatal("no resource block")
	return nil
}

// flatEntry renders one entry as "address attr=.. idx=..", with ? for unknown.
func flatEntry(m map[string]interface{}) string {
	var parts []string
	switch a := m["address"].(type) {
	case string:
		parts = append(parts, a)
	default:
		parts = append(parts, "?")
	}
	if v, ok := m["attr"]; ok {
		parts = append(parts, fmt.Sprintf("attr=%v", v))
	}
	if v, ok := m["index"]; ok {
		if isUnknown(v) {
			parts = append(parts, "idx=?")
		} else {
			parts = append(parts, fmt.Sprintf("idx=%v", v))
		}
	}
	return strings.Join(parts, " ")
}

func isUnknown(v interface{}) bool {
	return reflect.DeepEqual(v, unknownval.Unknown())
}

// lines renders every entry of refs as one "path: entry" line, sorted.
func lines(refs map[string][]map[string]interface{}) []string {
	var out []string
	for path, es := range refs {
		for _, e := range es {
			out = append(out, path+": "+flatEntry(e))
		}
	}
	sort.Strings(out)
	return out
}

func TestCollect(t *testing.T) {
	tests := []struct {
		name string
		src  string
		want []string
	}{
		{
			name: "static reference with attribute",
			src:  `resource "aws_s3_bucket_logging" "l" { bucket = aws_s3_bucket.b.id }`,
			want: []string{"bucket: aws_s3_bucket.b attr=id"},
		},
		{
			name: "reference without attribute",
			src:  `resource "aws_x" "a" { target = aws_s3_bucket.b }`,
			want: []string{"target: aws_s3_bucket.b"},
		},
		{
			name: "data reference",
			src:  `resource "aws_x" "a" { policy = data.aws_iam_policy_document.p.json }`,
			want: []string{"policy: data.aws_iam_policy_document.p attr=json"},
		},
		{
			name: "data reference without attribute",
			src:  `resource "aws_x" "a" { d = data.aws_iam_policy_document.p }`,
			want: []string{"d: data.aws_iam_policy_document.p"},
		},
		{
			name: "literal index and key",
			src: `resource "aws_x" "a" {
  a = aws_s3_bucket.b[0].id
  b = aws_s3_bucket.b["k"].arn
}`,
			want: []string{"a: aws_s3_bucket.b attr=id idx=0", "b: aws_s3_bucket.b attr=arn idx=k"},
		},
		{
			name: "non-literal index",
			src:  `resource "aws_x" "a" { a = aws_s3_bucket.b[var.i].id }`,
			want: []string{"a: aws_s3_bucket.b attr=id idx=?", "a: ?"},
		},
		{
			name: "splat",
			src:  `resource "aws_x" "a" { ids = aws_s3_bucket.b[*].id }`,
			want: []string{"ids: aws_s3_bucket.b attr=id idx=?"},
		},
		{
			name: "legacy splat",
			src:  `resource "aws_x" "a" { ids = aws_s3_bucket.b.*.id }`,
			want: []string{"ids: aws_s3_bucket.b attr=id idx=?"},
		},
		{
			name: "variable local module each count self path terraform roots are unknown",
			src: `resource "aws_x" "a" {
  a = var.name
  b = local.name
  c = module.net.id
  d = each.value
  e = count.index
  f = self.id
  g = path.module
  h = terraform.workspace
}`,
			want: []string{
				"a: ?", "b: ?", "c: ?", "d: ?", "e: ?", "f: ?", "g: ?", "h: ?",
			},
		},
		{
			name: "template with two references",
			src:  `resource "aws_x" "a" { name = "${aws_s3_bucket.b.id}-${aws_kms_key.k.arn}" }`,
			want: []string{"name: aws_kms_key.k attr=arn", "name: aws_s3_bucket.b attr=id"},
		},
		{
			name: "function call keeps argument references",
			src:  `resource "aws_x" "a" { n = length(aws_s3_bucket.b) }`,
			want: []string{"n: aws_s3_bucket.b"},
		},
		{
			name: "function producing the address is unknown",
			src:  `resource "aws_x" "a" { n = lookup(var.m, "k").id }`,
			want: []string{"n: ?"},
		},
		{
			name: "conditional",
			src:  `resource "aws_x" "a" { c = var.on ? aws_s3_bucket.b.id : aws_kms_key.k.arn }`,
			want: []string{"c: ?", "c: aws_kms_key.k attr=arn", "c: aws_s3_bucket.b attr=id"},
		},
		{
			name: "object constructor is split per leaf",
			src: `resource "aws_x" "a" {
  tags = {
    a = aws_s3_bucket.b.id
    b = "static"
  }
}`,
			want: []string{"tags.a: aws_s3_bucket.b attr=id"},
		},
		{
			name: "tuple constructor is split per element",
			src:  `resource "aws_x" "a" { list = [aws_s3_bucket.b.id, "x", var.v] }`,
			want: []string{"list.0: aws_s3_bucket.b attr=id", "list.2: ?"},
		},
		{
			name: "nested static blocks",
			src: `resource "aws_s3_bucket_server_side_encryption_configuration" "s" {
  rule {
    apply_server_side_encryption_by_default {
      kms_master_key_id = aws_kms_key.a.arn
    }
  }
}`,
			want: []string{"rule.apply_server_side_encryption_by_default.kms_master_key_id: aws_kms_key.a attr=arn"},
		},
		{
			name: "repeated static blocks are indexed",
			src: `resource "aws_x" "a" {
  ingress { cidr = aws_s3_bucket.b.id }
  ingress { cidr = var.c }
}`,
			want: []string{"ingress.0.cidr: aws_s3_bucket.b attr=id", "ingress.1.cidr: ?"},
		},
		{
			name: "dynamic block uses generated name and star",
			src: `resource "aws_x" "a" {
  dynamic "rule" {
    for_each = var.rules
    content {
      kms = aws_kms_key.k.arn
      name = rule.value.name
    }
  }
}`,
			want: []string{
				"rule.*.kms: aws_kms_key.k attr=arn",
				"rule.*.name: ?",
				"rule: ?",
			},
		},
		{
			name: "dynamic block for_each reference",
			src: `resource "aws_x" "a" {
  dynamic "rule" {
    for_each = aws_s3_bucket.b.grants
    content { x = 1 }
  }
}`,
			want: []string{"rule: aws_s3_bucket.b attr=grants"},
		},
		{
			name: "for expression iterator is unknown, collection is a reference",
			src:  `resource "aws_x" "a" { ids = [for b in aws_s3_bucket.b : b.id] }`,
			want: []string{"ids: aws_s3_bucket.b", "ids: ?"},
		},
		{
			name: "meta-arguments are not joins",
			src: `resource "aws_x" "a" {
  count = var.n
  for_each = aws_s3_bucket.b
  provider = aws.west
  depends_on = [aws_s3_bucket.b]
  lifecycle { ignore_changes = [aws_s3_bucket.b] }
}`,
			want: nil,
		},
		{
			name: "attribute without traversal has no entry",
			src:  `resource "aws_x" "a" { name = "plain" }`,
			want: nil,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := lines(Collect(resourceBody(t, tt.src)))
			want := append([]string(nil), tt.want...)
			sort.Strings(want)
			if len(got) == 0 && len(want) == 0 {
				return
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("references:\n got %q\nwant %q", got, want)
			}
		})
	}
}

func TestCollectNilBodyIsUnknown(t *testing.T) {
	got := lines(Collect(nil))
	want := []string{": ?"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q want %q", got, want)
	}
}

func TestClassifyDefaults(t *testing.T) {
	// classify is driven through Collect; these checks name the meta fields.
	tests := []struct {
		typ, provider string
	}{
		{"aws_s3_bucket", "aws"},
		{"google_compute_instance", "google"},
		{"localonly", "localonly"},
	}
	for _, tt := range tests {
		m := Build(nil, Target{Type: tt.typ, Name: "n"})
		if m["provider"] != tt.provider {
			t.Errorf("provider of %s: got %v want %s", tt.typ, m["provider"], tt.provider)
		}
	}
}

func TestProviderAsWritten(t *testing.T) {
	body := resourceBody(t, `resource "aws_x" "a" { provider = aws.west }`)
	if got := providerOf(body, "aws_x"); got != "aws.west" {
		t.Fatalf("got %q", got)
	}
}

func TestBuildFields(t *testing.T) {
	body := resourceBody(t, `resource "aws_s3_bucket_logging" "l" { bucket = var.bucket }`)
	m := Build(body, Target{
		Type: "aws_s3_bucket_logging", Name: "l", Module: `module.net["a"]`, Index: "[0]",
	})
	checks := map[string]interface{}{
		"address":  `module.net["a"].aws_s3_bucket_logging.l[0]`,
		"module":   `module.net["a"]`,
		"provider": "aws",
		"exists":   true,
	}
	for k, want := range checks {
		if !reflect.DeepEqual(m[k], want) {
			t.Errorf("%s: got %#v want %#v", k, m[k], want)
		}
	}
	for _, k := range []string{"type", "name"} {
		if _, ok := m[k]; ok {
			t.Errorf("%s must not be written: the address has it", k)
		}
	}
	refs := m["references"].(map[string]interface{})
	// An unknown target is an entry with only an address.
	want := []interface{}{map[string]interface{}{"address": unknownval.Unknown()}}
	if !reflect.DeepEqual(refs["bucket"], want) {
		t.Fatalf("bucket: got %#v", refs["bucket"])
	}
}

func TestBuildUnknownExistenceAndPartialAddress(t *testing.T) {
	m := Build(nil, Target{
		Data: true, Type: "aws_kms_key", Name: "k",
		Module:  "module.net[" + string(unknownval.PartialRune) + "]",
		Index:   "[" + string(unknownval.PartialRune) + "]",
		Unknown: true,
	})
	if m["address"] != "module.net["+string(unknownval.PartialRune)+"].data.aws_kms_key.k["+string(unknownval.PartialRune)+"]" {
		t.Fatalf("address: %q", m["address"])
	}
	if !reflect.DeepEqual(m["exists"], unknownval.Unknown()) {
		t.Fatalf("exists: %#v", m["exists"])
	}
}

func TestAddressPlainForms(t *testing.T) {
	tests := []struct {
		t    Target
		want string
	}{
		{Target{Type: "aws_s3_bucket", Name: "b"}, "aws_s3_bucket.b"},
		{Target{Data: true, Type: "aws_kms_key", Name: "k"}, "data.aws_kms_key.k"},
		{Target{Type: "aws_s3_bucket", Name: "b", Index: `["k"]`}, `aws_s3_bucket.b["k"]`},
		{Target{Type: "aws_s3_bucket", Name: "b", Module: "module.m"}, "module.m.aws_s3_bucket.b"},
	}
	for _, tt := range tests {
		if got := Address(tt.t); got != tt.want {
			t.Errorf("Address(%+v) = %q want %q", tt.t, got, tt.want)
		}
	}
}

func TestPlainTargetExpandedIsUnknown(t *testing.T) {
	got := PlainTarget(false, "aws_x", "a", true)
	if !got.Unknown || got.Index != "["+string(unknownval.PartialRune)+"]" {
		t.Fatalf("got %+v", got)
	}
	if plain := PlainTarget(false, "aws_x", "a", false); plain.Unknown || plain.Index != "" {
		t.Fatalf("plain: %+v", plain)
	}
}

func TestCollectDeterministic(t *testing.T) {
	src := `resource "aws_x" "a" {
  a = [aws_b.x.id, aws_a.y.arn, aws_b.x.id]
  b = "${aws_c.z.id}${aws_a.y.arn}"
}`
	first := fmt.Sprint(lines(Collect(resourceBody(t, src))))
	for i := 0; i < 20; i++ {
		if got := fmt.Sprint(lines(Collect(resourceBody(t, src)))); got != first {
			t.Fatalf("run %d differs:\n%s\n%s", i, first, got)
		}
	}
}
