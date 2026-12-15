/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package project

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/unit/config"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
)

// computedOf returns computed and its mask of the instance at typ and addr.
func computedOf(t *testing.T, doc map[string]any, typ, addr string) (computed, mask map[string]any) {
	t.Helper()
	inst := resource(t, doc, typ, addr)
	return inst["computed"].(map[string]any), inst["_unknowns"].(map[string]any)["computed"].(map[string]any)
}

// TestDerivedRows checks the derived keys of plans: what Terraform writes in
// one form or another, and what it leaves unknown.
func TestDerivedRows(t *testing.T) {
	const role, rolePolicy = "aws_iam_role", "aws_iam_role_policy"
	rows := []struct {
		name, typ, after, unknown string
		// key is the derived key; want its value, absent when nil, and mask
		// its mask, none when nil.
		key        string
		want, mask any
	}{
		{
			name: "condition keys are lower-case and their values lists of strings, the operator kept",
			typ:  rolePolicy, key: "policy_doc",
			after: `{"policy":"{\"Statement\":[{\"Condition\":{\"NumericLessThan\":{\"aws:MultiFactorAuthAge\":3600},` +
				`\"Bool\":{\"aws:SecureTransport\":false,\"AWS:securetransport\":[\"true\"]}}}]}"}`,
			want: map[string]any{"Statement": []any{map[string]any{"Condition": map[string]any{
				"NumericLessThan": map[string]any{"aws:multifactorauthage": []any{"3600"}},
				"Bool":            map[string]any{"aws:securetransport": []any{"true", "false"}},
			}}}},
		},
		{
			name: "a number of a condition is written as the provider writes it, whatever its text",
			typ:  rolePolicy, key: "policy_doc",
			after: `{"policy":"{\"Statement\":[{\"Condition\":{\"NumericLessThan\":` +
				`{\"aws:MultiFactorAuthAge\":3600.0,\"aws:x\":[1e3,1.50,-0.0]}}}]}"}`,
			want: map[string]any{"Statement": []any{map[string]any{"Condition": map[string]any{
				"NumericLessThan": map[string]any{"aws:multifactorauthage": []any{"3600"}, "aws:x": []any{"1000", "1.5", "-0"}},
			}}}},
		},
		{
			name: "a tag of tags_all a plan has unknown alone is an unknown tag",
			typ:  "aws_sns_topic", key: "effective_tags",
			after: `{"tags":{"Name":"x"},"tags_all":{"Name":"x"}}`, unknown: `{"tags_all":{"Team":true}}`,
			want: map[string]any{"Name": "x"}, mask: map[string]any{"Team": true},
		},
		{
			name: "a JSON filter pattern is parsed",
			typ:  "aws_cloudwatch_log_metric_filter", key: "filter_expr",
			after: `{"pattern":"{ ($.eventName = ConsoleLogin) || ($.errorMessage = \"Failed\") }"}`,
			want: map[string]any{"op": "||",
				"left":  map[string]any{"selector": "$.eventName", "op": "=", "value": "ConsoleLogin"},
				"right": map[string]any{"selector": "$.errorMessage", "op": "=", "value": `"Failed"`},
			},
		},
		{
			name: "a regular expression of a JSON filter pattern is a value of kind regex",
			typ:  "aws_cloudwatch_log_metric_filter", key: "filter_expr",
			after: `{"pattern":"{ $.message = %CreateCustomerGateway% }"}`,
			want:  map[string]any{"selector": "$.message", "op": "=", "value": "%CreateCustomerGateway%", "kind": "regex"},
		},
		{
			name: "a pattern that is not a JSON filter pattern has no tree",
			typ:  "aws_cloudwatch_log_metric_filter", key: "filter_expr",
			after: `{"pattern":"ERROR"}`,
		},
		{
			name: "an unknown pattern has an unknown tree",
			typ:  "aws_cloudwatch_log_metric_filter", key: "filter_expr",
			after: `{"pattern":null}`, unknown: `{"pattern":true}`, mask: true,
		},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			unknown := row.unknown
			if unknown == "" {
				unknown = "{}"
			}
			addr := row.typ + ".x"
			doc := payloadOf(t, onePlan(row.typ, addr, `{}`, row.after, unknown, `{}`))
			computed, mask := computedOf(t, doc, row.typ, addr)
			if got := computed[row.key]; !reflect.DeepEqual(got, row.want) {
				t.Errorf("computed.%s = %#v, want %#v", row.key, got, row.want)
			}
			if got := mask[row.key]; !reflect.DeepEqual(got, row.mask) {
				t.Errorf("_unknowns.computed.%s = %#v, want %#v", row.key, got, row.mask)
			}
		})
	}
}

// TestDerivedConfigRows checks the derived keys of configurations where no
// plan decides them: what the unit leaves unknown because it does not know
// it, and what it knows that Terraform plans unknown.
func TestDerivedConfigRows(t *testing.T) {
	rows := []struct {
		name  string
		files map[string]string
		// addr is the instance of the resource type typ; path the computed
		// path checked, and want its value, or nil for an unknown one.
		typ, addr string
		path      []any
		want      any
	}{
		{
			name: "a provisioner has what reads self unknown",
			files: map[string]string{"main.tf": `resource "terraform_data" "x" {
  provisioner "local-exec" { command = "echo ${self.id}" }
}`},
			typ: "terraform_data", addr: "terraform_data.x", path: []any{"provisioners", 0, "command"},
		},
		{
			name: "the tags of a module call that passes providers are unknown",
			files: map[string]string{
				"main.tf": `provider "aws" { alias = "x" }
module "m" {
  source    = "./m"
  providers = { aws = aws.x }
}`,
				"m/main.tf": `resource "aws_sns_topic" "x" { name = "t" }`,
			},
			typ: "aws_sns_topic", addr: "module.m.aws_sns_topic.x", path: []any{"effective_tags"},
		},
		{
			name: "a policy encoding a sensitive value is unknown",
			files: map[string]string{"main.tf": `variable "action" {
  type      = string
  sensitive = true
  default   = "s3:*"
}
resource "aws_iam_policy" "x" {
  policy = jsonencode({ Statement = [{ Effect = "Allow", Action = var.action, Resource = aws_s3_bucket.b.arn }] })
}
resource "aws_s3_bucket" "b" {}`},
			typ: "aws_iam_policy", addr: "aws_iam_policy.x", path: []any{"policy_doc"},
		},
		{
			name: "a policy document whose one dynamic statement has an unknown for_each is unknown",
			files: map[string]string{"main.tf": `variable "actions" { type = list(string) }
data "aws_iam_policy_document" "d" {
  dynamic "statement" {
    for_each = var.actions
    content { actions = [statement.value] }
  }
}
resource "aws_iam_policy" "x" { policy = data.aws_iam_policy_document.d.json }`},
			typ: "aws_iam_policy", addr: "aws_iam_policy.x", path: []any{"policy_doc"},
		},
		{
			name: "the tags of a child module that configures its own provider are unknown",
			files: map[string]string{
				"main.tf": `provider "aws" {
  default_tags { tags = { Team = "root" } }
}
module "m" { source = "./m" }`,
				"m/main.tf": `provider "aws" {
  default_tags { tags = { Team = "child" } }
}
resource "aws_sns_topic" "x" { name = "t" }`,
			},
			typ: "aws_sns_topic", addr: "module.m.aws_sns_topic.x", path: []any{"effective_tags"},
		},
		{
			name: "the audit configs of a Google Cloud policy are unknown when there are two",
			files: map[string]string{"main.tf": `data "google_iam_policy" "p" {
  binding {
    role    = "roles/viewer"
    members = ["user:a@example.com"]
  }
  audit_config {
    service = "storage.googleapis.com"
    audit_log_configs { log_type = "DATA_READ" }
  }
  audit_config {
    service = "allServices"
    audit_log_configs { log_type = "DATA_WRITE" }
  }
}
resource "google_project_iam_policy" "x" {
  project     = "p"
  policy_data = data.google_iam_policy.p.policy_data
}`},
			typ: "google_project_iam_policy", addr: "google_project_iam_policy.x", path: []any{"policy_data_doc", "auditConfigs"},
		},
		{
			name: "the bindings of a Google Cloud policy are unknown when two have one role and condition",
			files: map[string]string{"main.tf": `data "google_iam_policy" "p" {
  binding {
    role    = "roles/viewer"
    members = ["user:a@example.com"]
  }
  binding {
    role    = "roles/viewer"
    members = ["user:b@example.com"]
  }
}
resource "google_project_iam_policy" "x" {
  project     = "p"
  policy_data = data.google_iam_policy.p.policy_data
}`},
			typ: "google_project_iam_policy", addr: "google_project_iam_policy.x", path: []any{"policy_data_doc", "bindings"},
		},
		{
			name: "a policy document that merges a document holding a sensitive value is unknown",
			files: map[string]string{"main.tf": `variable "action" {
  type      = string
  sensitive = true
  default   = "s3:*"
}
data "aws_iam_policy_document" "s" {
  statement { actions = [var.action] }
}
data "aws_iam_policy_document" "d" {
  source_policy_documents = [data.aws_iam_policy_document.s.json]
}
resource "aws_iam_policy" "x" { policy = data.aws_iam_policy_document.d.json }`},
			typ: "aws_iam_policy", addr: "aws_iam_policy.x", path: []any{"policy_doc"},
		},
		{
			name: "a policy whose interpolation writes its structure is unknown",
			files: map[string]string{"main.tf": `variable "statements" { type = string }
resource "aws_iam_policy" "x" {
  policy = <<EOF
{"Statement": ${var.statements}}
EOF
}`},
			typ: "aws_iam_policy", addr: "aws_iam_policy.x", path: []any{"policy_doc"},
		},
		{
			name: "a policy whose interpolation writes a key is unknown",
			files: map[string]string{"main.tf": `variable "key" { type = string }
resource "aws_iam_policy" "x" {
  policy = "{\"Statement\": [{\"${var.key}\": \"Allow\"}]}"
}`},
			typ: "aws_iam_policy", addr: "aws_iam_policy.x", path: []any{"policy_doc"},
		},
		{
			name: "a policy of the JSON syntax that interpolates an unknown value knows the rest",
			files: map[string]string{"main.tf.json": `{"resource": {"aws_s3_bucket": {"b": {}}, "aws_iam_policy": {"x": {
  "policy": "{\"Statement\": [{\"Effect\": \"Deny\", \"Resource\": \"${aws_s3_bucket.b.arn}\"}]}"}}}}`},
			typ: "aws_iam_policy", addr: "aws_iam_policy.x", path: []any{"policy_doc", "Statement", 0, "Effect"},
			want: "Deny",
		},
		{
			name: "a policy that interpolates a sensitive value has it unknown",
			files: map[string]string{"main.tf": `variable "action" {
  type      = string
  sensitive = true
  default   = "s3:*"
}
resource "aws_s3_bucket" "b" {}
resource "aws_iam_policy" "x" {
  policy = "{\"Statement\": [{\"Action\": \"${var.action}\", \"Resource\": \"${aws_s3_bucket.b.arn}\"}]}"
}`},
			typ: "aws_iam_policy", addr: "aws_iam_policy.x", path: []any{"policy_doc", "Statement", 0, "Action"},
		},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			dir := t.TempDir()
			for name, src := range row.files {
				path := filepath.Join(dir, name)
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			u, _, err := config.Decode(context.Background(), vfs.DiskFS{}, dir, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			inst := resourceOf(Payload(u), row.typ, row.addr)
			if inst == nil {
				t.Fatalf("no instance %s", row.addr)
			}
			got, gotMask := inst["computed"], inst["_unknowns"].(map[string]any)["computed"]
			for _, step := range row.path {
				got, gotMask = stepOf(got, step), maskAt(gotMask, step)
			}
			switch {
			case row.want == nil && gotMask != true:
				t.Errorf("computed%v = %#v, want it unknown", row.path, got)
			case row.want != nil && (gotMask != nil || !reflect.DeepEqual(got, row.want)):
				t.Errorf("computed%v = %#v (mask %#v), want %#v", row.path, got, gotMask, row.want)
			}
		})
	}
}

// stepOf is the field or element key of v, nil for none.
func stepOf(v, key any) any {
	switch v := v.(type) {
	case map[string]any:
		k, _ := key.(string)
		return v[k]
	case []any:
		if i, ok := key.(int); ok && i < len(v) {
			return v[i]
		}
	}
	return nil
}

// resourceOf is the document of the instance at typ and addr of doc, nil for
// none.
func resourceOf(doc map[string]any, typ, addr string) map[string]any {
	byType, _ := doc["resources"].(map[string]any)
	byAddr, _ := byType[typ].(map[string]any)
	inst, _ := byAddr[addr].(map[string]any)
	return inst
}
