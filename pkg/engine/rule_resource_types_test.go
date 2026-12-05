/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package engine

import (
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/open-policy-agent/opa/v1/ast"
)

func TestRuleTargetedResourceTypes(t *testing.T) {
	queries := []model.QueryMetadata{
		{Content: `
DatadogPolicy contains result if {
	resource := input.document[i].resource.aws_s3_bucket[name]
	resource.acl == "public-read"
}
`},
		{Content: `
DatadogPolicy contains result if {
	some resource in input.document[i].resource["google_storage_bucket"]
	not resource.uniform_bucket_level_access
}
`},
		{Content: `
DatadogPolicy contains result if {
	module := input.document[i].module[name]
	common_lib.module_equivalent_key("aws", module.source, "aws_sqs_queue", key)
}
`},
		{Content: `
DatadogPolicy contains result if {
	data := input.document[i].data.aws_ami[name]
	not data.owners
	metadata.name == "x"
	common := data.generic.common
}
`},
		{Content: `
taggable contains resource if {
	some resource_type, resource in doc.resource
	startswith(resource_type, "azurerm_")
}
`},
	}
	library := `check_supports_tags(t) if { t == "aws_instance" }`

	targets := RuleTargetedResourceTypes(queries, library)
	if targets == nil {
		t.Fatal("expected targets from a non-empty ruleset")
	}

	for _, typ := range []string{
		"aws_s3_bucket",           // read off a document by field
		"google_storage_bucket",   // read off a document by key
		"aws_sqs_queue",           // passed to a library helper
		"aws_instance",            // named only in a library
		"azurerm_anything_at_all", // whole provider selected by prefix
		"aws_ami",                 // read off a document's data blocks
	} {
		if !targets.Matches(typ) {
			t.Errorf("%s should be matched by some rule", typ)
		}
	}
	for _, typ := range []string{"vault_identity_group", "datadog_monitor", "name", "owners", "generic"} {
		if targets.Matches(typ) {
			t.Errorf("%s is named by no rule and should not be matched", typ)
		}
	}
}

// With no rule text to read, the filter must not narrow the scan.
func TestRuleTargetedResourceTypes_EmptyRulesetDisablesFiltering(t *testing.T) {
	if targets := RuleTargetedResourceTypes(nil); targets != nil {
		t.Fatalf("expected nil targets, got %#v", targets)
	}
	var none *RuleTargets
	if !none.Matches("anything_at_all") {
		t.Fatal("a nil filter must match everything")
	}
}

func TestRuleTargetedResourceTypes_WildcardDisablesFiltering(t *testing.T) {
	queries := []model.QueryMetadata{
		{Content: `bucket := input.document[i].resource.aws_s3_bucket_object[name]`},
		{Content: `some typ, res in input.document[i].resource`},
	}
	if targets := RuleTargetedResourceTypes(queries); targets != nil {
		t.Fatalf("expected nil targets when a provider-agnostic wildcard rule is present, got %#v", targets)
	}

	singleProvider := []model.QueryMetadata{
		{Content: `lb_types := ["aws_alb", "aws_lb"]
resource := input.document[i].resource[lb_types[x]][name]`},
	}
	targets := RuleTargetedResourceTypes(singleProvider)
	if targets == nil || !targets.Matches("aws_alb") || targets.Matches("datadog_monitor") {
		t.Fatalf("expected single-provider dynamic index to keep filtering enabled for aws_, got %#v", targets)
	}
}

func TestRuleInputFormat(t *testing.T) {
	scoped, err := ast.ParseModuleWithOpts("scoped.rego", `package datadog
import data.datadog.output as dd_output
results contains result if {
	some b in input.resources.aws_s3_bucket
	result := dd_output.format(b, [], null)
}`, ast.ParserOptions{RegoVersion: ast.RegoV1})
	if err != nil {
		t.Fatalf("parse scoped: %v", err)
	}
	if got := RuleInputFormat(scoped); got != InputFormatResources {
		t.Fatalf("RuleInputFormat(scoped) = %v, want InputFormatResources", got)
	}

	legacy, err := ast.ParseModuleWithOpts("legacy.rego", `package datadog
DatadogPolicy contains result if {
	some i, n
	_ := input.document[i].resource.aws_s3_bucket[n]
	result := {"documentId": input.document[i].id}
}`, ast.ParserOptions{RegoVersion: ast.RegoV1})
	if err != nil {
		t.Fatalf("parse legacy: %v", err)
	}
	if got := RuleInputFormat(legacy); got != InputFormatDocument {
		t.Fatalf("RuleInputFormat(legacy) = %v, want InputFormatDocument", got)
	}
}
