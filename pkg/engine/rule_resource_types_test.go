/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package engine

import (
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/model"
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

func TestRuleTargetedResourceTypes_WildcardResourceBehavior(t *testing.T) {
	t.Run("provider-agnostic wildcard disables filtering", func(t *testing.T) {
		queries := []model.QueryMetadata{{Content: `
DatadogPolicy contains result if {
	some doc in input.document
	some resourceType, resources in doc.resource
	some name, resource in resources
	is_string(resource.policy_data)
}
`}}
		if targets := RuleTargetedResourceTypes(queries); targets != nil {
			t.Fatalf("expected nil targets for provider-agnostic wildcard, got %#v", targets)
		}
	})

	t.Run("single-provider rule with wildcard narrows to provider prefix", func(t *testing.T) {
		queries := []model.QueryMetadata{{Content: `
DatadogPolicy contains result if {
	some i, name
	_ := input.document[i].data.google_iam_policy[name]
}
DatadogPolicy contains result if {
	some doc in input.document
	some resourceType, resources in doc.resource
	some name, resource in resources
	is_string(resource.policy_data)
}
`}}
		targets := RuleTargetedResourceTypes(queries)
		if targets == nil {
			t.Fatal("expected non-nil targets narrowed to google_ prefix")
		}
		if !targets.Matches("google_project_iam_policy") {
			t.Error("expected google_project_iam_policy to match inferred google_ prefix")
		}
		if targets.Matches("datadog_monitor") || targets.Matches("vault_policy") {
			t.Error("unrelated provider resources must remain excluded")
		}
	})

	t.Run("variable-indexed resource with literal list stays filtered", func(t *testing.T) {
		queries := []model.QueryMetadata{{Content: `
DatadogPolicy contains result if {
	types := ["aws_alb", "aws_lb"]
	resource := input.document[i].resource[types[j]][name]
	resource.enable_deletion_protection == false
}
`}}
		targets := RuleTargetedResourceTypes(queries)
		if targets == nil {
			t.Fatal("expected non-nil targets from literal type list")
		}
		if !targets.Matches("aws_alb") || !targets.Matches("aws_lb") {
			t.Error("expected literal resource types to match")
		}
		if targets.Matches("datadog_monitor") {
			t.Error("unrelated provider resources must remain excluded")
		}
	})

	t.Run("local variable named resource does not create a fake target", func(t *testing.T) {
		queries := []model.QueryMetadata{{Content: `
DatadogPolicy contains result if {
	resource := input.document[i].resource[resource_type][name]
	not resource.labels.owner
}
`}}
		if targets := RuleTargetedResourceTypes(queries, `has_owner(resource) if resource.labels.owner`); targets != nil {
			t.Fatalf("expected nil targets when no real resource types are named, got %#v", targets)
		}
	})
}
