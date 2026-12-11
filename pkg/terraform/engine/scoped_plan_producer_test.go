// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.

package tfengine

import (
	"maps"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/engine"
	tfjson "github.com/hashicorp/terraform-json"
	"github.com/stretchr/testify/require"
)

const planPolicyDoc = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject"}]}`

// TestPlanPolicyComputed_OnlyPolicyAttributes: a JSON string is a policy document only in a
// policy attribute, as the HCL scan decodes it.
func TestPlanPolicyComputed_OnlyPolicyAttributes(t *testing.T) {
	got := extractPlanPolicyComputed(map[string]any{
		"policy":          planPolicyDoc,
		"assume_role_arn": planPolicyDoc,
	})
	require.Contains(t, got, "policy_doc")
	require.NotContains(t, got, "assume_role_arn_doc")
}

// notExplicitNull reports that no argument is written as null.
func notExplicitNull(string) bool { return false }

// TestPlanUnknownOmittedConditionalDefault: an omitted argument the provider defaults conditionally
// keeps the plan's unknown mark when the provider facts do not set it, so a rule does not read it
// as absent; a value the facts set has no mark, and an argument with no conditional default loses
// its mark as before.
func TestPlanUnknownOmittedConditionalDefault(t *testing.T) {
	const resType = "aws_elasticache_replication_group"
	exprs := map[string]*tfjson.Expression{}
	unknowns := map[string]any{"at_rest_encryption_enabled": true, "transit_encryption_enabled": true}
	cond := conditionalPlanUnknowns(resType, unknowns, exprs)
	require.Equal(t, []string{"at_rest_encryption_enabled"}, cond)

	pruned := pruneUnconfiguredUnknowns(map[string]any{}, maps.Clone(unknowns), exprs, false, notExplicitNull)
	require.NotContains(t, pruned, "transit_encryption_enabled")

	unresolved := restoreUnresolvedConditionalDefaults(map[string]any{}, maps.Clone(pruned), cond)
	require.Equal(t, true, unresolved["at_rest_encryption_enabled"], "the facts did not set it: the mark stays")

	resolved := restoreUnresolvedConditionalDefaults(map[string]any{"at_rest_encryption_enabled": "false"}, maps.Clone(pruned), cond)
	require.NotContains(t, resolved, "at_rest_encryption_enabled", "the facts set it: no mark")
}

// TestPlanInstanceBase: the block of an instance key is the traversal's index, so a key holding a
// bracket is not cut inside.
func TestPlanInstanceBase(t *testing.T) {
	require.Equal(t, "module.vpc.aws_subnet.s", planInstanceBase("module.vpc.aws_subnet.s[0]"))
	require.Equal(t, "aws_instance.x", planInstanceBase(`aws_instance.x["a[b"]`))
	require.Equal(t, "", planInstanceBase("aws_instance.x"))
}

// TestMarkIdentityContradictions: an HCL target whose identity the plan's known value is not is
// contradicted, even when the plan's resolver did not find it.
func TestMarkIdentityContradictions(t *testing.T) {
	managed := &engine.ScopedResource{
		ID: "aws_s3_bucket.managed", Type: "aws_s3_bucket", Attrs: map[string]any{"bucket": "managed-name"},
	}
	same := &engine.ScopedResource{
		ID: "aws_s3_bucket.same", Type: "aws_s3_bucket", Attrs: map[string]any{"bucket": "plan-name"},
	}
	u := unitOfResources(managed, same)
	res := &engine.ScopedResource{
		ID: "aws_s3_bucket_policy.p", Type: "aws_s3_bucket_policy", Attrs: map[string]any{"bucket": "plan-name"},
	}
	m := hclAttrMerge{attr: "bucket", hclConfirmed: []string{managed.ID, same.ID}}
	m.markIdentityContradictions(u, res)
	require.True(t, m.contradicted[managed.ID])
	require.False(t, m.contradicted[same.ID])
}
