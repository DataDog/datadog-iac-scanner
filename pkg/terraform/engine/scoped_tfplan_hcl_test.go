/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package tfengine

import (
	"context"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/engine"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/tfeval"
	"github.com/google/uuid"
	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	tfjson "github.com/hashicorp/terraform-json"
	"github.com/stretchr/testify/require"
)

// Plans load their roots concurrently, from the scan's services: each root
// and set of plan variables is evaluated once, and every load gets that
// evaluation, a failed one included.
func TestPlanHCLRootsLoadEvaluatesEachKeyOnce(t *testing.T) {
	var roots planHCLRoots
	keys := []string{
		planHCLRootKey("/repo/app", "vars-1"),
		planHCLRootKey("/repo/app", "vars-2"),
		planHCLRootKey("/repo/other", "vars-1"),
	}
	evaluations := make(map[string]*atomic.Int32, len(keys))
	for _, key := range keys {
		evaluations[key] = &atomic.Int32{}
	}
	results := make([][]*hclRootEdges, len(keys))
	var wg sync.WaitGroup
	for i, key := range keys {
		results[i] = make([]*hclRootEdges, 16)
		for j := range results[i] {
			wg.Add(1)
			go func() {
				defer wg.Done()
				results[i][j] = roots.load(key, func() *hclRootEdges {
					evaluations[key].Add(1)
					if key == keys[2] {
						return nil
					}
					return &hclRootEdges{declared: map[string]bool{key: true}}
				})
			}()
		}
	}
	wg.Wait()
	for i, key := range keys {
		require.Equal(t, int32(1), evaluations[key].Load(), key)
		for _, got := range results[i] {
			require.Same(t, results[i][0], got, key)
		}
	}
	require.NotSame(t, results[0][0], results[1][0], "other plan variables are another evaluation")
	require.Nil(t, results[2][0], "a root that cannot be built on stays so")
}

// Only a reference to the block itself, at most indexed then followed by
// attributes, is plain: a conditional, a function call, a template or a splat
// may be possible for another reason than the block's unknown count.
func TestPlainBlockReference(t *testing.T) {
	for _, tc := range []struct {
		expr, block, key string
		plain            bool
	}{
		{expr: `aws_network_acl.database[0].id`, block: "aws_network_acl.database", key: "[0]", plain: true},
		{expr: `aws_s3_bucket.b["logs"].arn`, block: "aws_s3_bucket.b", key: `["logs"]`, plain: true},
		{expr: `aws_subnet.s[count.index].id`, block: "aws_subnet.s", plain: true},
		{expr: `aws_subnet.s.id`, block: "aws_subnet.s", plain: true},
		{expr: `(aws_subnet.s[0].id)`, block: "aws_subnet.s", key: "[0]", plain: true},
		{expr: `[aws_security_group.g[0].id]`, block: "aws_security_group.g", key: "[0]", plain: true},
		{expr: `data.aws_ami.a[0].id`, block: "data.aws_ami.a", key: "[0]", plain: true},
		{expr: `aws_subnet.other[0].id`, block: "aws_subnet.s"},
		{expr: `var.on ? aws_subnet.s[0].id : null`, block: "aws_subnet.s"},
		{expr: `try(aws_subnet.s[0].id, null)`, block: "aws_subnet.s"},
		{expr: `"${aws_subnet.s[0].id}-x"`, block: "aws_subnet.s"},
		{expr: `aws_subnet.s[*].id`, block: "aws_subnet.s"},
		{expr: `[aws_subnet.s[0].id, aws_subnet.s[1].id]`, block: "aws_subnet.s"},
		{expr: `aws_subnet.s[0].tags["Name"]`, block: "aws_subnet.s"},
	} {
		t.Run(tc.expr, func(t *testing.T) {
			expr, diags := hclsyntax.ParseExpression([]byte(tc.expr), "", hcl.InitialPos)
			require.False(t, diags.HasErrors())
			key, plain := plainBlockReference(expr, tc.block)
			require.Equal(t, tc.plain, plain)
			require.Equal(t, tc.key, key)
		})
	}
}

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

// certaintyPlan is a plan of the target aws_s3_bucket.b and of aws_s3_bucket_policy.p, whose
// bucket is the expression exprs. Each argument is the JSON of one value.
func certaintyPlan(exprs, after, unknown, targetAfter, targetUnknown string) string {
	return fmt.Sprintf(`{
  "format_version": "1.2",
  "terraform_version": "1.9.0",
  "planned_values": {"root_module": {"resources": [
    {"address": "aws_s3_bucket.b", "mode": "managed", "type": "aws_s3_bucket", "name": "b",
     "provider_name": "registry.terraform.io/hashicorp/aws", "values": %[1]s},
    {"address": "aws_s3_bucket_policy.p", "mode": "managed", "type": "aws_s3_bucket_policy", "name": "p",
     "provider_name": "registry.terraform.io/hashicorp/aws", "values": %[3]s}
  ]}},
  "resource_changes": [
    {"address": "aws_s3_bucket.b", "mode": "managed", "type": "aws_s3_bucket", "name": "b",
     "provider_name": "registry.terraform.io/hashicorp/aws",
     "change": {"actions": ["create"], "before": null, "after": %[1]s, "after_unknown": %[2]s}},
    {"address": "aws_s3_bucket_policy.p", "mode": "managed", "type": "aws_s3_bucket_policy", "name": "p",
     "provider_name": "registry.terraform.io/hashicorp/aws",
     "change": {"actions": ["create"], "before": null, "after": %[3]s, "after_unknown": %[4]s}}
  ],
  "configuration": {"root_module": {"resources": [
    {"address": "aws_s3_bucket.b", "mode": "managed", "type": "aws_s3_bucket", "name": "b",
     "provider_config_key": "aws", "expressions": {"bucket": {"constant_value": "b"}}, "schema_version": 0},
    {"address": "aws_s3_bucket_policy.p", "mode": "managed", "type": "aws_s3_bucket_policy", "name": "p",
     "provider_config_key": "aws", "expressions": %[5]s, "schema_version": 0}
  ]}}
}`, targetAfter, targetUnknown, after, unknown, exprs)
}

// planCertaintyUnit builds the scoped unit of a plan JSON, as a scan of the plan alone does.
func planCertaintyUnit(t *testing.T, planJSON string) *engine.ScopedUnit {
	t.Helper()
	root := t.TempDir()
	lines := strings.Split(planJSON, "\n")
	fm := &model.FileMetadata{
		ID: uuid.NewString(), ScanID: "test", OriginalData: planJSON, Kind: model.KindTerraformPlan,
		FilePath: filepath.Join(root, "plan.tfplan.json"), LinesOriginalData: &lines,
	}
	unit, ok := buildSinglePlanScopedUnit(context.Background(), fm, root, nil)
	require.True(t, ok)
	require.NotNil(t, unit)
	return unit
}

// TestPlanLinkCertainty: a plan reference is a certain link exactly when the value it
// writes is the target's identity whatever the plan says of it: a direct reference, with
// the value unknown or known to match, in a block the plan has. Anything else is a possible
// link (or none, when a known value contradicts it).
func TestPlanLinkCertainty(t *testing.T) {
	const (
		direct     = `{"bucket":{"references":["aws_s3_bucket.b.id","aws_s3_bucket.b"]}}`
		withVar    = `{"bucket":{"references":["var.enabled","aws_s3_bucket.b.id","aws_s3_bucket.b"]}}`
		withCount  = `{"bucket":{"references":["count.index","aws_s3_bucket.b.id","aws_s3_bucket.b"]}}`
		nested     = `{"logging":[{"target_bucket":{"references":["aws_s3_bucket.b.id","aws_s3_bucket.b"]}}]}`
		otherArg   = `{"policy":{"references":["aws_s3_bucket.b.id","aws_s3_bucket.b"]}}`
		targetKnow = `{"bucket":"b","id":"b-id"}`
		targetUnk  = `{"bucket":"b"}`
		none       = `{}`
	)
	cases := []struct {
		name, attr, exprs, after, unknown, targetAfter, targetUnknown string
		want                                                          string // certain, possible or none
	}{
		{"unknown value of a direct reference", "bucket", direct, none, `{"bucket":true}`, targetUnk, `{"id":true}`, "certain"},
		{"known value matching the identity", "bucket", direct, `{"bucket":"b-id"}`, none, targetKnow, none, "certain"},
		{"known value matching none of the identities contradicts", "bucket", direct, `{"bucket":"other"}`, none, targetKnow, none, "none"},
		{"known list holding the identity", "bucket", direct, `{"bucket":["x","b-id"]}`, none, targetKnow, none, "certain"},
		{"list with an unknown element is the reference's value", "bucket", direct, `{"bucket":["x"]}`, `{"bucket":[true]}`, targetKnow, none, "certain"},
		{"variable in the expression", "bucket", withVar, none, `{"bucket":true}`, targetUnk, `{"id":true}`, "possible"},
		{"count.index in the expression", "bucket", withCount, none, `{"bucket":true}`, targetUnk, `{"id":true}`, "possible"},
		{"nested block the plan does not have", "logging.target_bucket", nested, `{"logging":[]}`, none, targetUnk, `{"id":true}`, "possible"},
		{"nested block the plan has, value unknown", "logging.target_bucket", nested, `{"logging":[{}]}`,
			`{"logging":[{"target_bucket":true}]}`, targetUnk, `{"id":true}`, "certain"},
		{"nested block with unknown existence", "logging.target_bucket", nested, none, `{"logging":true}`, targetUnk, `{"id":true}`, "possible"},
		// Plan JSON does not tell `"${aws_s3_bucket.b.id}-x"` from `aws_s3_bucket.b.id`: only an
		// argument naming the target's type makes the unknown value its identity.
		{"argument not naming the target's type", "policy", otherArg, none, `{"policy":true}`, targetUnk, `{"id":true}`, "possible"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			unit := planCertaintyUnit(t, certaintyPlan(c.exprs, c.after, c.unknown, c.targetAfter, c.targetUnknown))
			res := unit.ByID["aws_s3_bucket_policy.p"]
			require.NotNil(t, res)
			const target = "aws_s3_bucket.b"
			inRefs := slices.Contains(res.Refs["aws_s3_bucket"][c.attr], target)
			inInferred := slices.Contains(res.InferredRefs["aws_s3_bucket"][c.attr], target)
			switch c.want {
			case "certain":
				require.True(t, inRefs, "certain link")
				require.False(t, inInferred)
			case "possible":
				require.False(t, inRefs, "not certain")
				require.True(t, inInferred, "possible link")
			default:
				require.False(t, inRefs)
				require.False(t, inInferred)
			}
		})
	}
}

// TestPlanLinkCertaintyThroughVariable: a variable passed a direct reference is that
// reference's value in the module, so a link from the module's resource is certain.
func TestPlanLinkCertaintyThroughVariable(t *testing.T) {
	const plan = `{
  "format_version": "1.2",
  "terraform_version": "1.9.0",
  "planned_values": {"root_module": {"resources": [
    {"address": "aws_s3_bucket.b", "mode": "managed", "type": "aws_s3_bucket", "name": "b",
     "provider_name": "registry.terraform.io/hashicorp/aws", "values": {"bucket": "b"}}
  ], "child_modules": [{"address": "module.m", "resources": [
    {"address": "module.m.aws_s3_bucket_policy.p", "mode": "managed", "type": "aws_s3_bucket_policy", "name": "p",
     "provider_name": "registry.terraform.io/hashicorp/aws", "values": {}}
  ]}]}},
  "resource_changes": [
    {"address": "aws_s3_bucket.b", "mode": "managed", "type": "aws_s3_bucket", "name": "b",
     "provider_name": "registry.terraform.io/hashicorp/aws",
     "change": {"actions": ["create"], "before": null, "after": {"bucket": "b"}, "after_unknown": {"id": true}}},
    {"address": "module.m.aws_s3_bucket_policy.p", "module_address": "module.m", "mode": "managed",
     "type": "aws_s3_bucket_policy", "name": "p", "provider_name": "registry.terraform.io/hashicorp/aws",
     "change": {"actions": ["create"], "before": null, "after": {}, "after_unknown": {"bucket": true}}}
  ],
  "configuration": {"root_module": {
    "resources": [
      {"address": "aws_s3_bucket.b", "mode": "managed", "type": "aws_s3_bucket", "name": "b",
       "provider_config_key": "aws", "expressions": {"bucket": {"constant_value": "b"}}, "schema_version": 0}
    ],
    "module_calls": {"m": {"source": "./m",
      "expressions": {"bucket": {"references": ["aws_s3_bucket.b.id", "aws_s3_bucket.b"]}},
      "module": {"resources": [
        {"address": "aws_s3_bucket_policy.p", "mode": "managed", "type": "aws_s3_bucket_policy", "name": "p",
         "provider_config_key": "m:aws", "expressions": {"bucket": {"references": ["var.bucket"]}}, "schema_version": 0}
      ]}}}
  }}
}`
	unit := planCertaintyUnit(t, plan)
	res := unit.ByID["module.m.aws_s3_bucket_policy.p"]
	require.NotNil(t, res)
	require.Equal(t, tfeval.TypedEdgeMap{"aws_s3_bucket": {"bucket": {"aws_s3_bucket.b"}}}, res.Refs)
	require.Nil(t, res.InferredRefs)
}
