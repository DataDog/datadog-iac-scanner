/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package tfeval

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

const factTestType = "test_provider_facts_resource"

// withTestFacts registers spec for factTestType for the duration of the test.
func withTestFacts(t *testing.T, spec ProviderFactSpec) {
	t.Helper()
	providerFacts[factTestType] = spec
	t.Cleanup(func() { delete(providerFacts, factTestType) })
}

// TestApplyProviderFacts_Defaults: a default fills an omitted attribute, at the
// top level and inside each written element of a nested block, and nothing
// else: never a block, a written value, an unknown value or element. Inside a
// block an open dynamic block generates, the omitted attribute is unknown.
func TestApplyProviderFacts_Defaults(t *testing.T) {
	withTestFacts(t, ProviderFactSpec{Defaults: map[string]any{
		"enabled":                      false,
		"settings.level":               "OFF",
		"outer.inner.mode":             "DISABLED",
		"settings_object.single_value": 1,
	}})
	cases := []struct {
		name               string
		attrs, unknowns    map[string]any
		wantAttrs, wantUnk map[string]any
	}{
		{
			name:      "omitted top-level attribute and missing blocks",
			attrs:     map[string]any{},
			wantAttrs: map[string]any{"enabled": false},
		},
		{
			name:      "written values are kept",
			attrs:     map[string]any{"enabled": true, "settings": []any{map[string]any{"level": "INFO"}}},
			wantAttrs: map[string]any{"enabled": true, "settings": []any{map[string]any{"level": "INFO"}}},
		},
		{
			name: "each written element of a nested block",
			attrs: map[string]any{"enabled": true, "settings": []any{
				map[string]any{}, map[string]any{"level": "ERROR"}, map[string]any{"other": 1},
			}},
			wantAttrs: map[string]any{"enabled": true, "settings": []any{
				map[string]any{"level": "OFF"}, map[string]any{"level": "ERROR"}, map[string]any{"other": 1, "level": "OFF"},
			}},
		},
		{
			name:      "two levels of nested blocks",
			attrs:     map[string]any{"enabled": true, "outer": []any{map[string]any{"inner": []any{map[string]any{}}}}},
			wantAttrs: map[string]any{"enabled": true, "outer": []any{map[string]any{"inner": []any{map[string]any{"mode": "DISABLED"}}}}},
		},
		{
			name:      "a nested object, as .tf.json and Plan JSON may hold it",
			attrs:     map[string]any{"enabled": true, "settings_object": map[string]any{}},
			wantAttrs: map[string]any{"enabled": true, "settings_object": map[string]any{"single_value": 1}},
		},
		{
			name:      "an outer block without the inner block",
			attrs:     map[string]any{"enabled": true, "outer": []any{map[string]any{}}},
			wantAttrs: map[string]any{"enabled": true, "outer": []any{map[string]any{}}},
		},
		{
			name:      "unknown attribute and unknown block",
			attrs:     map[string]any{},
			unknowns:  map[string]any{"enabled": true, "settings": true},
			wantAttrs: map[string]any{},
			wantUnk:   map[string]any{"enabled": true, "settings": true},
		},
		{
			name: "unknown element, unknown slot and unknown attribute of an element",
			attrs: map[string]any{"enabled": true, "settings": []any{
				map[string]any{}, map[string]any{}, nil, map[string]any{},
			}},
			unknowns: map[string]any{"settings": []any{nil, true, true, map[string]any{"level": true}}},
			wantAttrs: map[string]any{"enabled": true, "settings": []any{
				map[string]any{"level": "OFF"}, map[string]any{}, nil, map[string]any{},
			}},
			wantUnk: map[string]any{"settings": []any{nil, true, true, map[string]any{"level": true}}},
		},
		{
			// A block a dynamic block generates is evaluated as if it exists.
			name:      "a block an open dynamic block generates",
			attrs:     map[string]any{"enabled": true, "settings": []any{map[string]any{}}, "outer": []any{map[string]any{"inner": []any{map[string]any{}}}}},
			wantAttrs: map[string]any{"enabled": true, "settings": []any{map[string]any{"level": "OFF"}}, "outer": []any{map[string]any{"inner": []any{map[string]any{"mode": "DISABLED"}}}}},
		},
		{
			name:      "an unknown resource",
			attrs:     map[string]any{"settings": []any{map[string]any{}}},
			unknowns:  map[string]any{scopedUnknownBlockKey: true},
			wantAttrs: map[string]any{"settings": []any{map[string]any{}}},
			wantUnk:   map[string]any{scopedUnknownBlockKey: true},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			unknowns := ApplyProviderFacts(factTestType, tc.attrs, tc.unknowns)
			require.Equal(t, tc.wantAttrs, tc.attrs)
			require.Equal(t, tc.wantUnk, unknowns)
		})
	}
}

// TestApplyProviderFacts_UnknownWhenOmitted: an attribute the provider decides
// at apply is marked unknown where it is omitted, at the top level and in each
// written element of a nested block, with the unknowns allocated as needed.
func TestApplyProviderFacts_UnknownWhenOmitted(t *testing.T) {
	withTestFacts(t, ProviderFactSpec{UnknownWhenOmitted: []string{"encrypted", "settings.level"}})
	cases := []struct {
		name            string
		attrs, unknowns map[string]any
		wantUnk         map[string]any
	}{
		{
			name:    "omitted top-level attribute, no block",
			attrs:   map[string]any{},
			wantUnk: map[string]any{"encrypted": true},
		},
		{
			name:    "written values",
			attrs:   map[string]any{"encrypted": false, "settings": []any{map[string]any{"level": "OFF"}}},
			wantUnk: nil,
		},
		{
			name:    "each written element, allocating the unknowns",
			attrs:   map[string]any{"encrypted": false, "settings": []any{map[string]any{}, map[string]any{"level": "OFF"}, map[string]any{}}},
			wantUnk: map[string]any{"settings": []any{map[string]any{"level": true}, nil, map[string]any{"level": true}}},
		},
		{
			name:     "an element's existing unknowns, a shorter unknown list and an unknown element",
			attrs:    map[string]any{"encrypted": false, "settings": []any{map[string]any{}, map[string]any{}, map[string]any{}}},
			unknowns: map[string]any{"settings": []any{map[string]any{"other": true}, true}},
			wantUnk:  map[string]any{"settings": []any{map[string]any{"other": true, "level": true}, true, map[string]any{"level": true}}},
		},
		{
			name:    "a block an open dynamic block generates",
			attrs:   map[string]any{"encrypted": false, "settings": []any{map[string]any{}}},
			wantUnk: map[string]any{"settings": []any{map[string]any{"level": true}}},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.wantUnk, ApplyProviderFacts(factTestType, tc.attrs, tc.unknowns))
		})
	}
}

// TestIsProviderDefault: IsProviderDefault matches a top-level default and
// IsProviderDefaultAt a default at a path, nested or not, ignoring the block
// indices; neither matches another value.
func TestIsProviderDefault(t *testing.T) {
	withTestFacts(t, ProviderFactSpec{Defaults: map[string]any{"enabled": false, "settings.level": "OFF"}})
	require.True(t, IsProviderDefault(factTestType, "enabled", false))
	require.False(t, IsProviderDefault(factTestType, "enabled", true))
	require.False(t, IsProviderDefault(factTestType, "level", "OFF"))
	require.False(t, IsProviderDefault("not_a_fact_type", "enabled", false))

	require.True(t, IsProviderDefaultAt(factTestType, []any{"settings", 1, "level"}, "OFF"))
	require.True(t, IsProviderDefaultAt(factTestType, []any{"enabled"}, false))
	require.False(t, IsProviderDefaultAt(factTestType, []any{"settings", 0, "level"}, "INFO"))
	require.False(t, IsProviderDefaultAt(factTestType, []any{"level"}, "OFF"))
	require.False(t, IsProviderDefaultAt(factTestType, []any{"settings", 0.5, "level"}, "OFF"))
	require.False(t, IsProviderDefaultAt("not_a_fact_type", []any{"settings", 0, "level"}, "OFF"))
}

// TestApplyProviderFacts_ConditionalDefaults: a conditional default fills an
// omitted attribute, at the top level and in each written element of a nested
// block, only where all its conditions hold on that block: equals and absent.
// A condition on an unknown attribute, or on a block an open dynamic block
// generates, cannot be known, so the omitted attribute is unknown; a condition
// that does not hold leaves it absent. An omitted condition attribute is tested
// at its own default.
func TestApplyProviderFacts_ConditionalDefaults(t *testing.T) {
	withTestFacts(t, ProviderFactSpec{
		Defaults: map[string]any{"engine": "redis"},
		ConditionalDefaults: []ConditionalDefault{
			{Path: "encrypted", Value: false, When: []DefaultCondition{{Attr: "engine", Op: ConditionEquals, Value: "redis"}}},
			{Path: "encrypted", Value: true, When: []DefaultCondition{{Attr: "engine", Op: ConditionEquals, Value: "valkey"}}},
			{Path: "public", Value: "Enabled", When: []DefaultCondition{{Attr: "subnet_id", Op: ConditionAbsent}}},
			{Path: "rule.protocol", Value: "ALL", When: []DefaultCondition{
				{Attr: "template_id", Op: ConditionAbsent},
				{Attr: "template_group", Op: ConditionAbsent},
			}},
			{Path: "node.public_ip", Value: true, When: []DefaultCondition{{Attr: "bandwidth", Op: ConditionEquals, Value: 10}}},
			{Path: "node.mode", Value: "fast", When: []DefaultCondition{{Attr: "size", Op: ConditionEquals, Value: 2}}},
			// An earlier entry's default is the condition attribute's own.
			{Path: "level", Value: "high", When: []DefaultCondition{{Attr: "public", Op: ConditionEquals, Value: "Enabled"}}},
		},
	})
	cases := []struct {
		name               string
		attrs, unknowns    map[string]any
		wantAttrs, wantUnk map[string]any
	}{
		{
			name:      "conditions on omitted attributes, tested at their own defaults",
			attrs:     map[string]any{},
			wantAttrs: map[string]any{"engine": "redis", "encrypted": false, "public": "Enabled", "level": "high"},
		},
		{
			name:      "equals, and an absent condition that does not hold",
			attrs:     map[string]any{"engine": "valkey", "subnet_id": "subnet-1"},
			wantAttrs: map[string]any{"engine": "valkey", "subnet_id": "subnet-1", "encrypted": true},
		},
		{
			name:      "equals that does not hold, a null attribute is absent, written values are kept",
			attrs:     map[string]any{"engine": "memcached", "subnet_id": nil, "level": "low"},
			wantAttrs: map[string]any{"engine": "memcached", "subnet_id": nil, "public": "Enabled", "level": "low"},
		},
		{
			name:      "unknown condition attributes",
			attrs:     map[string]any{},
			unknowns:  map[string]any{"engine": true, "subnet_id": true},
			wantAttrs: map[string]any{},
			wantUnk: map[string]any{
				"engine": true, "subnet_id": true, "encrypted": true, "public": true, "level": true,
			},
		},
		{
			name: "each written element of a nested block, on its own attributes",
			attrs: map[string]any{"engine": "redis", "encrypted": true, "subnet_id": "s", "rule": []any{
				map[string]any{}, map[string]any{"template_id": "t"}, map[string]any{"template_group": "g"}, map[string]any{"protocol": "TCP"},
			}},
			wantAttrs: map[string]any{"engine": "redis", "encrypted": true, "subnet_id": "s", "rule": []any{
				map[string]any{"protocol": "ALL"}, map[string]any{"template_id": "t"}, map[string]any{"template_group": "g"}, map[string]any{"protocol": "TCP"},
			}},
		},
		{
			name: "a number equal to the condition's, in HCL and JSON types",
			attrs: map[string]any{"engine": "redis", "encrypted": true, "subnet_id": "s", "node": []any{
				map[string]any{"bandwidth": int64(10), "size": int64(2)},
				map[string]any{"bandwidth": float64(0.5), "size": json.Number("2")},
				map[string]any{"bandwidth": json.Number("10"), "size": float64(2)},
				map[string]any{"bandwidth": int64(0), "size": int64(3)},
				map[string]any{"bandwidth": "10", "size": "2"},
				map[string]any{},
			}},
			wantAttrs: map[string]any{"engine": "redis", "encrypted": true, "subnet_id": "s", "node": []any{
				map[string]any{"bandwidth": int64(10), "size": int64(2), "public_ip": true, "mode": "fast"},
				map[string]any{"bandwidth": float64(0.5), "size": json.Number("2"), "mode": "fast"},
				map[string]any{"bandwidth": json.Number("10"), "size": float64(2), "public_ip": true, "mode": "fast"},
				map[string]any{"bandwidth": int64(0), "size": int64(3)},
				map[string]any{"bandwidth": "10", "size": "2"},
				map[string]any{},
			}},
		},
		{
			name:     "an unknown condition attribute of an element",
			attrs:    map[string]any{"engine": "redis", "encrypted": true, "subnet_id": "s", "node": []any{map[string]any{}, map[string]any{"bandwidth": int64(1)}}},
			unknowns: map[string]any{"node": []any{map[string]any{"bandwidth": true}}},
			wantAttrs: map[string]any{"engine": "redis", "encrypted": true, "subnet_id": "s", "node": []any{
				map[string]any{}, map[string]any{"bandwidth": int64(1)},
			}},
			wantUnk: map[string]any{"node": []any{map[string]any{"bandwidth": true, "public_ip": true}}},
		},
		{
			// Generated blocks are evaluated as if they exist: rule has no template
			// group, so its default applies; node's bandwidth is not 10.
			name: "a block an open dynamic block generates",
			attrs: map[string]any{"engine": "redis", "encrypted": true, "subnet_id": "s",
				"node": []any{map[string]any{"bandwidth": int64(1)}}, "rule": []any{map[string]any{}}},
			wantAttrs: map[string]any{"engine": "redis", "encrypted": true, "subnet_id": "s",
				"node": []any{map[string]any{"bandwidth": int64(1)}}, "rule": []any{map[string]any{"protocol": "ALL"}}},
		},
		{
			name:      "an unknown resource",
			attrs:     map[string]any{},
			unknowns:  map[string]any{scopedUnknownBlockKey: true},
			wantAttrs: map[string]any{},
			wantUnk:   map[string]any{scopedUnknownBlockKey: true},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			unknowns := ApplyProviderFacts(factTestType, tc.attrs, tc.unknowns)
			require.Equal(t, tc.wantAttrs, tc.attrs)
			require.Equal(t, tc.wantUnk, unknowns)
		})
	}
}

// TestIsProviderDefault_Conditional: a value of a conditional default is a
// provider default for the fix path, at the top level and nested, and another
// value is not.
func TestIsProviderDefault_Conditional(t *testing.T) {
	withTestFacts(t, ProviderFactSpec{ConditionalDefaults: []ConditionalDefault{
		{Path: "encrypted", Value: "false", When: []DefaultCondition{{Attr: "engine", Op: ConditionEquals, Value: "redis"}}},
		{Path: "encrypted", Value: "true", When: []DefaultCondition{{Attr: "engine", Op: ConditionEquals, Value: "valkey"}}},
		{Path: "rule.protocol", Value: "ALL", When: []DefaultCondition{{Attr: "template_id", Op: ConditionAbsent}}},
	}})
	require.True(t, IsProviderDefault(factTestType, "encrypted", "false"))
	require.True(t, IsProviderDefault(factTestType, "encrypted", "true"))
	require.False(t, IsProviderDefault(factTestType, "encrypted", false))
	require.True(t, IsProviderDefaultAt(factTestType, []any{"rule", 2, "protocol"}, "ALL"))
	require.True(t, IsProviderDefaultAt(factTestType, []any{"encrypted"}, "true"))
	require.False(t, IsProviderDefaultAt(factTestType, []any{"rule", 0, "protocol"}, "TCP"))
}

// TestApplyProviderFacts_UnknownConditionMarksDefault: a conditional default
// whose condition is unknown cannot be known to apply, so its attribute is
// unknown, as in a Plan, rather than absent.
func TestApplyProviderFacts_UnknownConditionMarksDefault(t *testing.T) {
	withTestFacts(t, ProviderFactSpec{ConditionalDefaults: []ConditionalDefault{
		{Path: "at_rest_encryption_enabled", Value: true, When: []DefaultCondition{{Attr: "engine", Op: ConditionEquals, Value: "valkey"}}},
	}})
	attrs := map[string]any{}
	unknowns := ApplyProviderFacts(factTestType, attrs, map[string]any{"engine": true})
	require.Equal(t, map[string]any{}, attrs)
	require.Equal(t, map[string]any{"engine": true, "at_rest_encryption_enabled": true}, unknowns)

	attrs = map[string]any{"engine": "redis"}
	unknowns = ApplyProviderFacts(factTestType, attrs, nil)
	require.Equal(t, map[string]any{"engine": "redis"}, attrs, "a condition that does not hold leaves the attribute absent")
	require.Nil(t, unknowns)
}

// TestIsProviderDefault_NonScalar: a value that is not a scalar, such as a
// block, is never a provider default, and does not panic.
func TestIsProviderDefault_NonScalar(t *testing.T) {
	withTestFacts(t, ProviderFactSpec{Defaults: map[string]any{"enabled": true}})
	require.False(t, IsProviderDefault(factTestType, "enabled", map[string]any{"a": 1}))
	require.False(t, IsProviderDefault(factTestType, "enabled", []any{true}))
	require.True(t, IsProviderDefault(factTestType, "enabled", true))
}

// TestCoerceTerraformBool: only the strings Terraform converts to a bool are
// coerced.
func TestCoerceTerraformBool(t *testing.T) {
	for in, want := range map[string]bool{"true": true, "1": true, "false": false, "0": false} {
		got, ok := coerceTerraformBool(in)
		require.True(t, ok, in)
		require.Equal(t, want, got, in)
	}
	for _, in := range []string{"", "yes", "TRUE", " true", "2"} {
		_, ok := coerceTerraformBool(in)
		require.False(t, ok, in)
	}
	_, ok := coerceTerraformBool(true)
	require.False(t, ok, "a bool is not a string to coerce")
}

// TestApplyProviderFacts_AWSv6DefaultsNotApplied: the AWS v6 defaults that
// changed from v5 are not applied whatever the provider version, so an omitted
// encrypted or publicly_accessible stays absent, as with v5 HCL.
func TestApplyProviderFacts_AWSv6DefaultsNotApplied(t *testing.T) {
	for _, resType := range []string{"aws_efs_file_system", "aws_redshift_cluster"} {
		attrs := map[string]any{}
		unknowns := ApplyProviderFacts(resType, attrs, nil)
		require.NotContains(t, attrs, "encrypted", resType)
		require.NotContains(t, attrs, "publicly_accessible", resType)
		require.Nil(t, unknowns, resType)
	}
}

// TestApplyProviderFacts_ConfirmedDefaults: each default confirmed against the
// provider source or documentation fills an omitted attribute with its value,
// and each computed one is unknown; a conditional default holds or not on the
// attribute it depends on.
func TestApplyProviderFacts_ConfirmedDefaults(t *testing.T) {
	cases := []struct {
		name, resType string
		attrs         map[string]any
		wantAttrs     map[string]any
		wantUnk       map[string]any
	}{
		{
			name:      "aws_db_instance auto minor upgrade",
			resType:   "aws_db_instance",
			attrs:     map[string]any{},
			wantAttrs: map[string]any{"auto_minor_version_upgrade": true},
		},
		{
			name:      "aws_iam_account_password_policy character classes",
			resType:   "aws_iam_account_password_policy",
			attrs:     map[string]any{},
			wantAttrs: map[string]any{"allow_users_to_change_password": true, "max_password_age": 0, "minimum_password_length": 6, "password_reuse_prevention": 0, "require_lowercase_characters": false, "require_numbers": false, "require_symbols": false, "require_uppercase_characters": false},
		},
		{
			name:      "aws_elasticache_cluster engine decided by the replication group",
			resType:   "aws_elasticache_cluster",
			attrs:     map[string]any{},
			wantAttrs: map[string]any{},
			wantUnk:   map[string]any{"engine": true},
		},
		{
			name:      "google_container_cluster networking mode decided at create",
			resType:   "google_container_cluster",
			attrs:     map[string]any{},
			wantAttrs: map[string]any{"enable_shielded_nodes": true},
			wantUnk:   map[string]any{"networking_mode": true},
		},
		{
			name:      "tencentcloud_instance public IP and monitor",
			resType:   "tencentcloud_instance",
			attrs:     map[string]any{},
			wantAttrs: map[string]any{"allocate_public_ip": false, "disable_monitor_service": false},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			unk := ApplyProviderFacts(tc.resType, tc.attrs, nil)
			require.Equal(t, tc.wantAttrs, tc.attrs)
			require.Equal(t, tc.wantUnk, unk)
		})
	}
}
