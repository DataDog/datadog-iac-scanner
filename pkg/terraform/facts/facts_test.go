/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package facts

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/zclconf/go-cty/cty"
)

// TestParse refuses a row of the input data of the terraform_policy library
// that does not hold: the rows are data of the rules, which a scan is given.
func TestParse(t *testing.T) {
	for name, row := range map[string]string{
		"a field rows do not have":       `{"types": ["aws_ebs_volume"], "path": "encrypted", "value": true, "majors": [6], "default": true}`,
		"a type with no schema":          `{"types": ["aws_nothing"], "path": "x", "value": null, "majors": [6]}`,
		"a provider with no schema":      `{"provider": "hashicorp/nothing", "path": "tags", "value": null, "majors": [6]}`,
		"a Required attribute":           `{"types": ["aws_s3_bucket_acl"], "path": "bucket", "value": "b", "majors": [6]}`,
		"a value of another type":        `{"types": ["aws_ebs_volume"], "path": "encrypted", "value": "yes", "majors": [6]}`,
		"no major":                       `{"types": ["aws_ebs_volume"], "path": "encrypted", "value": true}`,
		"no value":                       `{"types": ["aws_ebs_volume"], "path": "encrypted", "majors": [6]}`,
		"an unknown row with a value":    `{"types": ["aws_ebs_volume"], "path": "encrypted", "unknown": true, "value": true, "majors": [6], "reason": "r"}`,
		"an unknown row with no reason":  `{"types": ["aws_ebs_volume"], "path": "encrypted", "unknown": true, "majors": [6]}`,
		"a required top-level attribute": `{"types": ["aws_ebs_volume"], "path": "encrypted", "required": true, "majors": [6], "reason": "r"}`,
		"a type Terraform plans":         `{"types": ["terraform_data"], "path": "input", "value": null, "majors": [1]}`,
		"a condition on no sibling":      `{"types": ["aws_ebs_volume"], "path": "encrypted", "value": true, "majors": [6], "when": {"nothing": 1}}`,
		"an applied row not unknown":     `{"types": ["aws_efs_file_system"], "path": "kms_key_id", "value": null, "applied": null, "majors": [6]}`,
		"a link condition on no attribute": `{"types": ["aws_lb_listener"], "path": "protocol", "unknown": true, "reason": "r", ` +
			`"applied": "HTTP", "majors": [6], "linked": {"path": "load_balancer_arn", "types": ["aws_lb"], "when": {"nothing": 1}}}`,
		"an applied value of another type": `{"types": ["aws_efs_file_system"], "path": "kms_key_id", "unknown": true, "reason": "r", ` +
			`"applied": {}, "majors": [6]}`,
		"a condition through a block a later row sets": `{"types": ["aws_ecs_task_definition"], "path": "network_mode", "unknown": true, ` +
			`"reason": "r", "applied": "bridge", "majors": [6], "when": {"runtime_platform.operating_system_family": null}}, ` +
			`{"types": ["aws_ecs_task_definition"], "path": "runtime_platform", "unknown": true, "reason": "r", "majors": [6]}`,
		"unsent with no reason": `{"types": ["aws_redshift_cluster"], "path": "encrypted", "value": false, "unsent": false, "majors": [5]}`,
	} {
		_, err := Parse([]byte(`{"terraform_facts": [` + row + `]}`))
		assert.Error(t, err, name)
	}
}

// TestApplyPartlyUnknownCondition leaves an omitted attribute unknown when
// the sibling a condition of its row reads holds an unknown value.
func TestApplyPartlyUnknownCondition(t *testing.T) {
	table, err := Parse([]byte(`{"terraform_facts": [
		{"types": ["aws_security_group"], "path": "revoke_rules_on_delete", "value": false, "majors": [6], "when": {"tags": {"k": "v"}}}
	]}`))
	require.NoError(t, err)
	attrs := map[string]cty.Value{
		"revoke_rules_on_delete": cty.NullVal(cty.Bool),
		"tags":                   cty.MapVal(map[string]cty.Value{"k": cty.UnknownVal(cty.String)}),
	}
	table.ApplyAttrs("aws_security_group", 6, attrs)
	assert.False(t, attrs["revoke_rules_on_delete"].IsKnown())
}

// TestApplied reads the value the service applies for what a configuration
// omits, or writes null, which Terraform reads as omitted, and leaves unknown
// what it writes unknown; in a plan, only where the configuration is proven
// to omit it.
func TestApplied(t *testing.T) {
	table, err := Parse([]byte(`{"terraform_facts": [
		{"types": ["aws_efs_file_system"], "path": "kms_key_id", "unknown": true, "reason": "r", "applied": null, "majors": [6]},
		{"types": ["google_storage_bucket"], "path": "soft_delete_policy", "unknown": true, "reason": "r",
		 "applied": [{"retention_duration_seconds": 604800}], "majors": [6]},
		{"types": ["aws_ecs_task_definition"], "path": "network_mode", "unknown": true, "reason": "r", "applied": "bridge",
		 "when": {"runtime_platform.operating_system_family": null}, "majors": [6]}
	]}`))
	require.NoError(t, err)
	block := cty.Object(map[string]cty.Type{"effective_time": cty.String, "retention_duration_seconds": cty.Number})
	applied := `cty.ListVal([]cty.Value{cty.ObjectVal(map[string]cty.Value{"effective_time":cty.UnknownVal(cty.String), ` +
		`"retention_duration_seconds":cty.NumberIntVal(604800)})})`
	for _, row := range []struct {
		name, typ, attr string
		in              cty.Value
		plan, proven    bool
		want            string
	}{
		{"omitted or written null", "aws_efs_file_system", "kms_key_id", cty.NullVal(cty.String), false, false, "cty.NullVal(cty.String)"},
		{"an omitted block", "google_storage_bucket", "soft_delete_policy", cty.ListValEmpty(block), false, false, applied},
		{"a plan's omitted attribute", "aws_efs_file_system", "kms_key_id", cty.UnknownVal(cty.String), true, true, "cty.NullVal(cty.String)"},
	} {
		attrs := map[string]cty.Value{row.attr: row.in}
		if row.plan {
			attrs = table.Planned(row.typ, 6, cty.ObjectVal(attrs), func([]string, cty.Value, func(cty.Value) (bool, bool)) bool { return row.proven }, cty.NilVal).AsValueMap()
		} else {
			table.ApplyAttrs(row.typ, 6, attrs)
		}
		assert.Equal(t, row.want, attrs[row.attr].GoString(), row.name)
	}
	// A condition through a block the configuration writes none of reads null;
	// through an unknown block, unknown.
	platform := cty.Object(map[string]cty.Type{"cpu_architecture": cty.String, "operating_system_family": cty.String})
	for _, c := range []struct {
		in   cty.Value
		want string
	}{
		{cty.ListValEmpty(platform), `cty.StringVal("bridge")`},
		{cty.UnknownVal(cty.List(platform)), "cty.UnknownVal(cty.String)"},
	} {
		attrs := map[string]cty.Value{"network_mode": cty.NullVal(cty.String), "runtime_platform": c.in}
		table.ApplyAttrs("aws_ecs_task_definition", 6, attrs)
		assert.Equal(t, c.want, attrs["network_mode"].GoString(), c.in.GoString())
	}
	// planShape leaves an omitted attribute null only where a row proves it.
	assert.True(t, table.Nulls("aws_efs_file_system", 6)([]string{"kms_key_id"}, nil))
}

// TestUnsent reads a written value the provider does not send as omitted, and
// leaves unknown, in a configuration and in a plan, a value the provider does
// not send where the conditions of its row do not hold.
func TestUnsent(t *testing.T) {
	table, err := Parse([]byte(`{"terraform_facts": [
		{"types": ["aws_redshift_cluster"], "path": "encrypted", "value": false, "applied": true, "unsent": false,
		 "when": {"snapshot_identifier": null}, "majors": [5], "reason": "r"}
	]}`))
	require.NoError(t, err)
	restored := cty.StringVal("snap")
	for _, row := range []struct {
		name     string
		in, snap cty.Value
		plan     bool
		want     cty.Value
	}{
		{"written true", cty.True, cty.NullVal(cty.String), false, cty.True},
		{"restored, written false", cty.False, restored, false, cty.UnknownVal(cty.Bool)},
		{"a plan's false", cty.False, cty.NullVal(cty.String), true, cty.True},
		{"a restored plan's false", cty.False, restored, true, cty.UnknownVal(cty.Bool)},
		{"omitted, snapshot unknown", cty.NullVal(cty.Bool), cty.UnknownVal(cty.String), false, cty.UnknownVal(cty.Bool)},
		{"a plan's false, snapshot unknown", cty.False, cty.UnknownVal(cty.String), true, cty.UnknownVal(cty.Bool)},
	} {
		attrs := map[string]cty.Value{"encrypted": row.in, "snapshot_identifier": row.snap}
		if row.plan {
			attrs = table.Planned("aws_redshift_cluster", 5, cty.ObjectVal(attrs), func([]string, cty.Value, func(cty.Value) (bool, bool)) bool { return true }, cty.NilVal).AsValueMap()
		} else {
			table.ApplyAttrs("aws_redshift_cluster", 5, attrs)
		}
		assert.True(t, row.want.RawEquals(attrs["encrypted"]), "%s: %#v", row.name, attrs["encrypted"])
	}
	// The row says nothing of major 6: a written false stays.
	attrs := map[string]cty.Value{"encrypted": cty.False, "snapshot_identifier": cty.NullVal(cty.String)}
	table.ApplyAttrs("aws_redshift_cluster", 6, attrs)
	assert.True(t, cty.False.RawEquals(attrs["encrypted"]), "major 6: %#v", attrs["encrypted"])
}

// TestWhenSet applies a row of when_set only where the sibling is known, not
// null and not empty.
func TestWhenSet(t *testing.T) {
	table, err := Parse([]byte(`{"terraform_facts": [
		{"types": ["aws_lb_listener"], "path": "protocol", "unknown": true, "applied": "HTTPS",
		 "when_set": ["certificate_arn"], "majors": [6], "reason": "r"}
	]}`))
	require.NoError(t, err)
	for _, c := range []struct {
		cert cty.Value
		want cty.Value
	}{
		{cty.StringVal("arn"), cty.StringVal("HTTPS")},
		{cty.NullVal(cty.String), cty.UnknownVal(cty.String)},
		{cty.StringVal(""), cty.UnknownVal(cty.String)},
		{cty.UnknownVal(cty.String), cty.UnknownVal(cty.String)},
	} {
		attrs := map[string]cty.Value{"protocol": cty.NullVal(cty.String), "certificate_arn": c.cert}
		table.ApplyAttrs("aws_lb_listener", 6, attrs)
		assert.True(t, c.want.RawEquals(attrs["protocol"]), "%#v: %#v", c.cert, attrs["protocol"])
	}
}
