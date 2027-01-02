/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package plan

import (
	"testing"

	"github.com/zclconf/go-cty/cty"

	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/facts"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/unit"
)

// A plan may be made from another configuration than its root: a value of a
// row with a link condition is the plan's when the plan's own target meets
// the condition, not the root's. No rule fixture reaches it, since a twin is
// planned from its configuration. A plan read alone reads the condition on
// the target it certainly links to as well.
func TestMergeLinkedRowReadsThePlansTarget(t *testing.T) {
	table, err := facts.Parse([]byte(`{"` + facts.Key + `": [{"types": ["aws_lb_listener"], "path": "protocol", "unknown": true, "applied": "HTTP", "majors": [6], "when": {"certificate_arn": null}, "linked": {"path": "load_balancer_arn", "types": ["aws_lb"], "when": {"load_balancer_type": "application"}}, "reason": "test"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	lbAddr := unit.Addr{Mode: unit.Managed, Type: "aws_lb", Name: "x"}
	lAddr := unit.Addr{Mode: unit.Managed, Type: "aws_lb_listener", Name: "l"}
	mk := func(lbType string, protocol cty.Value) *unit.Unit {
		lb := &unit.Instance{Addr: lbAddr, Major: 6, Value: cty.ObjectVal(map[string]cty.Value{"load_balancer_type": cty.StringVal(lbType)})}
		l := &unit.Instance{Addr: lAddr, Major: 6, Value: cty.ObjectVal(map[string]cty.Value{
			"protocol": protocol, "certificate_arn": cty.NullVal(cty.String), "load_balancer_arn": cty.UnknownVal(cty.String),
		}), Edges: []unit.Edge{{Path: []string{"load_balancer_arn"}, To: lbAddr, Certain: true}}}
		return &unit.Unit{Instances: []*unit.Instance{lb, l}}
	}
	// A root value other than the row's is one its configuration writes, which
	// does not prove the row.
	for _, tc := range []struct {
		planLB, rootProtocol string
		want                 cty.Value
	}{
		{"network", "HTTP", cty.UnknownVal(cty.String)},
		{"application", "HTTP", cty.StringVal("HTTP")},
		{"application", "HTTPS", cty.UnknownVal(cty.String)},
	} {
		root := mk("application", cty.StringVal(tc.rootProtocol))
		u := mk(tc.planLB, cty.UnknownVal(cty.String))
		Merge(u, &Root{}, root, table)
		got := u.Instances[1].Value.GetAttr("protocol")
		if !got.RawEquals(tc.want) {
			t.Errorf("plan lb %s, root protocol %s: protocol %#v, want %#v", tc.planLB, tc.rootProtocol, got, tc.want)
		}
	}
	for lbType, want := range map[string]cty.Value{"application": cty.StringVal("HTTP"), "network": cty.UnknownVal(cty.String)} {
		u := mk(lbType, cty.UnknownVal(cty.String))
		Alone(u, &Root{alone: map[*unit.Instance]aloneOf{u.Instances[1]: {major: 6}}}, table)
		if got := u.Instances[1].Value.GetAttr("protocol"); !got.RawEquals(want) {
			t.Errorf("alone, lb %s: protocol %#v, want %#v", lbType, got, want)
		}
	}
}

// A plan read alone gives an omitted top-level attribute the value the
// service applies where its configuration writes no expression of it, or
// the constant null, and its version constraints decide the provider major.
// An expression with no constant and no reference, such as a call of a
// function, is written. Of a resource it updates,
// only a row of the value null is read, and only where the row is updated or
// its state has the row's value: the update sends it or leaves it; elsewhere
// it is unknown. No rule fixture reaches it, since a twin is merged
// with its configuration and creates.
func TestAloneAppliesWhereTheConfigurationOmits(t *testing.T) {
	table, err := facts.Parse([]byte(`{"` + facts.Key + `": [
		{"types": ["aws_efs_file_system"], "path": "encrypted", "value": false, "applied": true, "majors": [6], "reason": "test"},
		{"types": ["aws_efs_file_system"], "path": "kms_key_id", "value": null, "applied": "k", "majors": [6], "reason": "test"},
		{"types": ["aws_efs_file_system"], "path": "availability_zone_name", "value": null, "applied": "z", "updated": true, "majors": [6], "reason": "test"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	plan := func(action, before, constraint, written string) []byte {
		return []byte(`{"format_version": "1.2", "terraform_version": "1.15.8",
"planned_values": {"root_module": {"resources": [{"address": "aws_efs_file_system.f", "mode": "managed", "type": "aws_efs_file_system", "name": "f",
  "provider_name": "registry.terraform.io/hashicorp/aws", "schema_version": 0, "values": {"encrypted": false, "kms_key_id": null, "availability_zone_name": null}, "sensitive_values": {}}]}},
"resource_changes": [{"address": "aws_efs_file_system.f", "mode": "managed", "type": "aws_efs_file_system", "name": "f",
  "provider_name": "registry.terraform.io/hashicorp/aws", "change": {"actions": ["` + action + `"], "before": ` + before + `, "after": {"encrypted": false, "kms_key_id": null, "availability_zone_name": null}, "after_unknown": {}, "before_sensitive": false, "after_sensitive": {}}}],
"configuration": {"provider_config": {"aws": {"name": "aws", "full_name": "registry.terraform.io/hashicorp/aws", "version_constraint": "` + constraint + `"}},
  "root_module": {"resources": [{"address": "aws_efs_file_system.f", "mode": "managed", "type": "aws_efs_file_system", "name": "f", "provider_config_key": "aws",
    "expressions": {` + written + `}, "schema_version": 0}]}}}`)
	}
	for _, tc := range []struct {
		action, before, constraint, written string
		encrypted, kms, az                  cty.Value
	}{
		{"create", "null", "~> 6.0", ``, cty.True, cty.StringVal("k"), cty.StringVal("z")},
		{"update", `{"encrypted": true, "kms_key_id": "k"}`, "~> 6.0", ``, cty.False, cty.StringVal("k"), cty.StringVal("z")},
		{"update", `{"encrypted": true, "kms_key_id": "other"}`, "~> 6.0", ``, cty.False, cty.UnknownVal(cty.String), cty.StringVal("z")},
		{"create", "null", "~> 6.0", `"encrypted": {"references": ["var.e"]}`, cty.False, cty.StringVal("k"), cty.StringVal("z")},
		{"create", "null", "~> 6.0", `"encrypted": {"constant_value": null}, "kms_key_id": {}`, cty.True, cty.NullVal(cty.String), cty.StringVal("z")},
		{"create", "null", ">= 5.0", ``, cty.False, cty.NullVal(cty.String), cty.NullVal(cty.String)},
	} {
		u, r, err := DecodeRoot(plan(tc.action, tc.before, tc.constraint, tc.written))
		if err != nil {
			t.Fatal(err)
		}
		Alone(u, r, table)
		v := u.Instances[0].Value
		if got := v.GetAttr("encrypted"); !got.RawEquals(tc.encrypted) {
			t.Errorf("%s, %s, %s: encrypted %#v, want %#v", tc.action, tc.constraint, tc.written, got, tc.encrypted)
		}
		if got := v.GetAttr("kms_key_id"); !got.RawEquals(tc.kms) {
			t.Errorf("%s, %s, %s: kms_key_id %#v, want %#v", tc.action, tc.constraint, tc.written, got, tc.kms)
		}
		if got := v.GetAttr("availability_zone_name"); !got.RawEquals(tc.az) {
			t.Errorf("%s, %s, %s: availability_zone_name %#v, want %#v", tc.action, tc.constraint, tc.written, got, tc.az)
		}
	}
}

// A plan read alone reads an attribute under a block as its configuration
// does, where the configuration writes the block statically, and the first
// row of a path that holds decides it: ssl_mode, omitted, is unknown where
// require_ssl is true and the service's default elsewhere.
func TestAloneReadsRowsUnderStaticBlocks(t *testing.T) {
	table, err := facts.Parse([]byte(`{"` + facts.Key + `": [
		{"types": ["google_sql_database_instance"], "path": "settings.ip_configuration.ssl_mode", "unknown": true, "majors": [5], "when": {"require_ssl": true}, "reason": "test"},
		{"types": ["google_sql_database_instance"], "path": "settings.ip_configuration.ssl_mode", "unknown": true, "majors": [5], "applied": "ALLOW_UNENCRYPTED_AND_ENCRYPTED", "reason": "test"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	instance := func(name, requireSSL string) (resource, change, config string) {
		after := `{"name": "` + name + `", "settings": [{"tier": "db-f1-micro", "ip_configuration": [{"require_ssl": ` + requireSSL + `}]}]}`
		unknown := `{"settings": [{"ip_configuration": [{"ssl_mode": true}]}]}`
		ssl := ``
		if requireSSL != "null" {
			ssl = `"require_ssl": {"constant_value": ` + requireSSL + `}`
		}
		head := `"address": "google_sql_database_instance.` + name + `", "mode": "managed", "type": "google_sql_database_instance", "name": "` + name + `"`
		return `{` + head + `, "provider_name": "registry.terraform.io/hashicorp/google", "schema_version": 0, "values": ` + after + `, "sensitive_values": {}}`,
			`{` + head + `, "provider_name": "registry.terraform.io/hashicorp/google", "change": {"actions": ["create"], "before": null, "after": ` + after + `, "after_unknown": ` + unknown + `, "before_sensitive": false, "after_sensitive": {}}}`,
			`{` + head + `, "provider_config_key": "google", "schema_version": 0, "expressions": {"name": {"constant_value": "` + name + `"}, "settings": [{"tier": {"constant_value": "db-f1-micro"}, "ip_configuration": [{` + ssl + `}]}]}}`
	}
	r1, c1, k1 := instance("required", "true")
	r2, c2, k2 := instance("omitted", "null")
	u, r, err := DecodeRoot([]byte(`{"format_version": "1.2", "terraform_version": "1.15.8",
"planned_values": {"root_module": {"resources": [` + r1 + `, ` + r2 + `]}},
"resource_changes": [` + c1 + `, ` + c2 + `],
"configuration": {"provider_config": {"google": {"name": "google", "full_name": "registry.terraform.io/hashicorp/google", "version_constraint": "~> 5.0"}},
  "root_module": {"resources": [` + k1 + `, ` + k2 + `]}}}`))
	if err != nil {
		t.Fatal(err)
	}
	Alone(u, r, table)
	want := map[string]cty.Value{"required": cty.UnknownVal(cty.String), "omitted": cty.StringVal("ALLOW_UNENCRYPTED_AND_ENCRYPTED")}
	for _, inst := range u.Instances {
		v := inst.Value.GetAttr("settings").Index(cty.NumberIntVal(0)).GetAttr("ip_configuration").Index(cty.NumberIntVal(0)).GetAttr("ssl_mode")
		if !v.RawEquals(want[inst.Addr.Name]) {
			t.Errorf("%s: ssl_mode %#v, want %#v", inst.Addr.Name, v, want[inst.Addr.Name])
		}
	}
}
