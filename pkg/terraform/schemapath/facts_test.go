/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package schemapath

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/facts"
)

// testFacts are the rows the cases of TestUnfacted read, as the rules write
// them.
const testFacts = `{"terraform_facts": [
	{"provider": "hashicorp/aws", "path": "tags", "value": null, "majors": [5, 6]},
	{"types": ["aws_alb", "aws_lb"], "path": "load_balancer_type", "value": "application", "majors": [5, 6]},
	{"types": ["aws_lb"], "path": "drop_invalid_header_fields", "value": false, "majors": [5, 6], "when": {"load_balancer_type": "application"}},
	{"types": ["aws_lb"], "path": "idle_timeout", "value": 60, "majors": [5, 6], "when": {"load_balancer_type": "application"}},
	{"types": ["google_container_cluster"], "path": "network_policy.provider", "value": null, "majors": [4, 5, 6, 7, 8]},
	{"types": ["aws_network_acl", "aws_security_group"], "path": "ingress", "unknown": true, "majors": [5, 6], "reason": "aws 5 and 6 plan it unknown"},
	{"types": ["aws_security_group"], "path": "ingress.from_port", "required": true, "majors": [5, 6], "reason": "aws 5 and 6 refuse a block without it"},
	{"types": ["aws_security_group"], "path": "ingress.protocol", "required": true, "majors": [5, 6], "reason": "aws 5 and 6 refuse a block without it"},
	{"types": ["aws_security_group"], "path": "ingress.to_port", "required": true, "majors": [5, 6], "reason": "aws 5 and 6 refuse a block without it"}
]}`

// unfacted is what Unfacted returns for module, with the shared library
// library or nil, and the rows of data, as "type path".
func unfacted(t *testing.T, module, library *ast.Module, data string) []string {
	t.Helper()
	table, err := facts.Parse([]byte(data))
	require.NoError(t, err)
	var out []string
	for _, p := range Unfacted(module, library, table) {
		if k := p.Type + " " + p.Path; !slices.Contains(out, k) {
			out = append(out, k)
		}
	}
	return out
}

// TestUnfacted is the facts gate, which the rule harness runs on each results
// rule: each Optional attribute a seed results rule reads has a row of the
// seeds' facts, as the scan of the seeds is given them; a read with none is
// reported once.
func TestUnfacted(t *testing.T) {
	queries, err := filepath.Glob("../../../test/e2e/testdata/scoped_rules/*/query.rego")
	require.NoError(t, err)
	require.NotEmpty(t, queries)
	seeds, err := os.ReadFile("../../../test/e2e/testdata/terraform_policy.json")
	require.NoError(t, err)
	for _, q := range queries {
		raw, err := os.ReadFile(q)
		require.NoError(t, err)
		module, err := ast.ParseModule(q, string(raw))
		require.NoError(t, err)
		assert.Empty(t, unfacted(t, module, nil, string(seeds)), q)
	}
	for _, row := range []struct {
		name, body string
		want       []string
		// prelude, when set, comes before the results rule in the module.
		prelude string
		// library, when set, is the body of the shared library the rule
		// imports as data.datadog.policy.
		library string
	}{
		{"an attribute of a nested block, read at a variable index", `some ami in input.resources.aws_ami
	some i in dd.some_keys(ami, "attrs", ["ebs_block_device"])
	dd.value(ami, "attrs", ["ebs_block_device", i, "snapshot_id"]) == "snap-1"`, []string{"aws_ami ebs_block_device.*.snapshot_id"}, "", ""},
		{"each type of a literal set a variable type takes", `some t in {"aws_lb", "aws_alb"}
	some lb in input.resources[t]
	dd.value(lb, "attrs", ["name_prefix"]) == "x"`, []string{"aws_alb name_prefix", "aws_lb name_prefix"}, "", ""},
		{"each type of a constant of the module", `some t in lbs
	some lb in input.resources[t]
	dd.value(lb, "attrs", ["idle_timeout"]) == 60`, []string{"aws_alb idle_timeout"}, "lbs := {\"aws_lb\", \"aws_alb\"}\n\n", ""},
		{"each key of a constant object a variable type takes", `some t, _ in types
	some r in input.resources[t]
	dd.value(r, "attrs", ["idle_timeout"]) == 60`, []string{"aws_alb idle_timeout"}, "types := {\"aws_alb\": [\"a\"]}\n\n", ""},
		{"each name of a literal array a variable name takes", `some lb in input.resources.aws_lb
	some name in ["name_prefix", "load_balancer_type"]
	dd.value(lb, "attrs", [name]) == "x"`, []string{"aws_lb name_prefix"}, "", ""},
		{"a type the module does not name, refused", `some t in data.datadog.policy.lb_types
	some lb in input.resources[t]
	dd.value(lb, "attrs", ["internal"]) == true`, []string{"? internal"}, "", ""},
		{"a name the module does not name, refused", `some lb in input.resources.aws_lb
	some name in data.datadog.policy.names
	dd.value(lb, "attrs", [name]) == true`, []string{"aws_lb *"}, "", ""},
		{"a key of a map, which the map's row covers", `some b in input.resources.aws_s3_bucket
	dd.value(b, "attrs", ["tags", "env"]) == "prod"`, nil, "", ""},
		{"a key of a map with no row", `some j in input.resources.aws_glue_job
	dd.value(j, "attrs", ["default_arguments", "env"]) == "prod"`, []string{"aws_glue_job default_arguments.env"}, "", ""},
		{"an Optional attribute with no row", `some acl in input.resources.aws_s3_bucket_acl
	dd.value(acl, "attrs", ["expected_bucket_owner"]) == "x"`, []string{"aws_s3_bucket_acl expected_bucket_owner"}, "", ""},
		{"the same read twice, reported once", `some acl in input.resources.aws_s3_bucket_acl
	dd.value(acl, "attrs", ["expected_bucket_owner"]) == "x"
	dd.absent(acl, "attrs", ["expected_bucket_owner"])`, []string{"aws_s3_bucket_acl expected_bucket_owner"}, "", ""},
		{"an attribute of an object blocks write", `some a in input.resources.aws_network_acl
	some i in dd.some_keys(a, "attrs", ["ingress"])
	dd.value(a, "attrs", ["ingress", i, "icmp_type"]) == 0`, []string{"aws_network_acl ingress.*.icmp_type"}, "", ""},
		{"an attribute each element of blocks must write, which a required row gives, needs none", `some sg in input.resources.aws_security_group
	some i in dd.some_keys(sg, "attrs", ["ingress"])
	dd.value(sg, "attrs", ["ingress", i, "to_port"]) == 22
	dd.value(sg, "attrs", ["ingress", i, "protocol"]) == "tcp"
	dd.value(sg, "attrs", ["ingress", i, "from_port"]) == 0`, nil, "", ""},
		{"an Optional and Computed attribute with no row", `some i in input.resources.aws_instance
	dd.value(i, "attrs", ["private_ip"]) == "10.0.0.1"`, []string{"aws_instance private_ip"}, "", ""},
		{"an Optional and Computed attribute of a block the provider plans null and the decoder leaves unknown", `some l in input.resources.aws_s3_bucket_lifecycle_configuration
	some i in dd.some_keys(l, "attrs", ["rule"])
	some j in dd.some_keys(l, "attrs", ["rule", i, "filter"])
	dd.value(l, "attrs", ["rule", i, "filter", j, "object_size_greater_than"]) > 0`, []string{"aws_s3_bucket_lifecycle_configuration rule.*.filter.*.object_size_greater_than"}, "", ""},
		{"an attribute of a pseudo type, which no provider plans, needs none", `some out in input.resources["terraform.output"]
	dd.value(out, "attrs", ["description"]) == "x"
	some v in input.resources["terraform.variable"]
	dd.value(v, "attrs", ["description"]) == "x"`, nil, "", ""},
		{"an attribute of terraform_data, which Terraform plans, needs none", `some d in input.resources.terraform_data
	dd.value(d, "attrs", ["input"]) == "x"`, nil, "", ""},
		{"a Required attribute needs none", `some acl in input.resources.aws_s3_bucket_acl
	dd.value(acl, "attrs", ["bucket"]) == "x"`, nil, "", ""},
		{"absent of an attribute whose rows plan a value, refused", `some lb in input.resources.aws_lb
	dd.absent(lb, "attrs", ["load_balancer_type"])`, []string{"aws_lb load_balancer_type"}, "", ""},
		{"absent of an attribute a row plans null", `some b in input.resources.aws_s3_bucket
	dd.absent(b, "attrs", ["tags"])`, nil, "", ""},
		{"an attribute with a row", `some lb in input.resources.aws_lb
	dd.value(lb, "attrs", ["drop_invalid_header_fields"]) == false`, nil, "", ""},
		{"a path array.concat joins", `some ami in input.resources.aws_ami
	dd.value(ami, "attrs", array.concat(["ebs_block_device", 0], ["snapshot_id"])) == "snap-1"`,
			[]string{"aws_ami ebs_block_device.0.snapshot_id"}, "", ""},
		{"a path a variable holds", `some acl in input.resources.aws_s3_bucket_acl
	owner := ["expected_bucket_owner"]
	dd.value(acl, "attrs", owner) == "x"`, []string{"aws_s3_bucket_acl expected_bucket_owner"}, "", ""},
		{"a path a constant of the module holds", `some acl in input.resources.aws_s3_bucket_acl
	dd.value(acl, "attrs", owner) == "x"`, []string{"aws_s3_bucket_acl expected_bucket_owner"}, "owner := [\"expected_bucket_owner\"]\n\n", ""},
		{"a constant object indexed by the type of a resource of any type: each value, for the type its key names", `some resources in input.resources
	some r in resources
	dd.value(r, "attrs", paths[r.type]) == "x"`, []string{"aws_instance private_ip", "aws_s3_bucket_acl expected_bucket_owner"},
			"paths := {\"aws_s3_bucket_acl\": [\"expected_bucket_owner\"], \"aws_instance\": [\"private_ip\"]}\n\n", ""},
		{"a constant object of names indexed by the type of a resource of a type from a literal set: each value, for the type its key names", `some t in {"aws_s3_bucket_acl", "aws_instance"}
	some r in input.resources[t]
	dd.value(r, "attrs", [_field[r.type]]) == "x"`, []string{"aws_instance private_ip", "aws_s3_bucket_acl expected_bucket_owner"},
			"_field := {\"aws_s3_bucket_acl\": \"expected_bucket_owner\", \"aws_instance\": \"private_ip\"}\n\n", ""},
		{"a constant object of paths indexed by the type of a resource of a type from a literal set: each value, for the type its key names", `some t in {"aws_s3_bucket_acl", "aws_instance"}
	some r in input.resources[t]
	dd.value(r, "attrs", _paths[r.type]) == "x"`, []string{"aws_instance private_ip", "aws_s3_bucket_acl expected_bucket_owner"},
			"_paths := {\"aws_s3_bucket_acl\": [\"expected_bucket_owner\"], \"aws_instance\": [\"private_ip\"]}\n\n", ""},
		{"each element of a constant object of names indexed by the type, for the type its key names", `some t in {"aws_s3_bucket_acl", "aws_instance"}
	some r in input.resources[t]
	some name in _names[r.type]
	dd.value(r, "attrs", [name]) == "x"`, []string{"aws_instance private_ip", "aws_instance host_id", "aws_s3_bucket_acl expected_bucket_owner"},
			"_names := {\"aws_s3_bucket_acl\": [\"expected_bucket_owner\"], \"aws_instance\": [\"private_ip\", \"host_id\"]}\n\n", ""},
		{"each element of a constant object of the shared library indexed by the type, under every", `some t in {"aws_s3_bucket_acl", "aws_instance"}
	some r in input.resources[t]
	every name in dd_policy.names[r.type] {
		dd.value(r, "attrs", [name]) == "x"
	}`, []string{"aws_instance private_ip", "aws_s3_bucket_acl expected_bucket_owner"}, "",
			"names := {\"aws_s3_bucket_acl\": [\"expected_bucket_owner\"], \"aws_instance\": [\"private_ip\"]}\n"},
		{"a function of the module the rule calls with a resource", `some acl in input.resources.aws_s3_bucket_acl
	_owned(acl)`, []string{"aws_s3_bucket_acl expected_bucket_owner"},
			"_owned(r) if dd.value(r, \"attrs\", [\"expected_bucket_owner\"]) == \"x\"\n\n", ""},
		{"a function of the shared library the rule calls with a resource", `some acl in input.resources.aws_s3_bucket_acl
	dd_policy.owned(acl)`, []string{"aws_s3_bucket_acl expected_bucket_owner"}, "",
			"owned(r) if dd.value(r, \"attrs\", [\"expected_bucket_owner\"]) == \"x\"\n"},
		{"each type of a constant of the shared library", `some t in dd_policy.acl_types
	some acl in input.resources[t]
	dd.value(acl, "attrs", ["expected_bucket_owner"]) == "x"`, []string{"aws_s3_bucket_acl expected_bucket_owner"}, "",
			"acl_types := {\"aws_s3_bucket_acl\"}\n"},
		{"each name of a constant of the shared library a path element takes", `some acl in input.resources.aws_s3_bucket_acl
	some name in dd_policy.names
	dd.value(acl, "attrs", [name]) == "x"`, []string{"aws_s3_bucket_acl expected_bucket_owner"}, "",
			"names := [\"expected_bucket_owner\", \"bucket\"]\n"},
		{"the blocks a function of the shared library lists, under a path a constant gives by type", `some resources in input.resources
	some r in resources
	some f in dd_policy.filters(r)
	dd.value(r, "attrs", array.concat(f, ["object_size_greater_than"])) > 0`,
			[]string{"aws_s3_bucket_lifecycle_configuration rule.*.filter.*.object_size_greater_than"}, "", `starts := {"aws_s3_bucket_lifecycle_configuration": []}

blocks(r, path, name) := [array.concat(base, [i]) |
	base := array.concat(path, [name])
	walk(r.attrs, [base, list])
	is_array(list)
	some i, _ in list
]

filters(r) := [p |
	some rule in blocks(r, starts[r.type], "rule")
	some p in blocks(r, rule, "filter")
]
`},
		{"a path the gate cannot follow, refused", `some acl in input.resources.aws_s3_bucket_acl
	dd.value(acl, "attrs", split("expected_bucket_owner", ".")) == "x"`, []string{`? split("expected_bucket_owner", ".")`}, "", ""},
		{"a resource the gate cannot type, in a function the rule calls, refused", `r := json.unmarshal("{}")
	_owned(r)`, []string{"? r"}, "_owned(r) if dd.value(r, \"attrs\", [\"expected_bucket_owner\"]) == \"x\"\n\n", ""},
		{"the instances of a type", `some acl in dd.instances("aws_s3_bucket_acl")
	dd.value(acl, "attrs", ["expected_bucket_owner"]) == "x"`, []string{"aws_s3_bucket_acl expected_bucket_owner"}, "", ""},
		{"the instances of each type of a literal set a variable takes", `some t in {"aws_lb", "aws_alb"}
	every lb in dd.instances(t) {
		dd.value(lb, "attrs", ["name_prefix"]) == "x"
	}`, []string{"aws_alb name_prefix", "aws_lb name_prefix"}, "", ""},
		{"the instances of a type the gate cannot tell, refused", `some acl in dd.instances(lower("AWS_S3_BUCKET_ACL"))
	dd.value(acl, "attrs", ["expected_bucket_owner"]) == "x"`, []string{"? expected_bucket_owner"}, "", ""},
		{"the keys at a path", `some acl in input.resources.aws_s3_bucket_acl
	count(dd.keys(acl, "attrs", ["expected_bucket_owner"])) > 0`, []string{"aws_s3_bucket_acl expected_bucket_owner"}, "", ""},
		{"attrs, private, read as a ref is no read of the gate; a resource walked from its root is refused", `some acl in input.resources.aws_s3_bucket_acl
	object.filter(acl.attrs, ["expected_bucket_owner"]).expected_bucket_owner == "x"
	some k, v in acl.attrs
	walk(acl, [["attrs", "expected_bucket_owner"], w])`, []string{"? acl"}, "", ""},
		{"a read of computed is not gated", `some acl in input.resources.aws_s3_bucket_acl
	dd.value(acl, "computed", split("a.b", ".")) == "x"`, nil, "", ""},
		{"the value of a whole block reads each attribute under it", `some c in input.resources.google_container_cluster
	some _ in dd.value(c, "attrs", ["network_policy"])
	some n in input.resources.aws_network_acl
	dd.value(n, "attrs", ["egress"])
	dd.absent(c, "attrs", ["addons_config"])`, []string{"aws_network_acl egress", "aws_network_acl egress.action", "aws_network_acl egress.cidr_block",
			"aws_network_acl egress.from_port", "aws_network_acl egress.icmp_code", "aws_network_acl egress.icmp_type",
			"aws_network_acl egress.ipv6_cidr_block", "aws_network_acl egress.protocol", "aws_network_acl egress.rule_no",
			"aws_network_acl egress.to_port"}, "", ""},
		{"its keys, and whether it is absent, read no attribute under it", `some c in input.resources.google_container_cluster
	count(dd.keys(c, "attrs", ["network_policy"])) > 0
	dd.absent(c, "attrs", ["network_policy"])`, nil, "", ""},
	} {
		module, err := ast.ParseModule(row.name, "package datadog\n\nimport data.datadog.policy as dd_policy\nimport data.datadog.scoped as dd\n\n"+
			row.prelude+"results contains 1 if {\n\t"+row.body+"\n}\n")
		require.NoError(t, err)
		var library *ast.Module
		if row.library != "" {
			library, err = ast.ParseModule("library.rego", "package datadog.policy\n\nimport data.datadog.scoped as dd\n\n"+row.library)
			require.NoError(t, err)
			// Alone, the library has no caller: its reads of a parameter
			// are checked at each call site.
			assert.Empty(t, unfacted(t, library, nil, testFacts), row.name+": the library alone")
		}
		assert.Equal(t, row.want, unfacted(t, module, library, testFacts), row.name)
	}
	// A root may select any embedded major: a row of one leaves the others
	// to read unknown, and each needs its own.
	module, err := ast.ParseModule("one major", "package datadog\n\nimport data.datadog.scoped as dd\n\nresults contains 1 if {\n\t"+
		"some lb in input.resources.aws_lb\n\tdd.value(lb, \"attrs\", [\"idle_timeout\"]) == 60\n}\n")
	require.NoError(t, err)
	table, err := facts.Parse([]byte(`{"terraform_facts": [{"types": ["aws_lb"], "path": "idle_timeout", "value": 60, "majors": [6]}]}`))
	require.NoError(t, err)
	var majors []int
	for _, p := range Unfacted(module, nil, table) {
		majors = append(majors, p.Major)
	}
	assert.Equal(t, []int{5}, majors)
}
