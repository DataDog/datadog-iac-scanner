/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package plan

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/zclconf/go-cty/cty"

	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/schema"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/unit"
)

// driftRow is a plan Terraform does not write with the pinned binary: an edit of
// a conformance plan that shows one class the round trip must catch. The round
// trip must pass on the edit, and assert must hold on the decoded unit.
type driftRow struct {
	name, file string
	edit       func(p map[string]any)
	assert     func(u *unit.Unit) error
	// malformed rows break the plan's own invariants, so the round trip does not
	// apply to them: they must only decode without a panic.
	malformed bool
}

// renameFirst gives the first resource of a plan the address addr, in its
// changes and its planned values.
func renameFirst(p map[string]any, addr string) {
	rc := p["resource_changes"].([]any)[0].(map[string]any)
	rc["address"] = addr
	rc["type"] = strings.SplitN(addr, ".", 2)[0]
	res := p["planned_values"].(map[string]any)["root_module"].(map[string]any)["resources"].([]any)[0].(map[string]any)
	res["address"] = addr
	res["type"] = rc["type"]
}

// changeOf is the change of the i-th resource change of a plan.
func changeOf(p map[string]any, i int) map[string]any {
	return p["resource_changes"].([]any)[i].(map[string]any)["change"].(map[string]any)
}

// plannedOf is the planned values of the i-th root resource of a plan.
func plannedOf(p map[string]any, i int) map[string]any {
	res := p["planned_values"].(map[string]any)["root_module"].(map[string]any)["resources"].([]any)
	return res[i].(map[string]any)["values"].(map[string]any)
}

var driftRows = []driftRow{
	{
		// An attribute the schema lacks is drift, not a gap: the attribute stays in
		// the value with the plan's own type.
		name: "attribute missing from the schema is kept, not a gap",
		file: "12/PL1_numbers_dynamic/plan.json",
		edit: func(p map[string]any) {
			changeOf(p, 0)["after"].(map[string]any)["bogus_attr"] = "extra-value"
			plannedOf(p, 0)["bogus_attr"] = "extra-value"
		},
		assert: func(u *unit.Unit) error {
			inst := instance(u, "terraform_data.n")
			if u.Gaps.Types["terraform_data"] {
				return fmt.Errorf("terraform_data: an attribute the schema lacks made its type a gap")
			}
			if inst == nil || !inst.Value.Type().HasAttribute("bogus_attr") {
				return fmt.Errorf("terraform_data.n: the attribute the schema lacks was dropped")
			}
			return nil
		},
	},
	{
		// An unknown attribute of a type the schema lacks, which Terraform lists in
		// after_unknown but omits from after, is unknown in the value.
		name: "unknown attribute of a schema-less type that after omits",
		file: "12/PL1_numbers_dynamic/plan.json",
		edit: func(p map[string]any) {
			renameFirst(p, "example_thing.n")
			changeOf(p, 0)["after_unknown"].(map[string]any)["extra"] = true
		},
		assert: func(u *unit.Unit) error {
			inst := instance(u, "example_thing.n")
			if inst == nil || !inst.Value.Type().HasAttribute("extra") {
				return fmt.Errorf("example_thing.n: the unknown attribute omitted from after was dropped")
			}
			if inst.Value.GetAttr("extra").IsKnown() {
				return fmt.Errorf("example_thing.n: the attribute omitted from after is known")
			}
			return nil
		},
	},
	{
		// A builtin resource with no provider_name takes the builtin source, not a
		// registry prefix on it.
		name: "builtin resource without provider_name",
		file: "12/PL1_numbers_dynamic/plan.json",
		edit: func(p map[string]any) {
			delete(p["resource_changes"].([]any)[0].(map[string]any), "provider_name")
			delete(p["planned_values"].(map[string]any)["root_module"].(map[string]any)["resources"].([]any)[0].(map[string]any), "provider_name")
		},
		assert: func(u *unit.Unit) error {
			inst := instance(u, "terraform_data.n")
			if inst == nil || inst.Provider != schema.BuiltinSource {
				return fmt.Errorf("terraform_data.n: provider %q, want %q", inst.Provider, schema.BuiltinSource)
			}
			return nil
		},
	},
	{
		// Terraform writes an empty after_sensitive list for a set with no sensitive
		// element, so a list shorter than the value is not a disagreement.
		name: "sensitive list shorter than the value is not malformed",
		file: "12/PL1_numbers_dynamic/plan.json",
		edit: func(p map[string]any) {
			c := changeOf(p, 0)
			c["after"].(map[string]any)["input"] = []any{json.Number("1")}
			c["after_sensitive"].(map[string]any)["input"] = []any{}
		},
		assert: func(u *unit.Unit) error {
			if inst := instance(u, "terraform_data.n"); inst == nil || len(inst.Sensitive) != 0 {
				return fmt.Errorf("terraform_data.n: a shorter sensitive list marked the value")
			}
			return nil
		},
	},
	{
		// An after_sensitive list longer than the value is malformed. It must not
		// panic, and the whole value is sensitive, so nothing leaks.
		name:      "sensitive list longer than an empty tuple",
		file:      "12/PL1_numbers_dynamic/plan.json",
		malformed: true,
		edit: func(p map[string]any) {
			c := changeOf(p, 0)
			c["after"].(map[string]any)["input"] = []any{}
			c["after_sensitive"].(map[string]any)["input"] = []any{true, true}
		},
		assert: func(u *unit.Unit) error {
			inst := instance(u, "terraform_data.n")
			if inst == nil || len(inst.Sensitive) == 0 {
				return fmt.Errorf("terraform_data.n: a malformed sensitive list left no sensitive path")
			}
			return nil
		},
	},
	{
		// Terraform writes a set with a sensitive element as true, since cty marks
		// the set with the marks of its elements. A plan that marks an element
		// instead marks the whole set, so nothing that may be secret leaks.
		name:      "sensitive element of a set block",
		file:      "5/5_nested_set_blocks/plan.json",
		malformed: true,
		edit: func(p map[string]any) {
			changeOf(p, 0)["after_sensitive"].(map[string]any)["grant"] = []any{map[string]any{"uri": true}, map[string]any{}}
		},
		assert: func(u *unit.Unit) error {
			inst := instance(u, "aws_s3_bucket.x")
			if inst == nil || len(inst.Sensitive) != 1 || unit.AttrNames(inst.Sensitive[0])[0] != "grant" {
				return fmt.Errorf("aws_s3_bucket.x: sensitive %v, want the grant set", inst.Sensitive)
			}
			return nil
		},
	},
	{
		// A primitive attribute with an object value is drift: the value is decoded
		// with the plan's types, and the type is not a gap.
		name: "object where the schema says string is kept, not a gap",
		file: "12/PL1_numbers_dynamic/plan.json",
		edit: func(p map[string]any) {
			c := changeOf(p, 0)
			c["after"].(map[string]any)["id"] = map[string]any{"a": json.Number("1")}
			c["after_unknown"].(map[string]any)["id"] = map[string]any{"a": true}
		},
		assert: func(u *unit.Unit) error {
			if u.Gaps.Types["terraform_data"] {
				return fmt.Errorf("terraform_data: an object where the schema says string made its type a gap")
			}
			return nil
		},
	},
	{
		// A set of strings holding a number and a string is drift. The set's value
		// has the plan's types, not a set of one type, and nothing is a gap.
		name: "set of strings holding mixed plan types is kept, not a gap",
		file: "12/PL4_write_only/plan.json",
		edit: func(p map[string]any) {
			c := changeOf(p, 1)
			c["after"].(map[string]any)["version_stages"] = []any{json.Number("1"), "a"}
			delete(c["after_unknown"].(map[string]any), "version_stages")
		},
		assert: func(u *unit.Unit) error {
			if u.Gaps.Types["aws_secretsmanager_secret_version"] {
				return fmt.Errorf("aws_secretsmanager_secret_version: a mixed set made its type a gap")
			}
			inst := instance(u, "aws_secretsmanager_secret_version.v")
			if inst == nil || !inst.Value.GetAttr("version_stages").Type().IsTupleType() {
				return fmt.Errorf("aws_secretsmanager_secret_version.v: the mixed set is not a tuple of plan types")
			}
			return nil
		},
	},
	{
		// A list of strings holding a number and a string is drift in its element:
		// the list has the plan's types, a tuple, and cty cannot build a list from
		// values of two types.
		name: "list of strings holding mixed plan types is kept as a tuple",
		file: "5/N1_blocks/plan.json",
		edit: func(p map[string]any) {
			ingress := changeOf(p, 0)["after"].(map[string]any)["ingress"].([]any)
			ingress[0].(map[string]any)["cidr_blocks"] = []any{json.Number("1"), "a"}
		},
		assert: func(u *unit.Unit) error {
			if u.Gaps.Types["aws_security_group"] {
				return fmt.Errorf("aws_security_group: a mixed list made its type a gap")
			}
			inst := instance(u, "aws_security_group.sg")
			if inst == nil || !hasTupleCIDR(inst.Value.GetAttr("ingress")) {
				return fmt.Errorf("aws_security_group.sg: the mixed list is not a tuple of plan types")
			}
			return nil
		},
	},
	{
		// Drift in one attribute keeps the schema types of its siblings. A null map and
		// a set block next to an attribute the schema lacks keep Map and Set, not the
		// plan's own types for the whole resource.
		name: "siblings of a drifted attribute keep their schema types",
		file: "5/N1_blocks/plan.json",
		edit: func(p map[string]any) {
			c := changeOf(p, 0)
			c["after"].(map[string]any)["bogus"] = "x"
			c["after"].(map[string]any)["tags"] = nil
		},
		assert: func(u *unit.Unit) error {
			inst := instance(u, "aws_security_group.sg")
			if inst == nil || !inst.Value.Type().HasAttribute("bogus") {
				return fmt.Errorf("aws_security_group.sg: the attribute the schema lacks was dropped")
			}
			if !inst.Value.GetAttr("tags").Type().IsMapType() {
				return fmt.Errorf("aws_security_group.sg: a null tags map lost its schema type: %s", inst.Value.GetAttr("tags").Type().FriendlyName())
			}
			if !inst.Value.GetAttr("ingress").Type().IsSetType() {
				return fmt.Errorf("aws_security_group.sg: the ingress set lost its schema type: %s", inst.Value.GetAttr("ingress").Type().FriendlyName())
			}
			return nil
		},
	},
	{
		// A data source with no schema is a gap under its data. key, the key schema
		// lookups use. It is not a gap of the managed type of the same name.
		name: "data source without a schema is keyed as data.<type>",
		file: "12/PL1_numbers_dynamic/plan.json",
		edit: func(p map[string]any) {
			p["prior_state"] = map[string]any{"format_version": "1.0", "values": map[string]any{"root_module": map[string]any{"resources": []any{
				map[string]any{"address": "data.nosuch_thing.a", "mode": "data", "type": "nosuch_thing", "name": "a",
					"provider_name": "registry.terraform.io/example/nosuch", "schema_version": 0, "values": map[string]any{"id": "a"}},
			}}}}
		},
		assert: func(u *unit.Unit) error {
			if !u.Gaps.Types["data.nosuch_thing"] {
				return fmt.Errorf("data.nosuch_thing: a data source with no schema is not a gap under its data. key")
			}
			if u.Gaps.Types["nosuch_thing"] {
				return fmt.Errorf("nosuch_thing: a data source with no schema is keyed as the managed type")
			}
			return nil
		},
	},
	{
		// Without a change the decoder has only planned values, so the sensitive
		// paths come from sensitive_values.
		name: "planned-only resource keeps sensitive_values",
		file: "12/PL4_sensitive/plan.json",
		edit: func(p map[string]any) { p["resource_changes"] = []any{} },
		assert: func(u *unit.Unit) error {
			inst := instance(u, "terraform_data.s")
			if inst == nil || len(inst.Sensitive) == 0 {
				return fmt.Errorf("terraform_data.s: no sensitive path for a planned-only resource")
			}
			return nil
		},
	},
}

// editedPlan reads a conformance plan, applies edit and returns the JSON.
func editedPlan(file string, edit func(map[string]any)) ([]byte, error) {
	data, err := os.ReadFile(filepath.Join(conformanceDir, file))
	if err != nil {
		return nil, err
	}
	var p map[string]any
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(&p); err != nil {
		return nil, err
	}
	edit(p)
	return json.Marshal(p)
}

// hasTupleCIDR reports whether an element of the ingress collection has a
// cidr_blocks attribute that is a tuple.
func hasTupleCIDR(ingress cty.Value) bool {
	for it := ingress.ElementIterator(); it.Next(); {
		_, e := it.Element()
		if e.Type().IsObjectType() && e.Type().HasAttribute("cidr_blocks") && e.GetAttr("cidr_blocks").Type().IsTupleType() {
			return true
		}
	}
	return false
}

// instance is the instance of u at addr, nil when u has none.
func instance(u *unit.Unit, addr string) *unit.Instance {
	for _, inst := range u.Instances {
		if inst.Addr.String() == addr {
			return inst
		}
	}
	return nil
}
