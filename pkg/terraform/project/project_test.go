/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package project

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/unit/config"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/unit/plan"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
)

// onePlan is a plan of one managed resource: its planned values, and its change
// with the given after, after_unknown and after_sensitive JSON. It has a
// configuration, so its unit is complete.
func onePlan(typ, addr, values, after, unknown, sensitive string) []byte {
	provider := "registry.terraform.io/hashicorp/aws"
	if typ == "terraform_data" {
		provider = "terraform.io/builtin/terraform"
	}
	return []byte(fmt.Sprintf(`{"format_version":"1.2","configuration":{"root_module":{}},"planned_values":{"root_module":{"resources":[`+
		`{"address":%q,"mode":"managed","type":%q,"name":"x","provider_name":%q,"values":%s}]}},`+
		`"resource_changes":[{"address":%q,"mode":"managed","type":%q,"name":"x","provider_name":%q,`+
		`"change":{"actions":["create"],"after":%s,"after_unknown":%s,"after_sensitive":%s}}]}`,
		addr, typ, provider, values, addr, typ, provider, after, unknown, sensitive))
}

// payloadOf decodes the plan and returns its document.
func payloadOf(t *testing.T, data []byte) map[string]any {
	t.Helper()
	u, err := plan.Decode(data)
	if err != nil {
		t.Fatal(err)
	}
	return Payload(u)
}

// resource returns the document of the instance at typ and addr.
func resource(t *testing.T, doc map[string]any, typ, addr string) map[string]any {
	t.Helper()
	byType, _ := doc["resources"].(map[string]any)
	byAddr, _ := byType[typ].(map[string]any)
	inst, ok := byAddr[addr].(map[string]any)
	if !ok {
		t.Fatalf("no instance %s %s in the payload", typ, addr)
	}
	return inst
}

// checkGapOnly checks that typ has no instances in the payload and is a gap of
// the unit, so rules see its state as unknown.
func checkGapOnly(t *testing.T, doc map[string]any, typ string) {
	t.Helper()
	byType, _ := doc["resources"].(map[string]any)
	if _, ok := byType[typ]; ok {
		t.Errorf("%s has instances in the payload, want none: %v", typ, byType[typ])
	}
	types, _ := doc["_incomplete"].(map[string]any)["types"].(map[string]any)
	if types[typ] != true {
		t.Errorf("_incomplete.types[%s] = %v, want true", typ, types[typ])
	}
}

// TestPayloadRows checks the projection of each rule of the contract: blocks,
// empty lists, nulls, unknowns, sensitive paths and the instance keys.
func TestPayloadRows(t *testing.T) {
	const bucket = "aws_s3_bucket"
	rows := []struct {
		name  string
		plan  []byte
		check func(t *testing.T, doc map[string]any)
	}{
		{
			name: "a block the plan writes as a primitive keeps the primitive",
			plan: onePlan("aws_security_group", "aws_security_group.x", `{"name":"n"}`,
				`{"name":"n","timeouts":"5m"}`, `{}`, `{}`),
			check: func(t *testing.T, doc map[string]any) {
				attrs := resource(t, doc, "aws_security_group", "aws_security_group.x")["attrs"].(map[string]any)
				if attrs["timeouts"] != "5m" {
					t.Errorf("timeouts = %#v, want %q", attrs["timeouts"], "5m")
				}
			},
		},
		{
			name: "an unknown inside a single block is masked at the block's index",
			plan: onePlan("aws_security_group", "aws_security_group.x", `{"name":"n"}`,
				`{"name":"n","timeouts":{"create":null}}`, `{"timeouts":{"create":true}}`, `{}`),
			check: func(t *testing.T, doc map[string]any) {
				inst := resource(t, doc, "aws_security_group", "aws_security_group.x")
				mask := inst["_unknowns"].(map[string]any)["attrs"].(map[string]any)["timeouts"]
				want := []any{map[string]any{"create": true}}
				if !reflect.DeepEqual(mask, want) {
					t.Errorf("_unknowns.attrs.timeouts = %#v, want %#v", mask, want)
				}
			},
		},
		{
			name: "a sensitive map key is a path of attribute names and keys",
			plan: onePlan(bucket, "aws_s3_bucket.x", `{"bucket":"b"}`,
				`{"bucket":"b","tags":{"k":"v"}}`, `{}`, `{"tags":{"k":true}}`),
			check: func(t *testing.T, doc map[string]any) {
				got := resource(t, doc, bucket, "aws_s3_bucket.x")["_sensitive"]
				want := []any{[]any{"tags", "k"}}
				if !reflect.DeepEqual(got, want) {
					t.Errorf("_sensitive = %#v, want %#v", got, want)
				}
			},
		},
		{
			name: "a root output is keyed by its address and holds its value in attrs",
			plan: []byte(`{"format_version":"1.2","configuration":{"root_module":{}},"planned_values":{"outputs":{` +
				`"o":{"sensitive":false,"value":["a",1]}},"root_module":{}}}`),
			check: func(t *testing.T, doc map[string]any) {
				inst := resource(t, doc, "terraform.output", "output.o")
				attrs := inst["attrs"].(map[string]any)
				if !reflect.DeepEqual(attrs["value"], []any{"a", json.Number("1")}) {
					t.Errorf("value = %#v, want [a 1]", attrs["value"])
				}
			},
		},
		{
			name: "a managed instance with a null after is a gap of its type, not an instance",
			plan: onePlan(bucket, "aws_s3_bucket.x", `{"bucket":"b"}`, `null`, `{}`, `{}`),
			check: func(t *testing.T, doc map[string]any) {
				checkGapOnly(t, doc, bucket)
			},
		},
		{
			name: "a data source with a null after is a gap of its type, not an instance",
			plan: []byte(`{"format_version":"1.2","resource_changes":[{"address":"data.aws_s3_bucket.x",` +
				`"mode":"data","type":"aws_s3_bucket","name":"x","provider_name":"registry.terraform.io/hashicorp/aws",` +
				`"change":{"actions":["read"],"after":null,"after_unknown":{},"after_sensitive":{}}}]}`),
			check: func(t *testing.T, doc map[string]any) {
				checkGapOnly(t, doc, "data.aws_s3_bucket")
			},
		},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			r.check(t, payloadOf(t, r.plan))
		})
	}
}

// BenchmarkValue builds the value of the payload of a root module of 30
// buckets and 30 security groups.
func BenchmarkValue(b *testing.B) {
	var src strings.Builder
	for j := range 30 {
		fmt.Fprintf(&src, "resource \"aws_s3_bucket\" \"b%d\" {\n  bucket = \"b-%d\"\n}\n", j, j)
		fmt.Fprintf(&src, "resource \"aws_security_group\" \"g%d\" {\n  name = \"g-%d\"\n  description = \"d-%d\"\n}\n", j, j, j)
	}
	fsys := vfs.NewMemFS(map[string][]byte{"/root/main.tf": []byte(src.String())})
	u, _, err := config.Decode(context.Background(), fsys, "/root", nil, nil)
	if err != nil {
		b.Fatal(err)
	}
	b.Run("Value", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := Value(u); err != nil {
				b.Fatal(err)
			}
		}
	})
}
