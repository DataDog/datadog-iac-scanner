/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package plan

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

// A root output that reads a module output resolves through the module calls
// however deep they nest, and one whose expression leads back to itself, a
// cycle Terraform refuses, is open.
func TestPlanResolvesModuleOutputs(t *testing.T) {
	// chain is a plan whose output o reads module.m.out through depth calls
	// of m, the innermost of which outputs the id of its bucket. With cycle,
	// the one call passes its own output to its variable, which it outputs.
	chain := func(depth int, cycle bool) []byte {
		out := func(ref string) map[string]any {
			return map[string]any{"out": map[string]any{"expression": map[string]any{"references": []string{ref}}}}
		}
		addr := strings.Repeat("module.m.", depth) + "aws_s3_bucket.b"
		module := map[string]any{"outputs": out("aws_s3_bucket.b.id"), "resources": []any{map[string]any{
			"address": "aws_s3_bucket.b", "mode": "managed", "type": "aws_s3_bucket", "name": "b",
		}}}
		planned := map[string]any{"address": strings.TrimSuffix(strings.Repeat("module.m.", depth), "."),
			"resources": []any{map[string]any{
				"address": addr, "mode": "managed", "type": "aws_s3_bucket", "name": "b",
				"provider_name": "registry.terraform.io/hashicorp/aws", "values": map[string]any{"bucket": "b", "id": "b"},
			}}}
		call := map[string]any{"source": "./m", "module": module}
		if cycle {
			module = map[string]any{"variables": map[string]any{"x": map[string]any{}}, "outputs": out("var.x")}
			call = map[string]any{"source": "./m", "module": module, "expressions": map[string]any{
				"x": map[string]any{"references": []string{"module.m.out", "module.m"}},
			}}
		}
		for range depth - 1 {
			call = map[string]any{"source": "./m", "module": map[string]any{
				"outputs": out("module.m.out"), "module_calls": map[string]any{"m": call},
			}}
			planned = map[string]any{"address": strings.TrimSuffix(planned["address"].(string), ".module.m"),
				"child_modules": []any{planned}}
		}
		data, err := json.Marshal(map[string]any{
			"format_version": "1.2",
			"planned_values": map[string]any{
				"outputs":     map[string]any{"o": map[string]any{"sensitive": false}},
				"root_module": map[string]any{"child_modules": []any{planned}},
			},
			"configuration": map[string]any{"root_module": map[string]any{
				"outputs":      map[string]any{"o": map[string]any{"expression": map[string]any{"references": []string{"module.m.out", "module.m"}}}},
				"module_calls": map[string]any{"m": call},
			}},
		})
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	for _, tc := range []struct {
		name string
		plan []byte
		edge string
		open bool
	}{
		{name: "through 40 module calls", plan: chain(40, false), edge: strings.Repeat("module.m.", 40) + "aws_s3_bucket.b"},
		{name: "through a cycle", plan: chain(1, true), open: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u, err := Decode(tc.plan)
			if err != nil {
				t.Fatal(err)
			}
			for _, inst := range u.Instances {
				if inst.Addr.String() != "output.o" {
					continue
				}
				var to []string
				for _, e := range inst.Edges {
					to = append(to, e.To.String())
				}
				if tc.edge != "" && !slices.Contains(to, tc.edge) {
					t.Errorf("edges to %q, want one to %s", to, tc.edge)
				}
				if open := len(inst.Open) > 0; open != tc.open {
					t.Errorf("open paths %q, want open %t", inst.Open, tc.open)
				}
				return
			}
			t.Fatal("no output.o")
		})
	}
}
