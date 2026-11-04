/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package planmap

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/detector"

	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	jsonParser "github.com/DataDog/datadog-iac-scanner/pkg/parser/json"
	"github.com/DataDog/datadog-iac-scanner/pkg/utils"
	"github.com/stretchr/testify/require"
)

// repeatedBlocksPlan returns the plan of n security groups with two ingress blocks each, the open
// one listed first.
func repeatedBlocksPlan(n int) string {
	var planned, changes, config strings.Builder
	ingress := func(port int, cidr string) string {
		return fmt.Sprintf(`{"from_port": %d, "to_port": %d, "protocol": "tcp", "cidr_blocks": [%q], "description": "",
  "ipv6_cidr_blocks": [], "prefix_list_ids": [], "security_groups": [], "self": false}`, port, port, cidr)
	}
	for i := range n {
		if i > 0 {
			planned.WriteString(",\n")
			changes.WriteString(",\n")
			config.WriteString(",\n")
		}
		// The attributes the provider computes make most of a real plan's values.
		values := fmt.Sprintf(`{"name": "x", "ingress": [%s, %s], "arn": "arn:aws:ec2:us-east-1:123456789012:security-group/sg-%08d",
  "id": "sg-%08d", "owner_id": "123456789012", "vpc_id": "vpc-0123456789abcdef0", "description": "Managed by Terraform",
  "egress": [{"from_port": 0, "to_port": 0, "protocol": "-1", "cidr_blocks": ["0.0.0.0/0"], "description": "",
   "ipv6_cidr_blocks": ["::/0"], "prefix_list_ids": [], "security_groups": [], "self": false}],
  "name_prefix": "", "revoke_rules_on_delete": false, "tags": {"team": "platform", "env": "prod"},
  "tags_all": {"team": "platform", "env": "prod", "managed_by": "terraform"}, "timeouts": null}`,
			ingress(22, "0.0.0.0/0"), ingress(8080, "10.1.0.0/16"), i, i)
		fmt.Fprintf(&planned, `{"address": "aws_security_group.sg%d", "mode": "managed", "type": "aws_security_group", "name": "sg%d",
 "values": %s}`, i, i, values)
		fmt.Fprintf(&changes, `{"address": "aws_security_group.sg%d", "mode": "managed", "type": "aws_security_group", "name": "sg%d",
 "change": {"actions": ["update"], "before": %s, "after": %s, "after_unknown": {}}}`, i, i, values, values)
		fmt.Fprintf(&config, `{"address": "aws_security_group.sg%d", "mode": "managed", "type": "aws_security_group", "name": "sg%d",
 "expressions": {"name": {"constant_value": "x"}, "ingress": [
  {"from_port": {"constant_value": 8080}, "to_port": {"constant_value": 8080}, "protocol": {"constant_value": "tcp"},
   "cidr_blocks": {"constant_value": ["10.1.0.0/16"]}},
  {"from_port": {"constant_value": 22}, "to_port": {"constant_value": 22}, "protocol": {"constant_value": "tcp"},
   "cidr_blocks": {"references": ["var.c"]}}]}}`, i, i)
	}
	compact := fmt.Sprintf(`{
"format_version": "1.2",
"planned_values": {"root_module": {"resources": [
%s
]}},
"resource_changes": [
%s
],
"configuration": {"root_module": {"resources": [
%s
], "variables": {"c": {"default": "10.0.0.0/8"}}}}
}`, planned.String(), changes.String(), config.String())
	// Indented as terraform show -json output is: the line a finding is detected at is inside one
	// element of its list.
	var indented bytes.Buffer
	if err := json.Indent(&indented, []byte(compact), "", "  "); err != nil {
		panic(err)
	}
	return indented.String()
}

// BenchmarkTFPlanRepeatedBlockLookups does, for one finding inside a repeated block per resource,
// the two per-plan lookups mapping it: the plan list element enclosing the finding's line, and
// the resource's configuration expressions. The raw plan index is built once, outside the timed
// loop, which builds the configuration index.
func BenchmarkTFPlanRepeatedBlockLookups(b *testing.B) {
	for _, n := range []int{1000, 2000, 4000} {
		b.Run(fmt.Sprintf("resources=%d", n), func(b *testing.B) {
			ctx := context.Background()
			plan := repeatedBlocksPlan(n)
			_, docs, _, _, err := (&jsonParser.Parser{}).Parse(ctx, []byte(plan), "/repo/plan.json", 1)
			require.NoError(b, err)
			file := &model.FileMetadata{
				FilePath: "/repo/plan.json", Kind: model.KindTerraformPlan, OriginalData: plan,
				LineInfoDocument: docs[0], LinesOriginalData: utils.SplitLines(plan),
			}
			addresses, lines := make([]string, n), make([]int, n)
			for i := range n {
				addresses[i] = fmt.Sprintf("aws_security_group.sg%d", i)
				lines[i] = detector.NewDetectLine(0).DetectLine(ctx, file, fmt.Sprintf("aws_security_group[sg%d].ingress.from_port={{22}}", i)).Line
			}
			path := []string{"ingress", "from_port"}
			index := NewPlanResourceIndex(file.Lines())
			b.ResetTimer()
			for range b.N {
				blocks := newConfigBlockIndex(file.LineInfoDocument)
				for i, address := range addresses {
					if indexed, ok := index.listIndices(address, lines[i], path); !ok || indexed[0] != "ingress[0]" {
						b.Fatalf("%s: %v", address, indexed)
					}
					if blocks.expressions(file.LineInfoDocument, address) == nil {
						b.Fatalf("%s: no expressions", address)
					}
				}
			}
		})
	}
}

// BenchmarkParseTFPlanMetaSection builds the plan metadata section a line-info document loads
// lazily for plan-to-HCL mapping.
func BenchmarkParseTFPlanMetaSection(b *testing.B) {
	for _, n := range []int{1000, 2000, 4000} {
		b.Run(fmt.Sprintf("resources=%d", n), func(b *testing.B) {
			plan := repeatedBlocksPlan(n)
			content := []byte(plan)
			p := &jsonParser.Parser{}
			b.ReportAllocs()
			b.ResetTimer()
			for range b.N {
				if _, ok := p.ParseLineInfoSection(content, "/repo/plan.json", jsonParser.TfplanMetaKey); !ok {
					b.Fatal("no metadata section")
				}
			}
		})
	}
}
