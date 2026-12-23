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
// planned from its configuration.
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
		Merge(u, root, table)
		got := u.Instances[1].Value.GetAttr("protocol")
		if !got.RawEquals(tc.want) {
			t.Errorf("plan lb %s, root protocol %s: protocol %#v, want %#v", tc.planLB, tc.rootProtocol, got, tc.want)
		}
	}
}
