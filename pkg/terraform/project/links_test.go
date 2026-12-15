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
	"testing"

	opa "github.com/open-policy-agent/opa/v1/rego"
	"github.com/zclconf/go-cty/cty"

	libs "github.com/DataDog/datadog-iac-scanner/pkg/engine/rego"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/unit"
)

// TestJoinRows checks the links of a join key (joins): a CloudWatch alarm
// links to a log metric filter when its metric_name and namespace are those
// of a metric_transformation of the filter. It reads the links from both
// sides through scoped.rego's links.
func TestJoinRows(t *testing.T) {
	unknown := cty.DynamicVal
	str := cty.StringVal
	alarmAt := unit.Addr{Mode: unit.Managed, Type: "aws_cloudwatch_metric_alarm", Name: "a"}
	filterAt := unit.Addr{Mode: unit.Managed, Type: "aws_cloudwatch_log_metric_filter", Name: "f"}
	alarm := func(name, namespace cty.Value) cty.Value {
		return cty.ObjectVal(map[string]cty.Value{"metric_name": name, "namespace": namespace})
	}
	filter := func(transformations ...cty.Value) cty.Value {
		if len(transformations) == 1 && !transformations[0].Type().IsObjectType() {
			return cty.ObjectVal(map[string]cty.Value{"metric_transformation": transformations[0]})
		}
		return cty.ObjectVal(map[string]cty.Value{"metric_transformation": cty.TupleVal(transformations)})
	}
	metric := func(name, namespace cty.Value) cty.Value {
		return cty.ObjectVal(map[string]cty.Value{"name": name, "namespace": namespace})
	}
	queried := func(name, namespace cty.Value) cty.Value {
		return cty.ObjectVal(map[string]cty.Value{"metric_name": name, "namespace": namespace})
	}
	// with is v, an object, with the attributes of kv, pairs of a name and a
	// value, set.
	with := func(v cty.Value, kv ...any) cty.Value {
		attrs := v.AsValueMap()
		for i := 0; i < len(kv); i += 2 {
			attrs[kv[i].(string)] = kv[i+1].(cty.Value)
		}
		return cty.ObjectVal(attrs)
	}
	// queries is an alarm of the metric queries qs, each an object of the
	// attributes of a metric_query.
	queries := func(qs ...cty.Value) cty.Value {
		return cty.ObjectVal(map[string]cty.Value{"metric_query": cty.TupleVal(qs)})
	}
	watched := cty.TupleVal([]cty.Value{queried(str("M"), str("N"))})
	dims := func(names ...string) cty.Value {
		m := map[string]cty.Value{}
		for _, n := range names {
			m[n] = str("v")
		}
		return cty.MapVal(m)
	}
	candidates := func(alarm string) (in, out map[string]any) {
		return map[string]any{"linked": []any{}, "candidates": []any{alarm}},
			map[string]any{"linked": []any{}, "candidates": []any{"aws_cloudwatch_log_metric_filter.f"}}
	}
	maybeIn, maybeOut := candidates("aws_cloudwatch_metric_alarm.a")
	linked := func(ids ...string) map[string]any {
		set := []any{}
		for _, id := range ids {
			set = append(set, id)
		}
		return map[string]any{"linked": set, "candidates": set}
	}
	absent := map[string]any{"linked": []any{}, "candidates": []any{}}
	open := map[string]any{"linked": []any{}}
	rows := []struct {
		name          string
		alarm         cty.Value
		alarmAt       unit.Addr
		filters       []cty.Value
		in, out       map[string]any
		openAlarmPath bool
		dynamic       bool
		query         bool
		// provider is the provider configuration of a plan the alarm and
		// the filters are planned with, by its key and region, the region of
		// the alarm's alarmProvider when set: aws 5 has no region argument.
		// The default is aws in us-east-1.
		alarmProvider string
		alarmRegion   cty.Value
		filterRegion  cty.Value
	}{
		{
			name:  "unknown transformations of the filter open the links of the alarm",
			alarm: alarm(str("M"), str("N")), filters: []cty.Value{filter(unknown)},
			in: open, out: open, openAlarmPath: true,
		},
		{
			name:  "an unknown name of a filter whose namespace differs is no link, closed",
			alarm: alarm(str("M"), str("N")), filters: []cty.Value{filter(metric(unknown, str("X")))},
			in: absent, out: absent,
		},
		{
			name:  "a dynamic block of transformations that may generate none is a candidate",
			alarm: alarm(str("M"), str("N")), filters: []cty.Value{filter(metric(str("M"), str("N")))}, dynamic: true,
			in:  map[string]any{"linked": []any{}, "candidates": []any{"aws_cloudwatch_metric_alarm.a"}},
			out: map[string]any{"linked": []any{}, "candidates": []any{"aws_cloudwatch_log_metric_filter.f"}},
		},
		{
			name:  "unknown dimensions of the filter open the links of the alarm",
			alarm: alarm(str("M"), str("N")), filters: []cty.Value{filter(with(metric(str("M"), str("N")), "dimensions", unknown))},
			in: open, out: open, openAlarmPath: true,
		},
		{
			name:    "an alarm of the unit of the filter links",
			alarm:   with(alarm(str("M"), str("N")), "unit", str("Count")),
			filters: []cty.Value{filter(with(metric(str("M"), str("N")), "unit", str("Count")))},
			in:      linked("aws_cloudwatch_metric_alarm.a"), out: linked("aws_cloudwatch_log_metric_filter.f"),
		},
		{
			name:  "an alarm of unit None links a filter of no unit, which the provider defaults to None",
			alarm: with(alarm(str("M"), str("N")), "unit", str("None")), filters: []cty.Value{filter(metric(str("M"), str("N")))},
			in: linked("aws_cloudwatch_metric_alarm.a"), out: linked("aws_cloudwatch_log_metric_filter.f"),
		},
		{
			name:  "an unknown unit of the alarm opens its links",
			alarm: with(alarm(str("M"), str("N")), "unit", unknown), filters: []cty.Value{filter(metric(str("M"), str("N")))},
			in: open, out: open, openAlarmPath: true,
		},
		{
			name:  "an alarm of aws 5 of a provider configuration of another region is no link, closed",
			alarm: alarm(str("M"), str("N")), filters: []cty.Value{filter(metric(str("M"), str("N")))},
			alarmProvider: "aws.eu", alarmRegion: str("eu-west-1"),
			in: absent, out: absent,
		},
		{
			name:  "an alarm of aws 5 of another configuration that sets no region opens its links",
			alarm: alarm(str("M"), str("N")), filters: []cty.Value{filter(metric(str("M"), str("N")))},
			alarmProvider: "aws.other", alarmRegion: cty.NullVal(cty.String), filterRegion: cty.NullVal(cty.String),
			in: open, out: open, openAlarmPath: true,
		},
		{
			name:  "an alarm of aws 5 of a configuration whose region is no constant opens its links",
			alarm: alarm(str("M"), str("N")), filters: []cty.Value{filter(metric(str("M"), str("N")))},
			alarmProvider: "aws.eu", alarmRegion: unknown,
			in: open, out: open, openAlarmPath: true,
		},
		{
			name: "a metric query of dimensions the filter does not publish is no link, closed",
			alarm: queries(cty.ObjectVal(map[string]cty.Value{"id": str("m1"),
				"metric": cty.TupleVal([]cty.Value{with(queried(str("M"), str("N")), "dimensions", dims("a"))})})),
			filters: []cty.Value{filter(metric(str("M"), str("N")))}, query: true,
			in: absent, out: absent,
		},
		{
			name: "a metric query that returns no data links when an expression reads it",
			alarm: queries(
				cty.ObjectVal(map[string]cty.Value{"id": str("m1"), "return_data": cty.False, "metric": watched}),
				cty.ObjectVal(map[string]cty.Value{"id": str("e1"), "expression": str("m1 * 100"), "return_data": cty.True})),
			filters: []cty.Value{filter(metric(str("M"), str("N")))}, query: true,
			in: linked("aws_cloudwatch_metric_alarm.a"), out: linked("aws_cloudwatch_log_metric_filter.f"),
		},
		{
			name: "a metric query whose return_data is unknown is a candidate",
			alarm: queries(cty.ObjectVal(map[string]cty.Value{"id": str("m1"), "return_data": cty.UnknownVal(cty.Bool),
				"metric": watched})),
			filters: []cty.Value{filter(metric(str("M"), str("N")))}, query: true,
			in: maybeIn, out: maybeOut,
		},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			at := alarmAt
			if r.alarmAt.Type != "" {
				at = r.alarmAt
			}
			filterRegion := cty.StringVal("us-east-1")
			if r.filterRegion != cty.NilVal {
				filterRegion = r.filterRegion
			}
			alarmProvider, alarmRegion := "aws", filterRegion
			if r.alarmProvider != "" {
				alarmProvider, alarmRegion = r.alarmProvider, r.alarmRegion
			}
			u := &unit.Unit{Gaps: unit.Gaps{Types: map[string]bool{}}, Instances: []*unit.Instance{
				{Addr: at, Value: r.alarm, PlanProvider: alarmProvider, PlanRegion: alarmRegion},
			}}
			for i, f := range r.filters {
				addr := filterAt
				if i > 0 {
					addr.Name = fmt.Sprintf("f%d", i)
				}
				inst := &unit.Instance{Addr: addr, Value: f, PlanProvider: "aws", PlanRegion: filterRegion}
				if r.dynamic {
					inst.Origin.Representatives = []unit.Representative{{Path: cty.GetAttrPath("metric_transformation")}}
				}
				u.Instances = append(u.Instances, inst)
			}
			doc := Payload(u)
			path := []any{"metric_name"}
			if r.query {
				path = []any{"metric_query"}
			}
			a := resource(t, doc, at.TypeKey(), at.String())
			if got := scopedLinks(t, doc, a, "out", filterAt.TypeKey(), path); !reflect.DeepEqual(got, r.out) {
				t.Errorf("links(alarm, out) = %v, want %v", got, r.out)
			}
			if r.in != nil {
				f := resource(t, doc, filterAt.TypeKey(), filterAt.String())
				if got := scopedLinks(t, doc, f, "in", at.TypeKey(), path); !reflect.DeepEqual(got, r.in) {
					t.Errorf("links(filter, in) = %v, want %v", got, r.in)
				}
			}
			wantOpen := []any{}
			if r.openAlarmPath {
				wantOpen = []any{path}
			}
			if !reflect.DeepEqual(a["_open"], wantOpen) {
				t.Errorf("_open of the alarm = %v, want %v", a["_open"], wantOpen)
			}
		})
	}
	groupJoinRows(t, linked, open)
}

// groupJoinRows checks the join of the security groups of an instance, a set
// of names, to the name of an aws_security_group, for
// aws_spot_instance_request.
func groupJoinRows(t *testing.T, linked func(...string) map[string]any, open map[string]any) {
	t.Helper()
	str := cty.StringVal
	group := func(name cty.Value) cty.Value { return cty.ObjectVal(map[string]cty.Value{"name": name}) }
	groupAt := unit.Addr{Mode: unit.Managed, Type: "aws_security_group", Name: "g"}
	rows := []struct {
		name     string
		instance cty.Value
		groups   []cty.Value
		// written is whether the configuration writes security_groups, by a
		// reference to an unknown value.
		written  bool
		in, out  map[string]any
		openPath bool
	}{
		{
			name:     "groups the configuration writes unknown open the links",
			instance: cty.ObjectVal(map[string]cty.Value{"security_groups": cty.UnknownVal(cty.Set(cty.String))}),
			groups:   []cty.Value{group(str("web"))}, written: true,
			in: open, out: open, openPath: true,
		},
	}
	for _, typ := range []string{"aws_spot_instance_request"} {
		for _, r := range rows {
			t.Run(typ+": "+r.name, func(t *testing.T) {
				at := unit.Addr{Mode: unit.Managed, Type: typ, Name: "i"}
				inst := &unit.Instance{Addr: at, Value: r.instance}
				if r.written {
					inst.Edges = []unit.Edge{{Path: []string{"security_groups"}, To: unit.Addr{Mode: unit.Managed, Type: "aws_launch_template", Name: "t"}}}
				}
				u := &unit.Unit{Gaps: unit.Gaps{Types: map[string]bool{}}, Instances: []*unit.Instance{inst}}
				for i, g := range r.groups {
					addr := groupAt
					if i > 0 {
						addr.Name = fmt.Sprintf("g%d", i)
					}
					u.Instances = append(u.Instances, &unit.Instance{Addr: addr, Value: g})
				}
				doc := Payload(u)
				path := []any{"security_groups"}
				a := resource(t, doc, typ, at.String())
				if got := scopedLinks(t, doc, a, "out", groupAt.TypeKey(), path); !reflect.DeepEqual(got, r.out) {
					t.Errorf("links(instance, out) = %v, want %v", got, r.out)
				}
				if r.in != nil {
					want := r.in
					if ids, ok := want["linked"].([]any); ok && len(ids) == 1 {
						want = linked(fmt.Sprintf(ids[0].(string), typ))
					}
					g := resource(t, doc, groupAt.TypeKey(), groupAt.String())
					if got := scopedLinks(t, doc, g, "in", typ, path); !reflect.DeepEqual(got, want) {
						t.Errorf("links(group, in) = %v, want %v", got, want)
					}
				}
				var open []any
				for _, p := range a["_open"].([]any) {
					if reflect.DeepEqual(p, path) {
						open = append(open, p)
					}
				}
				if (len(open) > 0) != r.openPath {
					t.Errorf("_open of the instance = %v, want security_groups open: %v", a["_open"], r.openPath)
				}
			})
		}
	}
}

// scopedLinks evaluates scoped.rego's links(r, direction, typ, path) on doc;
// its sets come as sorted arrays.
func scopedLinks(t *testing.T, doc, r map[string]any, direction, typ string, path []any) map[string]any {
	t.Helper()
	p, err := json.Marshal(path)
	if err != nil {
		t.Fatal(err)
	}
	query := fmt.Sprintf("data.datadog.scoped.links(input.resources[%q][%q], %q, %q, %s)", r["type"], r["id"], direction, typ, p)
	rs, err := opa.New(opa.Query(query), opa.Module("scoped.rego", libs.Scoped), opa.Input(doc)).Eval(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) != 1 || len(rs[0].Expressions) != 1 {
		t.Fatalf("%s: no answer", query)
	}
	got, _ := rs[0].Expressions[0].Value.(map[string]any)
	return got
}
