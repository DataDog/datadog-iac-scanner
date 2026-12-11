// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.

package tfengine

import (
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/engine"
	"github.com/stretchr/testify/require"
)

// unitOfResources is a scoped unit holding rs, keyed as the scan keys it.
func unitOfResources(rs ...*engine.ScopedResource) *engine.ScopedUnit {
	u := &engine.ScopedUnit{
		Resources: make(map[string][]*engine.ScopedResource),
		ByID:      make(map[string]*engine.ScopedResource),
	}
	for _, r := range rs {
		u.Resources[r.Type] = append(u.Resources[r.Type], r)
		u.ByID[r.ID] = r
	}
	return u
}

// subnetRoutingState is the routes_to_internet_gateway fact of subnet id: "yes", "no", or
// "unknown" when only its unknown mark is set.
func subnetRoutingState(t *testing.T, u *engine.ScopedUnit, id string) string {
	t.Helper()
	s := u.ByID[id]
	require.NotNil(t, s)
	if s.ComputedUnknowns[factRoutesToInternetGateway] == true {
		return "unknown"
	}
	v, ok := s.Computed[factRoutesToInternetGateway].(bool)
	require.True(t, ok, "subnet %s has no routing fact", id)
	if v {
		return "yes"
	}
	return "no"
}

func subnetAndTable(tableID string) (*engine.ScopedResource, *engine.ScopedResource) {
	subnet := &engine.ScopedResource{ID: "aws_subnet.s", Type: "aws_subnet", Attrs: map[string]any{}}
	table := &engine.ScopedResource{
		ID: tableID, Type: "aws_route_table", Attrs: map[string]any{}, Unknowns: map[string]any{},
	}
	return subnet, table
}

// TestRoutingFact_UnresolvedAssociationIsUnknown: an association whose route table is not resolved
// keeps its subnet unknown, and never falls back to the VPC's main table, which here routes out.
func TestRoutingFact_UnresolvedAssociationIsUnknown(t *testing.T) {
	subnet, _ := subnetAndTable("aws_route_table.none")
	vpc := &engine.ScopedResource{ID: "aws_vpc.v", Type: "aws_vpc", Attrs: map[string]any{}}
	subnet.Refs = map[string]map[string][]string{"aws_vpc": {"vpc_id": {vpc.ID}}}
	assoc := &engine.ScopedResource{
		ID: "aws_route_table_association.a", Type: "aws_route_table_association", Attrs: map[string]any{},
		Unknowns: map[string]any{"route_table_id": true},
		Refs:     map[string]map[string][]string{"aws_subnet": {"subnet_id": {subnet.ID}}},
	}
	mainLink := &engine.ScopedResource{
		ID: "aws_main_route_table_association.m", Type: "aws_main_route_table_association", Attrs: map[string]any{},
		Refs: map[string]map[string][]string{
			"aws_vpc":         {"vpc_id": {vpc.ID}},
			"aws_route_table": {"route_table_id": {"aws_route_table.main"}},
		},
	}
	mainTable := &engine.ScopedResource{ID: "aws_route_table.main", Type: "aws_route_table", Attrs: map[string]any{}}
	igwRoute := &engine.ScopedResource{
		ID: "aws_route.igw", Type: "aws_route", Attrs: map[string]any{"gateway_id": "igw-0123"},
		Refs: map[string]map[string][]string{"aws_route_table": {"route_table_id": {mainTable.ID}}},
	}
	u := unitOfResources(subnet, vpc, assoc, mainLink, mainTable, igwRoute)
	attachInternetGatewayRoutes(u)
	require.Equal(t, "unknown", subnetRoutingState(t, u, subnet.ID))
}

// TestRoutingFact_UnknownInlineGatewayIsUnknown: an inline route whose gateway_id is unknown makes
// its table unknown, as the standalone aws_route it is equivalent to does.
func TestRoutingFact_UnknownInlineGatewayIsUnknown(t *testing.T) {
	subnet, table := subnetAndTable("aws_route_table.rt")
	association := &engine.ScopedResource{
		ID: "aws_route_table_association.a", Type: "aws_route_table_association", Attrs: map[string]any{},
		Refs: map[string]map[string][]string{
			"aws_subnet":      {"subnet_id": {subnet.ID}},
			"aws_route_table": {"route_table_id": {table.ID}},
		},
	}
	table.Attrs["route"] = []any{map[string]any{"cidr_block": "0.0.0.0/0", "gateway_id": "gw"}}
	table.Unknowns["route"] = []any{map[string]any{"gateway_id": true}}
	u := unitOfResources(subnet, table, association)
	attachInternetGatewayRoutes(u)
	require.Equal(t, "unknown", subnetRoutingState(t, u, subnet.ID))
}

// TestRoutingFact_PossibleGatewayEdgeIsUnknown: an internet gateway route whose gateway is only a
// possible edge (unknown until apply) is not a certain internet route; a certain edge is.
func TestRoutingFact_PossibleGatewayEdgeIsUnknown(t *testing.T) {
	for _, tc := range []struct {
		name  string
		refs  bool
		state string
	}{
		{name: "possible", refs: false, state: "unknown"},
		{name: "certain", refs: true, state: "yes"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			subnet, table := subnetAndTable("aws_route_table.rt")
			association := &engine.ScopedResource{
				ID: "aws_route_table_association.a", Type: "aws_route_table_association", Attrs: map[string]any{},
				Refs: map[string]map[string][]string{
					"aws_subnet":      {"subnet_id": {subnet.ID}},
					"aws_route_table": {"route_table_id": {table.ID}},
				},
			}
			igw := &engine.ScopedResource{ID: "aws_internet_gateway.gw", Type: "aws_internet_gateway", Attrs: map[string]any{}}
			route := &engine.ScopedResource{
				ID: "aws_route.r", Type: "aws_route", Attrs: map[string]any{}, Unknowns: map[string]any{"gateway_id": true},
				Refs: map[string]map[string][]string{"aws_route_table": {"route_table_id": {table.ID}}},
			}
			edges := map[string]map[string][]string{"aws_internet_gateway": {"gateway_id": {igw.ID}}}
			if tc.refs {
				route.Refs = withRefs(route.Refs, edges)
			} else {
				route.InferredRefs = edges
			}
			u := unitOfResources(subnet, table, association, igw, route)
			attachInternetGatewayRoutes(u)
			require.Equal(t, tc.state, subnetRoutingState(t, u, subnet.ID))
		})
	}
}

// TestRoutingFact_PossibleAssociationIsUnknown: a subnet only possibly associated with a table
// that routes to an internet gateway, or a gateway route only possibly in its table, may not use
// that route: the fact is unknown, never true. Certain links give a true fact.
func TestRoutingFact_PossibleAssociationIsUnknown(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		assocPossible, route bool
		state                string
	}{
		{name: "certain", state: "yes"},
		{name: "possible association", assocPossible: true, state: "unknown"},
		{name: "possible route table", route: true, state: "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			subnet, table := subnetAndTable("aws_route_table.rt")
			assocEdges := map[string]map[string][]string{
				"aws_subnet":      {"subnet_id": {subnet.ID}},
				"aws_route_table": {"route_table_id": {table.ID}},
			}
			association := &engine.ScopedResource{ID: "aws_route_table_association.a", Type: "aws_route_table_association", Attrs: map[string]any{}}
			if tc.assocPossible {
				association.InferredRefs = assocEdges
			} else {
				association.Refs = assocEdges
			}
			route := &engine.ScopedResource{ID: "aws_route.r", Type: "aws_route", Attrs: map[string]any{"gateway_id": "igw-0123"}}
			routeEdges := map[string]map[string][]string{"aws_route_table": {"route_table_id": {table.ID}}}
			if tc.route {
				route.InferredRefs = routeEdges
			} else {
				route.Refs = routeEdges
			}
			u := unitOfResources(subnet, table, association, route)
			attachInternetGatewayRoutes(u)
			require.Equal(t, tc.state, subnetRoutingState(t, u, subnet.ID))
		})
	}
}

func withRefs(refs, edges map[string]map[string][]string) map[string]map[string][]string {
	for typ, attrs := range edges {
		if refs[typ] == nil {
			refs[typ] = map[string][]string{}
		}
		for attr, ids := range attrs {
			refs[typ][attr] = append(refs[typ][attr], ids...)
		}
	}
	return refs
}

// TestCloudWatchMetricName_MismatchedShapesDoNotPanic: an alarm and a filter whose metric names are
// collections of different shapes are compared as strings, so the scan links nothing and goes on.
func TestCloudWatchMetricName_MismatchedShapesDoNotPanic(t *testing.T) {
	alarm := &engine.ScopedResource{
		ID: "aws_cloudwatch_metric_alarm.a", Type: cwAlarmType,
		Attrs: map[string]any{"metric_name": []any{"errors"}, "namespace": "ns"},
	}
	filter := &engine.ScopedResource{
		ID: "aws_cloudwatch_log_metric_filter.f", Type: cwFilterType,
		Attrs: map[string]any{"metric_transformation": []any{map[string]any{
			"name": map[string]any{"x": "errors"}, "namespace": "ns",
		}}},
	}
	u := unitOfResources(alarm, filter)
	require.NotPanics(t, func() { attachCloudWatchMetricLinks(u) })
	require.Empty(t, alarm.Refs[cwFilterType])
	require.Empty(t, alarm.InferredRefs[cwFilterType])
}
