// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.

package tfengine

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/engine"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	scanUtils "github.com/DataDog/datadog-iac-scanner/pkg/utils"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
	"github.com/google/uuid"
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

// scopedUnitsOfDir evaluates the Terraform configuration under dir the way a scan does and
// returns its scoped units. Each configuration file is read as text only: the evaluation
// reads and parses the files itself.
func scopedUnitsOfDir(t *testing.T, dir string) []*engine.ScopedUnit {
	t.Helper()
	abs, err := filepath.Abs(dir)
	require.NoError(t, err)
	var files model.FileMetadatas
	require.NoError(t, filepath.WalkDir(abs, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".tf") {
			return err
		}
		content, rerr := os.ReadFile(path)
		require.NoError(t, rerr)
		files = append(files, &model.FileMetadata{
			ID: uuid.NewString(), ScanID: "test", FilePath: path, OriginalData: string(content),
			Kind: model.KindTerraform, LinesOriginalData: scanUtils.SplitLines(string(content)),
		})
		return nil
	}))
	plan, err := NewOrchestrator().PrepareEval(context.Background(), &engine.PlatformEvalRequest{
		Files: files, Platforms: []string{"Terraform"}, RepoPath: abs, FS: vfs.DiskFS{}, NeedsScoped: true,
	})
	require.NoError(t, err)
	var units []*engine.ScopedUnit
	require.NoError(t, plan.ProduceScopedUnits(context.Background(), func(u *engine.ScopedUnit) error {
		units = append(units, u)
		return nil
	}))
	return units
}

// TestScopedRootDiscovery_PathSourceModuleIsNotRoot: a module whose source reads path.module
// is a module of its caller, not a root of its own, as Terraform resolves the source.
func TestScopedRootDiscovery_PathSourceModuleIsNotRoot(t *testing.T) {
	units := scopedUnitsOfDir(t, filepath.Join("testdata", "scoped_path_source"))
	var ids []string
	for _, u := range units {
		ids = append(ids, u.ID)
	}
	sort.Strings(ids)
	require.Equal(t, []string{"envs/prod"}, ids)
	// The module is evaluated under its call, with the caller's acl rather than the default.
	require.Len(t, units, 1)
	buckets := units[0].Resources["aws_s3_bucket"]
	require.Len(t, buckets, 1)
	require.Equal(t, "private", buckets[0].Attrs["acl"])
}

// TestScopedParseGap_UnparsedFileMarksOnlyItsTypes: a configuration file that does not parse
// makes only the types it declares incomplete, in its own root only; the other types stay
// certain, and the unit keeps its resources. An unresolved module source still makes the
// unit incomplete for every type, and for links to what the call passes it, when a
// file also fails to parse.
func TestScopedParseGap_UnparsedFileMarksOnlyItsTypes(t *testing.T) {
	units := scopedUnitsOfDir(t, filepath.Join("testdata", "scoped_parse_gap"))
	byID := map[string]*engine.ScopedUnit{}
	for _, u := range units {
		byID[u.ID] = u
	}
	require.Len(t, byID, 3)

	u := byID["recoverable"]
	require.False(t, u.Incomplete.Parse, "a recoverable parse gap must not be unit-wide")
	require.True(t, u.Incomplete.Types["aws_instance"])
	require.False(t, u.Incomplete.Types["aws_s3_bucket"])
	require.False(t, u.Incomplete.Types["aws_kms_key"], "another root's broken file is not this root's gap")
	require.Len(t, u.Resources["aws_s3_bucket"], 1)

	other := byID["other"]
	require.True(t, other.Incomplete.Types["aws_kms_key"])
	require.False(t, other.Incomplete.Types["aws_instance"])

	// A module the scanner cannot read may declare any type, and may link only
	// to what its call passes it: the bucket it is given, not the other one.
	mod := byID["unresolved_module"]
	require.False(t, mod.Incomplete.Parse)
	require.True(t, mod.Incomplete.Types[engine.AnyType])
	require.True(t, mod.Incomplete.Targets["aws_s3_bucket.b"])
	require.False(t, mod.Incomplete.Targets["aws_s3_bucket.c"])
}
