// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.

package tfengine

import (
	"regexp"
	"strings"

	"github.com/DataDog/datadog-iac-scanner/pkg/engine"
)

// attachUnitFacts adds the facts that depend on several resources of a unit,
// the same way whichever producer built it.
func attachUnitFacts(u *engine.ScopedUnit) {
	attachEffectiveRegion(u)
	attachInternetGatewayRoutes(u)
	attachCloudWatchMetricLinks(u)
	attachKubernetesContainers(u)
}

const (
	factRoutesToInternetGateway = "routes_to_internet_gateway"
	factRegion                  = "region"
	// factProviderRegion is what the producers record from the resource's
	// provider; attachEffectiveRegion folds it into factRegion.
	factProviderRegion = "provider_region"
)

// attachEffectiveRegion sets computed.region on every AWS resource: the region
// it is created in. That is its own region argument (AWS provider 6) when it
// sets one, unknown (computed_unknowns) when that argument is unknown, else its
// provider's region, unknown when the provider's is. No region is recorded
// when neither says. Other providers place a resource by its own zone or
// location, which the provider's region does not give, so they get none.
func attachEffectiveRegion(u *engine.ScopedUnit) {
	for _, r := range u.ByID {
		providerRegion, hasProvider := r.Computed[factProviderRegion]
		providerUnknown := r.ComputedUnknowns[factProviderRegion] == true
		delete(r.Computed, factProviderRegion)
		delete(r.ComputedUnknowns, factProviderRegion)
		if !strings.HasPrefix(strings.TrimPrefix(r.Type, dataRoot+"."), "aws_") {
			continue
		}
		switch own, _ := r.Attrs[factRegion].(string); {
		case own != "":
			setComputed(r, factRegion, own)
		case unknownAt(r, []any{factRegion}, false):
			setComputedUnknown(r, factRegion, true)
		case providerUnknown:
			setComputedUnknown(r, factRegion, true)
		case hasProvider:
			setComputed(r, factRegion, providerRegion)
		}
	}
}

func setComputed(r *engine.ScopedResource, key string, v any) {
	if r.Computed == nil {
		r.Computed = map[string]any{}
	}
	r.Computed[key] = v
}

// setComputedUnknown marks computed key of r unknown: val is true for a fact
// the unit derives, or the plan's unknown mask for a value that is partly known.
func setComputedUnknown(r *engine.ScopedResource, key string, val any) {
	if r.ComputedUnknowns == nil {
		r.ComputedUnknowns = map[string]any{}
	}
	r.ComputedUnknowns[key] = val
}

// attachInternetGatewayRoutes sets computed.routes_to_internet_gateway on each
// aws_subnet: true when the route table it uses has a route to an internet
// gateway, false when it provably has none, unknown (computed_unknowns) when
// a link or the gateway is not known. A subnet uses the route table an
// aws_route_table_association gives it, or its VPC's main route table, whose
// default has only the local route. Links are the edges the scanner records:
// a possible one (a Plan reference through an unknown value) makes what it
// leads to only possible, so it never makes the fact true.
func attachInternetGatewayRoutes(u *engine.ScopedUnit) {
	subnets := u.Resources["aws_subnet"]
	if len(subnets) == 0 {
		return
	}
	g := newRouteGraph(u)
	for _, s := range subnets {
		state := g.subnetState(s)
		if state == factUnknown {
			setComputedUnknown(s, factRoutesToInternetGateway, true)
			continue
		}
		if s.Computed == nil {
			s.Computed = map[string]any{}
		}
		s.Computed[factRoutesToInternetGateway] = state == factYes
	}
}

type factState int

const (
	factNo factState = iota
	factYes
	factUnknown
)

// or combines the states of alternatives: yes if any is, else unknown if any is.
func (s factState) or(o factState) factState {
	if s == factYes || o == factYes {
		return factYes
	}
	if s == factUnknown || o == factUnknown {
		return factUnknown
	}
	return factNo
}

// maybe is the state of s through a possible link: what is true of the linked
// resource is only possibly true here, so yes becomes unknown.
func (s factState) maybe() factState {
	if s == factYes {
		return factUnknown
	}
	return s
}

type routeGraph struct {
	u *engine.ScopedUnit
	// associations by subnet ID: route table IDs
	assoc map[string][]link
	// main route tables by VPC ID
	main map[string][]link
	// routes by route table ID, from aws_route
	routes map[string][]routeLink
	// mainUnresolved is set when a main route table of the unit cannot be tied
	// to its VPC, so it may be any unassociated subnet's
	mainUnresolved bool
	// unresolvedAssoc holds the subnets whose association names no route table
	// the unit has: their table is unknown, never the VPC's main table.
	unresolvedAssoc map[string]bool
}

// link is an edge to id; possible when the scanner records it as a possible
// edge only, which can never make a fact certain.
type link struct {
	id       string
	possible bool
}

type routeLink struct {
	route    *engine.ScopedResource
	possible bool
}

func newRouteGraph(u *engine.ScopedUnit) *routeGraph {
	g := &routeGraph{
		u: u, assoc: map[string][]link{}, main: map[string][]link{}, routes: map[string][]routeLink{},
		unresolvedAssoc: map[string]bool{},
	}
	for _, a := range u.Resources["aws_route_table_association"] {
		subnets := edgeLinks(a, "aws_subnet", "subnet_id")
		tables := edgeLinks(a, "aws_route_table", "route_table_id")
		if len(tables) == 0 {
			// The association keeps its subnet: an unresolved route table may be the one
			// that routes it, so the subnet's routing is unknown.
			for _, sn := range subnets {
				g.unresolvedAssoc[sn.id] = true
			}
			continue
		}
		for _, sn := range subnets {
			for _, rt := range tables {
				g.assoc[sn.id] = append(g.assoc[sn.id], link{id: rt.id, possible: sn.possible || rt.possible})
			}
		}
	}
	for _, m := range u.Resources["aws_main_route_table_association"] {
		for _, vpc := range edgeLinks(m, "aws_vpc", "vpc_id") {
			for _, rt := range edgeLinks(m, "aws_route_table", "route_table_id") {
				g.main[vpc.id] = append(g.main[vpc.id], link{id: rt.id, possible: vpc.possible || rt.possible})
			}
		}
	}
	// An aws_default_route_table is tied to its VPC only through
	// default_route_table_id, which is not an edge.
	g.mainUnresolved = len(u.Resources["aws_default_route_table"]) > 0
	for _, r := range u.Resources["aws_route"] {
		for _, rt := range edgeLinks(r, "aws_route_table", "route_table_id") {
			g.routes[rt.id] = append(g.routes[rt.id], routeLink{route: r, possible: rt.possible})
		}
		for _, rt := range edgeLinks(r, "aws_default_route_table", "route_table_id") {
			g.routes[rt.id] = append(g.routes[rt.id], routeLink{route: r, possible: rt.possible})
		}
	}
	return g
}

func (g *routeGraph) subnetState(s *engine.ScopedResource) factState {
	if g.unresolvedAssoc[s.ID] {
		return factUnknown
	}
	tables := g.assoc[s.ID]
	if !anyCertain(tables) {
		// Without a certain association, the subnet may use its VPC's main
		// route table.
		mains, ok := g.mainTables(s)
		if !ok {
			return factUnknown
		}
		for _, m := range mains {
			m.possible = m.possible || len(tables) > 0
			tables = append(tables, m)
		}
	}
	state := factNo
	for _, t := range tables {
		st := g.tableState(t.id)
		if t.possible {
			st = st.maybe()
		}
		state = state.or(st)
	}
	return state
}

// mainTables are the main route tables of s's VPC; without one in the unit,
// the VPC's default main route table has only the local route. ok is false
// when the main table cannot be known: an unresolved association may be s's,
// or a main route table is not tied to its VPC.
func (g *routeGraph) mainTables(s *engine.ScopedResource) (tables []link, ok bool) {
	if associationsOpen(g.u) {
		return nil, false
	}
	vpcs := edgeLinks(s, "aws_vpc", "vpc_id")
	if g.mainUnresolved || (len(vpcs) == 0 && len(g.main) > 0) {
		return nil, false
	}
	for _, vpc := range vpcs {
		for _, m := range g.main[vpc.id] {
			m.possible = m.possible || vpc.possible
			tables = append(tables, m)
		}
	}
	return tables, true
}

func anyCertain(links []link) bool {
	for _, l := range links {
		if !l.possible {
			return true
		}
	}
	return false
}

// associationsOpen reports whether a route table association of the unit has
// a subnet the scanner cannot resolve, which may be any subnet.
func associationsOpen(u *engine.ScopedUnit) bool {
	for _, a := range u.Resources["aws_route_table_association"] {
		if len(edgeLinks(a, "aws_subnet", "subnet_id")) == 0 && hasUnknownAttr(a, "subnet_id") {
			return true
		}
	}
	return false
}

// tableState is the state of a route table's route to an internet gateway. A route whose
// gateway is unknown, or whose gateway is only a possible edge, is unknown: only a certain
// edge or a known gateway ID makes the route an internet route.
func (g *routeGraph) tableState(id string) factState {
	rt := g.u.ByID[id]
	if rt == nil {
		return factUnknown
	}
	state := factNo
	if len(rt.OpenBlocks) > 0 && rt.OpenBlocks["route"] {
		state = factUnknown
	}
	state = state.or(gatewayLinkState(rt, "route.gateway_id"))
	if unknownAt(rt, []any{"route"}, false) {
		state = state.or(factUnknown)
	}
	if routes, ok := rt.Attrs["route"].([]any); ok {
		for i, r := range routes {
			m, ok := r.(map[string]any)
			if !ok {
				continue
			}
			switch {
			case isInternetGatewayID(m["gateway_id"]):
				state = state.or(factYes)
			case unknownAt(rt, []any{"route", i, "gateway_id"}, false):
				state = state.or(factUnknown)
			}
		}
	}
	for _, rl := range g.routes[id] {
		r := rl.route
		st := gatewayLinkState(r, "gateway_id")
		if isInternetGatewayID(r.Attrs["gateway_id"]) {
			st = st.or(factYes)
		} else if hasUnknownAttr(r, "gateway_id") {
			st = st.or(factUnknown)
		}
		if rl.possible {
			st = st.maybe()
		}
		state = state.or(st)
	}
	return state
}

// gatewayLinkState is the state that r links to an internet gateway on attr: yes for a
// certain link, unknown for a possible one (the gateway is unknown until apply), no otherwise.
func gatewayLinkState(r *engine.ScopedResource, attr string) factState {
	if len(r.Refs["aws_internet_gateway"][attr]) > 0 {
		return factYes
	}
	if len(r.InferredRefs["aws_internet_gateway"][attr]) > 0 {
		return factUnknown
	}
	return factNo
}

// isInternetGatewayID reports whether v is the ID of an existing internet
// gateway, which AWS formats as "igw-<hex>".
func isInternetGatewayID(v any) bool {
	s, ok := v.(string)
	return ok && strings.HasPrefix(s, "igw-")
}

// edgeLinks are the resources r links to on attr: confirmed, then possible.
func edgeLinks(r *engine.ScopedResource, targetType, attr string) []link {
	var out []link
	for _, id := range r.Refs[targetType][attr] {
		out = append(out, link{id: id})
	}
	for _, id := range r.InferredRefs[targetType][attr] {
		out = append(out, link{id: id, possible: true})
	}
	return out
}

func hasUnknownAttr(r *engine.ScopedResource, attr string) bool {
	_, unk := r.Unknowns[attr]
	return unk
}

const (
	cwAlarmType  = "aws_cloudwatch_metric_alarm"
	cwFilterType = "aws_cloudwatch_log_metric_filter"
	// cwMetricEdge is the pseudo-path of the link from an alarm to the log
	// metric filters producing a metric it watches.
	cwMetricEdge = "metric"
)

// attachCloudWatchMetricLinks links each CloudWatch alarm to the log metric
// filters that may produce a metric it watches, under the pseudo-path
// "metric": confirmed when the alarm's metric name and namespace are known and
// equal to the filter's, possible when either side is not known and the
// alarm's value may still be the filter's (it references the filter, or
// references no filter and its known template parts allow the value).
// A metric is a name and a namespace; an alarm watches its own metric and
// those of its metric queries.
func attachCloudWatchMetricLinks(u *engine.ScopedUnit) {
	alarms, filters := u.Resources[cwAlarmType], u.Resources[cwFilterType]
	if len(alarms) == 0 || len(filters) == 0 {
		return
	}
	for _, a := range alarms {
		if unknownAt(a, []any{"metric_query"}, false) || a.OpenBlocks["metric_query"] {
			// Metric queries that are unknown or generated by a dynamic block
			// may watch any filter's metric.
			for _, f := range filters {
				addMetricLink(a, f, false)
			}
		}
		for _, m := range alarmMetrics(a) {
			for _, f := range filters {
				for _, t := range filterTransformations(f) {
					nameOK, nameExact := mayComeFrom(a, m[0], f, t[0])
					if !nameOK {
						continue
					}
					nsOK, nsExact := mayComeFrom(a, m[1], f, t[1])
					if !nsOK {
						continue
					}
					addMetricLink(a, f, nameExact && nsExact)
				}
			}
		}
	}
}

// addMetricLink links alarm a to filter f under "metric", confirmed or
// possible, with the reverse link on f.
func addMetricLink(a, f *engine.ScopedResource, confirmed bool) {
	if confirmed {
		a.Refs = withEdge(a.Refs, f.Type, f.ID)
		f.ReferencedBy = withEdge(f.ReferencedBy, a.Type, a.ID)
		return
	}
	a.InferredRefs = withEdge(a.InferredRefs, f.Type, f.ID)
	f.InferredReferencedBy = withEdge(f.InferredReferencedBy, a.Type, a.ID)
}

func withEdge(m map[string]map[string][]string, typ, id string) map[string]map[string][]string {
	if m == nil {
		m = map[string]map[string][]string{}
	}
	if m[typ] == nil {
		m[typ] = map[string][]string{}
	}
	for _, existing := range m[typ][cwMetricEdge] {
		if existing == id {
			return m
		}
	}
	m[typ][cwMetricEdge] = append(m[typ][cwMetricEdge], id)
	return m
}

// alarmMetrics are the name and namespace paths of each metric alarm a
// watches: its own, then those of its metric queries.
func alarmMetrics(a *engine.ScopedResource) [][2][]any {
	out := [][2][]any{{{"metric_name"}, {"namespace"}}}
	queries, _ := a.Attrs["metric_query"].([]any)
	for qi, q := range queries {
		qm, _ := q.(map[string]any)
		metrics, _ := qm["metric"].([]any)
		for mi := range metrics {
			base := []any{"metric_query", qi, "metric", mi}
			out = append(out, [2][]any{pathWith(base, "metric_name"), pathWith(base, "namespace")})
		}
	}
	return out
}

// filterTransformations are the name and namespace paths of each metric
// transformation of filter f, and the whole attribute when it is unknown or
// generated by a dynamic block, whose name and namespace are then unknown.
func filterTransformations(f *engine.ScopedResource) [][2][]any {
	var out [][2][]any
	blocks, _ := f.Attrs["metric_transformation"].([]any)
	for i := range blocks {
		base := []any{"metric_transformation", i}
		out = append(out, [2][]any{pathWith(base, "name"), pathWith(base, "namespace")})
	}
	if unknownAt(f, []any{"metric_transformation"}, false) || f.OpenBlocks["metric_transformation"] {
		whole := []any{"metric_transformation"}
		out = append(out, [2][]any{whole, whole})
	}
	return out
}

func pathWith(base []any, seg any) []any {
	return append(append([]any{}, base...), seg)
}

// mayComeFrom reports whether the alarm's value at path may be the filter's
// value at fPath, and whether that is certain (both known and equal).
func mayComeFrom(a *engine.ScopedResource, path []any, f *engine.ScopedResource, fPath []any) (match, exact bool) {
	if !unknownAt(a, path, true) {
		// Names are strings: a collection the schema converter keeps in a string field is not
		// comparable, and matches nothing.
		v, ok := valueAt(a.Attrs, path).(string)
		if !ok {
			return false, false
		}
		if filterUnknown(f, fPath) {
			return true, false
		}
		fv, ok := valueAt(f.Attrs, fPath).(string)
		return ok && fv == v, ok
	}
	refs := append(append([]string{}, a.Refs[cwFilterType][joinStringSegs(path)]...), a.InferredRefs[cwFilterType][joinStringSegs(path)]...)
	for _, id := range refs {
		if id == f.ID {
			return true, false
		}
	}
	if len(refs) > 0 {
		return false, false // the alarm's value comes from another filter
	}
	if filterUnknown(f, fPath) {
		return true, false
	}
	fv, ok := valueAt(f.Attrs, fPath).(string)
	return ok && !templateExcludes(a, path, fv), false
}

// filterUnknown reports whether the filter's value at path is not known:
// unknown at or under path, or generated by an open dynamic block.
func filterUnknown(f *engine.ScopedResource, path []any) bool {
	if unknownAt(f, path, true) {
		return true
	}
	var segs []string
	for _, s := range path {
		if str, ok := s.(string); ok {
			segs = append(segs, str)
			if f.OpenBlocks[strings.Join(segs, ".")] {
				return true
			}
		}
	}
	return false
}

// unknownAt reports whether path, an ancestor of it or (with under) a
// descendant is marked unknown in r's attribute unknowns.
func unknownAt(r *engine.ScopedResource, path []any, under bool) bool {
	var node any = r.Unknowns
	for _, seg := range path {
		if node == true {
			return true
		}
		switch n := node.(type) {
		case map[string]any:
			if n["_block"] == true {
				return true
			}
			key, _ := seg.(string)
			if key == "" {
				return false
			}
			node = n[key]
		case []any:
			i, ok := seg.(int)
			if !ok || i < 0 || i >= len(n) {
				return false
			}
			node = n[i]
		default:
			return false
		}
	}
	if node == true {
		return true
	}
	return under && containsTrue(node)
}

func containsTrue(node any) bool {
	switch n := node.(type) {
	case bool:
		return n
	case map[string]any:
		for _, v := range n {
			if containsTrue(v) {
				return true
			}
		}
	case []any:
		for _, v := range n {
			if containsTrue(v) {
				return true
			}
		}
	}
	return false
}

func valueAt(node any, path []any) any {
	for _, seg := range path {
		switch n := node.(type) {
		case map[string]any:
			key, _ := seg.(string)
			node = n[key]
		case []any:
			i, ok := seg.(int)
			if !ok || i < 0 || i >= len(n) {
				return nil
			}
			node = n[i]
		default:
			return nil
		}
	}
	return node
}

func joinStringSegs(path []any) string {
	var segs []string
	for _, s := range path {
		if str, ok := s.(string); ok {
			segs = append(segs, str)
		}
	}
	return strings.Join(segs, ".")
}

// templateExcludes reports whether the known parts of the string template at
// path (a top-level attribute) rule value out.
func templateExcludes(r *engine.ScopedResource, path []any, value string) bool {
	if len(path) != 1 {
		return false
	}
	name, _ := path[0].(string)
	templates, _ := r.Computed["string_templates"].(map[string]any)
	tmpl, _ := templates[name].(map[string]any)
	parts, ok := tmpl["parts"].([]any)
	if !ok {
		return false
	}
	var pattern strings.Builder
	pattern.WriteString("^")
	for _, p := range parts {
		s, isStr := p.(string)
		if !isStr {
			pattern.WriteString("(?s:.*)")
			continue
		}
		pattern.WriteString(regexp.QuoteMeta(s))
	}
	pattern.WriteString("$")
	re, err := regexp.Compile(pattern.String())
	if err != nil {
		return false
	}
	return !re.MatchString(value)
}

// k8sPodSpecPaths are the paths of the pod spec of each Kubernetes workload
// resource type.
var k8sPodSpecPaths = map[string][]any{
	"kubernetes_cron_job":                  {"spec", 0, "job_template", 0, "spec", 0, "template", 0, "spec", 0},
	"kubernetes_cron_job_v1":               {"spec", 0, "job_template", 0, "spec", 0, "template", 0, "spec", 0},
	"kubernetes_daemonset":                 {"spec", 0, "template", 0, "spec", 0},
	"kubernetes_daemon_set_v1":             {"spec", 0, "template", 0, "spec", 0},
	"kubernetes_deployment":                {"spec", 0, "template", 0, "spec", 0},
	"kubernetes_deployment_v1":             {"spec", 0, "template", 0, "spec", 0},
	"kubernetes_job":                       {"spec", 0, "template", 0, "spec", 0},
	"kubernetes_job_v1":                    {"spec", 0, "template", 0, "spec", 0},
	"kubernetes_pod":                       {"spec", 0},
	"kubernetes_pod_v1":                    {"spec", 0},
	"kubernetes_replication_controller":    {"spec", 0, "template", 0, "spec", 0},
	"kubernetes_replication_controller_v1": {"spec", 0, "template", 0, "spec", 0},
	"kubernetes_stateful_set":              {"spec", 0, "template", 0, "spec", 0},
	"kubernetes_stateful_set_v1":           {"spec", 0, "template", 0, "spec", 0},
}

// k8sContainerKinds are the container blocks of a pod spec.
var k8sContainerKinds = []string{"container", "init_container"}

// attachKubernetesContainers sets, on each Kubernetes workload whose pod spec
// is known, computed.pod_spec_path (the path of its pod spec) and
// computed.containers: each container block of the pod spec, as its path and
// kind ("container" or "init_container"). Containers an unknown value or a
// dynamic block generates are not listed: rules see the same blocks
// dd.blocks returns.
func attachKubernetesContainers(u *engine.ScopedUnit) {
	for typ, specPath := range k8sPodSpecPaths {
		for _, r := range u.Resources[typ] {
			if _, ok := valueAt(r.Attrs, specPath).(map[string]any); !ok {
				continue
			}
			containers := []any{}
			for _, kind := range k8sContainerKinds {
				blocks, _ := valueAt(r.Attrs, pathWith(specPath, kind)).([]any)
				for i := range blocks {
					containers = append(containers, map[string]any{
						"path": pathWith(pathWith(specPath, kind), i),
						"kind": kind,
					})
				}
			}
			if r.Computed == nil {
				r.Computed = map[string]any{}
			}
			r.Computed["pod_spec_path"] = append([]any{}, specPath...)
			r.Computed["containers"] = containers
		}
	}
}
