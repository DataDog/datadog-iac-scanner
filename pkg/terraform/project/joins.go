/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package project

import (
	"regexp"
	"slices"
	"strings"

	"github.com/zclconf/go-cty/cty"
	ctyjson "github.com/zclconf/go-cty/cty/json"

	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/unit"
)

// A join is a link that no reference writes: an instance of from links to an
// instance of to when its values at from.keys equal, in order, the values at
// to.keys of the same element of to. Each match is an edge from the instance
// of from at path, certain when every value of both sides is known, as an
// edge of a reference is (see links).
//
// A value of a key that is unknown on either side, or a representative block
// that holds one, may equal anything: when the values that are known do not
// already differ, path of the instance of from is open, so its links, and the
// links to the instances of to from the type of from, are open. A missing or
// null value equals nothing.
//
// conds are the other values a match needs, which are compatible rather than
// equal (condKind): the i-th of from.conds with the i-th of to.conds. Two
// tuples whose keys are equal and one of whose conditions fails do not match;
// one whose condition is unknown, on either side, opens the path as an
// unknown key does, and is never certain.
type join struct {
	from, to joinSide
	path     []string
	conds    []condKind
}

// joinSide is one side of a join. each names nested blocks or collections,
// each one in an element of the one before: every element of the last gives
// the side one tuple of values, or the instance itself does when each is nil.
// keys are attribute paths relative to the element, the empty path for the
// element itself.
//
// provided is true when the first of each is an attribute whose value, when
// the provider computes it, holds only values other attributes of the
// instance link: unknown, with no reference or open path of the instance
// under it, it gives no tuple.
//
// conds are the values of the conditions of the join, each an attribute path
// relative to the element of each at its depth: 0 for the instance, 1 for
// the element of each[0], len(each) for the element itself. counts, when
// set, says whether an element of each[0] of the instance, among all of
// them, gives tuples at all, and whether they are vague.
type joinSide struct {
	typ      string
	each     []string
	keys     [][]string
	provided bool
	conds    []condPath
	counts   func(all, e cty.Value) (counts, vague bool)
}

// condPath is the attribute path of a condition, in the element of the
// blocks of a side at depth.
// region is set for the region of the instance (regionOf), at depth 0, and
// defaultVPC for whether it is in the default VPC (defaultVPCOf).
type condPath struct {
	depth      int
	path       []string
	region     bool
	defaultVPC bool
}

// regionCond is the condition of the region of an instance, and
// defaultVPCCond of whether it is in the default VPC.
var regionCond, defaultVPCCond = condPath{region: true}, condPath{defaultVPC: true}

// condKind is how the two values of a condition of a join are compatible.
type condKind int

const (
	// sameNames: two maps, a null one empty, with the same keys. An alarm
	// watches the series of a metric with exactly the dimensions it names,
	// and a log metric filter publishes series with the dimensions its
	// metric_transformation names, whatever their values.
	sameNames condKind = iota
	// unitOf: the unit an alarm watches, any when null or "", and the unit a log
	// metric filter publishes, "None" when null, as the provider defaults it.
	unitOf
	// sameAccount: the account of a metric query, the provider's when null or "",
	// and the account of a log metric filter, the provider's, which the unit
	// does not know: one that is set may be another account.
	sameAccount
	// sameRegion: the regions of the two instances (regionOf), as an alarm
	// watches the metrics of its own region.
	sameRegion
	// inDefaultVPC: the instance of the to side is in the default VPC
	// (defaultVPCOf), whatever the from side's value.
	inDefaultVPC
)

// condState is whether the values of a condition are compatible.
type condState int

const (
	condYes condState = iota
	condNo
	condUnknown
)

// joins are the join keys of the payload. A rule reads them as links at
// path, as it reads the links of a reference.
//
// An alarm watches the metric a log metric filter publishes when it names its
// name and namespace, itself or in the metric of one of its metric queries:
// AWS matches the alarm to the metric by these values, which the
// configuration usually writes as literals.
//
// An instance launched outside a VPC, or in the default one, names its
// security groups by name, in security_groups, which AWS matches to the
// name of a group of the default VPC: a group of another VPC may have the
// name, and an instance names it by id alone. When the configuration omits them, the provider plans
// them unknown and reads back the names of the groups the instance is
// launched in, which vpc_security_group_ids or a network interface names,
// or the default group: they link no group the attribute does not.
// aws_launch_configuration takes the ids of its groups in security_groups,
// so it has no row.
//
// Each row spells the attributes it reads.
//
// The alarm watches the series of the metric whose dimensions are those it
// names, and of the unit it names, any when it names none: the filter
// publishes the series of the dimensions and the unit of its transformation.
// An alarm of another region watches no metric of the filter. A metric query
// of another account watches no metric of the filter, whose account is the
// provider's, and a metric query whose return_data is false
// watches nothing unless an expression of the alarm may read it.
//
//nolint:goconst
var joins = []join{
	{
		from: joinSide{typ: "aws_cloudwatch_metric_alarm", keys: [][]string{{"metric_name"}, {"namespace"}},
			conds: []condPath{{depth: 0, path: []string{"dimensions"}}, {depth: 0, path: []string{"unit"}}, {depth: 0, path: nil}, regionCond}},
		to:    filterMetric,
		path:  []string{"metric_name"},
		conds: []condKind{sameNames, unitOf, sameAccount, sameRegion},
	},
	{
		from: joinSide{typ: "aws_cloudwatch_metric_alarm", each: []string{"metric_query", "metric"},
			keys: [][]string{{"metric_name"}, {"namespace"}},
			conds: []condPath{{depth: 2, path: []string{"dimensions"}}, {depth: 2, path: []string{"unit"}},
				{depth: 1, path: []string{"account_id"}}, regionCond},
			counts: returned},
		to:    filterMetric,
		path:  []string{"metric_query"},
		conds: []condKind{sameNames, unitOf, sameAccount, sameRegion},
	},
	groupNames("aws_instance"),
	groupNames("aws_spot_instance_request"),
}

// groupNames is the join of the security groups of typ, by name, to a group
// of its region in the default VPC: a name is that of a group of the default
// VPC, which is regional.
func groupNames(typ string) join {
	return join{
		from: joinSide{typ: typ, each: []string{securityGroups}, keys: [][]string{{}}, provided: true,
			conds: []condPath{regionCond, {}}},
		to:    joinSide{typ: "aws_security_group", keys: [][]string{{nameAttr}}, conds: []condPath{regionCond, defaultVPCCond}},
		path:  []string{securityGroups},
		conds: []condKind{sameRegion, inDefaultVPC},
	}
}

const logMetricFilter = "aws_cloudwatch_log_metric_filter"

// securityGroups and nameAttr are attributes the joins match on.
const (
	securityGroups = "security_groups"
	nameAttr       = "name"
)

// filterMetric is the metric a log metric filter publishes, the to side of
// the joins of an alarm. The account of sameAccount is not an attribute of
// the filter: its path is never there, and the value is null.
var filterMetric = joinSide{typ: logMetricFilter, each: []string{"metric_transformation"}, keys: [][]string{{nameAttr}, {"namespace"}},
	conds: []condPath{{depth: 1, path: []string{"dimensions"}}, {depth: 1, path: []string{"unit"}}, {depth: 1, path: nil}, regionCond}}

// returned reports whether the metric query e, one of all, the metric
// queries of an alarm, is what the alarm watches, and whether it may not be:
// its return_data is not false, or an expression of another query reads its
// id. An expression reads a query by its id, or every query by METRICS(). A
// query whose return_data, id or an expression is unknown may be watched,
// and is vague.
func returned(all, e cty.Value) (counts, vague bool) {
	rd := attr(e, "return_data")
	switch {
	case !rd.IsKnown():
		return true, true
	case rd.IsNull() || !rd.Type().Equals(cty.Bool) || rd.True():
		return true, false
	}
	id := attr(e, "id")
	if !id.IsKnown() || !all.IsKnown() {
		return true, true
	}
	for it := all.ElementIterator(); it.Next(); {
		_, o := it.Element()
		x := attr(o, "expression")
		switch {
		case !x.IsKnown():
			vague = true
		case x.IsNull() || x.Type() != cty.String:
		case strings.Contains(x.AsString(), "METRICS") ||
			!id.IsNull() && id.Type() == cty.String && slices.Contains(identifier.FindAllString(x.AsString(), -1), id.AsString()):
			return true, false
		}
	}
	return vague, vague
}

// identifier is a word of a metric math expression.
var identifier = regexp.MustCompile(`[A-Za-z_][A-Za-z0-9_]*`)

// compatible is the state of the conditions of j between the tuples a, of the
// from side, and t, of the to side.
func (j *join) compatible(a, t tuple) condState {
	out := condYes
	for i, kind := range j.conds {
		switch condOf(kind, a.conds[i], t.conds[i]) {
		case condNo:
			return condNo
		case condUnknown:
			out = condUnknown
		}
	}
	return out
}

// condOf is the state of a condition of kind between a value of the from side
// and one of the to side. An unknown value is cty.DynamicVal.
func condOf(kind condKind, a, t cty.Value) condState {
	switch kind {
	case sameNames:
		return sameNamesOf(a, t)
	case unitOf:
		return unitsOf(a, t)
	case sameRegion:
		return sameRegionOf(a, t)
	case inDefaultVPC:
		if t.IsKnown() && t.True() {
			return condYes
		}
		return condUnknown
	}
	if unset(a) {
		return condYes
	}
	return condUnknown
}

// unset reports whether v is null or "", which the provider plans for an
// account_id or a unit of a metric query the configuration omits.
func unset(v cty.Value) bool {
	return v.IsKnown() && (v.IsNull() || v.Type() == cty.String && v.AsString() == "")
}

// sameNamesOf is the state of sameNames between a and t.
func sameNamesOf(a, t cty.Value) condState {
	an, ak := dimensionNames(a)
	tn, tk := dimensionNames(t)
	switch {
	case !ak || !tk:
		return condUnknown
	case slices.Equal(an, tn):
		return condYes
	}
	return condNo
}

// unitsOf is the state of unitOf between a and t.
func unitsOf(a, t cty.Value) condState {
	switch {
	case unset(a):
		return condYes
	case !a.IsKnown() || !t.IsKnown() || a.Type() != cty.String:
		return condUnknown
	}
	want := "None"
	if !t.IsNull() && t.Type() == cty.String {
		want = t.AsString()
	}
	if a.AsString() == want {
		return condYes
	}
	return condNo
}

// regionOf is the region of inst, which aws 6 lets a resource set and
// defaults to its provider's: "r:" and the region when it is known, "p:" and
// the provider configuration it is planned with when neither sets a region,
// which the environment then gives, the same to the instances of one
// configuration, and unknown otherwise. A plan has the region of the
// configuration in its own configuration (unit.Instance.PlanRegion), which
// is what an instance of aws 5, which has no region argument, is in.
func regionOf(inst *unit.Instance) cty.Value {
	v := attr(inst.Value, "region")
	if v.IsKnown() && !v.IsNull() && v.Type() == cty.String {
		return cty.StringVal("r:" + v.AsString())
	}
	if inst.ProviderConfig == cty.NilVal {
		// An instance of a plan, whose value has the region v, not a known
		// string: an omitted one is its provider configuration's.
		switch r := inst.PlanRegion; {
		case !v.IsKnown() || inst.PlanProvider == "" || r == cty.NilVal || !r.IsKnown():
			return cty.DynamicVal
		case r.IsNull():
			return cty.StringVal("p:plan " + inst.PlanProvider)
		default:
			return cty.StringVal("r:" + r.AsString())
		}
	}
	if _, written := inst.Origin.Ranges[unit.PathKey([]any{"region"})]; written || !inst.ProviderConfig.IsWhollyKnown() {
		return cty.DynamicVal
	}
	cfg := inst.ProviderConfig
	if r := attr(cfg, "region"); !r.IsNull() {
		if r.Type() != cty.String {
			return cty.DynamicVal
		}
		return cty.StringVal("r:" + r.AsString())
	}
	key, err := ctyjson.Marshal(cfg, cfg.Type())
	if err != nil {
		return cty.DynamicVal
	}
	return cty.StringVal("p:" + string(key))
}

// defaultVPCOf is true when inst, a security group, is in the default VPC of
// its region, and unknown otherwise: its vpc_id is omitted in its
// configuration, which the provider plans as the default VPC's, or certainly
// reads the id of the default VPC, an aws_default_vpc or an aws_vpc data
// source whose default is true. byAddr holds the instances of the unit.
func defaultVPCOf(inst *unit.Instance, byAddr map[string]*unit.Instance) cty.Value {
	for i := range inst.Edges {
		e := &inst.Edges[i]
		if !slices.Equal(e.Path, []string{vpcID}) {
			continue
		}
		if e.Certain && e.ToAttr == "id" && !e.To.Maybe() && isDefaultVPC(&e.To, byAddr) {
			return cty.True
		}
		return cty.DynamicVal
	}
	_, written := inst.Origin.Ranges[unit.PathKey([]any{vpcID})]
	// A plan's instance has no configuration to tell an omitted vpc_id.
	if written || inst.ProviderConfig == cty.NilVal || slices.ContainsFunc(inst.Open, func(p []string) bool {
		return len(p) == 0 || p[0] == vpcID
	}) {
		return cty.DynamicVal
	}
	return cty.True
}

// vpcID is the attribute of the VPC of a security group.
const vpcID = "vpc_id"

// isDefaultVPC reports whether addr is a default VPC: an aws_default_vpc, or
// an aws_vpc data source of byAddr whose default is true.
func isDefaultVPC(addr *unit.Addr, byAddr map[string]*unit.Instance) bool {
	switch {
	case addr.Mode == unit.Managed && addr.Type == "aws_default_vpc":
		return true
	case addr.Mode != unit.Data || addr.Type != "aws_vpc":
		return false
	}
	data := byAddr[addr.String()]
	if data == nil {
		return false
	}
	d := attr(data.Value, "default")
	return d.IsKnown() && !d.IsNull() && d.Type() == cty.Bool && d.True()
}

// sameRegionOf is the state of sameRegion between a and t.
func sameRegionOf(a, t cty.Value) condState {
	switch {
	case !a.IsKnown() || !t.IsKnown():
		return condUnknown
	case a.AsString() == t.AsString():
		return condYes
	case strings.HasPrefix(a.AsString(), "r:") && strings.HasPrefix(t.AsString(), "r:"):
		return condNo
	}
	return condUnknown
}

// dimensionNames returns the sorted keys of the map or object v, none when v is null,
// and whether they are known.
func dimensionNames(v cty.Value) ([]string, bool) {
	switch {
	case !v.IsKnown():
		return nil, false
	case v.IsNull():
		return nil, true
	case !v.Type().IsMapType() && !v.Type().IsObjectType():
		return nil, false
	}
	var out []string
	for it := v.ElementIterator(); it.Next(); {
		k, _ := it.Element()
		out = append(out, k.AsString())
	}
	slices.Sort(out)
	return out, true
}

// tuple is the values of the keys of one element of a side. A nil part is
// unknown. vague is true when the element stands for blocks that may not
// exist, so that it is never certain. conds are the values of the
// conditions of the join, cty.DynamicVal when unknown.
type tuple struct {
	parts []*string
	vague bool
	conds []cty.Value
}

func (t tuple) known() bool {
	return !t.vague && !slices.Contains(t.parts, nil)
}

// matches reports whether the known parts of t and o are equal.
func (t tuple) matches(o tuple) bool {
	for i, p := range t.parts {
		if q := o.parts[i]; p != nil && q != nil && *p != *q {
			return false
		}
	}
	return true
}

func (t tuple) key() string {
	var b strings.Builder
	for _, p := range t.parts {
		b.WriteString(*p)
		b.WriteByte(0)
	}
	return b.String()
}

// joined is what the joins add to one instance: its edges and open paths.
type joined struct {
	edges []unit.Edge
	open  [][]string
}

// joinedPath reports whether path, with no index, is a key a join reads of
// an instance of typ: the value refers by the join, which compares it with
// its conditions, and not as a literal name of the instances that have it.
// Other values under the join's path, such as the dimensions of a metric
// query, are literals as anywhere else.
func joinedPath(typ string, path []string) bool {
	for i := range joins {
		j := &joins[i]
		if j.from.typ != typ {
			continue
		}
		for _, key := range j.from.keys {
			if slices.Equal(path, append(append([]string{}, j.from.each...), key...)) {
				return true
			}
		}
	}
	return false
}

// joinLinks returns the edges and open paths the joins give the instances of
// u.
func joinLinks(u *unit.Unit, byAddr map[string]*unit.Instance) map[*unit.Instance]*joined {
	out := map[*unit.Instance]*joined{}
	for i := range joins {
		j := &joins[i]
		targets := j.targets(u, byAddr)
		for _, inst := range u.Instances {
			if inst.Addr.TypeKey() != j.from.typ {
				continue
			}
			for _, a := range j.from.tuples(inst, byAddr) {
				j.link(out, inst, a, targets)
			}
		}
	}
	return out
}

// target is a tuple of an instance of the to side of a join.
type target struct {
	inst *unit.Instance
	t    tuple
}

// joinTargets are the tuples of the instances of the to side of a join, those
// that are not known, and the instances of each known tuple by its key.
type joinTargets struct {
	all, unknown []target
	byKey        map[string][]target
}

func (j *join) targets(u *unit.Unit, byAddr map[string]*unit.Instance) joinTargets {
	ts := joinTargets{byKey: map[string][]target{}}
	for _, inst := range u.Instances {
		if inst.Addr.TypeKey() != j.to.typ {
			continue
		}
		for _, t := range j.to.tuples(inst, byAddr) {
			ts.all = append(ts.all, target{inst, t})
			if t.known() {
				ts.byKey[t.key()] = append(ts.byKey[t.key()], target{inst, t})
			} else {
				ts.unknown = append(ts.unknown, target{inst, t})
			}
		}
	}
	return ts
}

// others are the targets a meets other than by key: those whose tuple is
// not known, when a is known, which meets the known ones by key.
func (ts joinTargets) others(a tuple) []target {
	if a.known() {
		return ts.unknown
	}
	return ts.all
}

// link adds to out what the tuple a of inst, on the from side of j, gives it:
// a certain edge to each target whose tuple is known and equal and whose
// conditions hold, a candidate edge to each that may not exist with an equal
// one, and the open path when an unknown part or condition on either side
// may make a tuple match.
func (j *join) link(out map[*unit.Instance]*joined, inst *unit.Instance, a tuple, ts joinTargets) {
	path := j.path
	add := func() *joined {
		if out[inst] == nil {
			out[inst] = &joined{}
		}
		return out[inst]
	}
	opened := func() {
		if !slices.ContainsFunc(add().open, func(p []string) bool { return slices.Equal(p, path) }) {
			add().open = append(add().open, path)
		}
	}
	if a.known() {
		for _, to := range ts.byKey[a.key()] {
			switch j.compatible(a, to.t) {
			case condYes:
				add().edges = append(add().edges, unit.Edge{Path: path, To: to.inst.Addr, Certain: true})
			case condUnknown:
				opened()
			}
		}
	}
	for _, to := range ts.others(a) {
		switch c := j.compatible(a, to.t); {
		case a.known() && to.t.known() || !a.matches(to.t) || c == condNo:
		case slices.Contains(a.parts, nil) || slices.Contains(to.t.parts, nil) || c == condUnknown:
			opened()
		default:
			add().edges = append(add().edges, unit.Edge{Path: path, To: to.inst.Addr})
		}
	}
}

// tuples returns the tuples of inst on side s: one for each element of the
// blocks of each, or for the instance. An element with a missing or null key
// has none. byAddr holds the instances of the unit.
func (s *joinSide) tuples(inst *unit.Instance, byAddr map[string]*unit.Instance) []tuple {
	var out []tuple
	s.walk(inst, inst.Value, cty.Path{}, s.each, false, nil, &out)
	if slices.ContainsFunc(s.conds, func(c condPath) bool { return c.defaultVPC }) {
		vpc := defaultVPCOf(inst, byAddr)
		for i := range out {
			for k, c := range s.conds {
				if c.defaultVPC && out[i].conds[k].IsKnown() {
					out[i].conds[k] = vpc
				}
			}
		}
	}
	return out
}

// element is an element of the blocks a side walks, with its path.
type element struct {
	v    cty.Value
	path cty.Path
}

// walk appends to out the tuples of the elements of the blocks steps names
// under v, at path of inst, the elements above it being outer. A block that
// is unknown gives one unknown tuple, and the elements of a representative
// block are vague.
func (s *joinSide) walk(inst *unit.Instance, v cty.Value, path cty.Path, steps []string, vague bool, outer []element, out *[]tuple) {
	outer = append(slices.Clip(outer), element{v, path})
	if len(steps) == 0 {
		if t, ok := s.tuple(inst, v, path); ok {
			t.vague = vague
			t.conds = s.condValues(inst, outer)
			*out = append(*out, t)
		}
		return
	}
	v, path = attr(v, steps[0]), path.GetAttr(steps[0])
	vague = vague || slices.ContainsFunc(inst.Origin.Representatives, func(r unit.Representative) bool { return path.HasPrefix(r.Path) })
	switch {
	case !v.IsKnown() && s.provided && len(path) == 1 && !referred(inst, steps[0]):
		return
	case !v.IsKnown():
		*out = append(*out, tuple{parts: make([]*string, len(s.keys)), vague: vague, conds: unknownConds(len(s.conds))})
		return
	case v.IsNull() || !v.CanIterateElements():
		return
	}
	for it := v.ElementIterator(); it.Next(); {
		k, e := it.Element()
		if counts, maybe := s.counted(outer, v, e); counts {
			s.walk(inst, e, slices.Clone(path).Index(k), steps[1:], vague || maybe, outer, out)
		}
	}
}

// counted is counts of the element e of all, under outer, the elements of
// the instance down to all: an element of each[0] that counts gives tuples,
// vague ones when it may not count. Any other counts.
func (s *joinSide) counted(outer []element, all, e cty.Value) (counts, vague bool) {
	if len(outer) != 1 || s.counts == nil {
		return true, false
	}
	return s.counts(all, e)
}

// unknownConds is n unknown values of conditions.
func unknownConds(n int) []cty.Value {
	out := make([]cty.Value, n)
	for i := range out {
		out[i] = cty.DynamicVal
	}
	return out
}

// condValues reads the conditions of s in outer, the elements from the
// instance to the element of a tuple of inst. A sensitive value is unknown,
// and a missing one null. The default VPC condition is null, which tuples
// sets.
func (s *joinSide) condValues(inst *unit.Instance, outer []element) []cty.Value {
	out := make([]cty.Value, 0, len(s.conds))
	for _, c := range s.conds {
		switch {
		case c.region:
			out = append(out, regionOf(inst))
			continue
		case c.defaultVPC:
			out = append(out, cty.NullVal(cty.DynamicPseudoType))
			continue
		}
		e := outer[c.depth]
		v, p := e.v, slices.Clone(e.path)
		for _, name := range c.path {
			v, p = attr(v, name), p.GetAttr(name)
		}
		if c.path == nil {
			v = cty.NullVal(cty.DynamicPseudoType)
		}
		if slices.ContainsFunc(inst.Sensitive, p.HasPrefix) {
			v = cty.DynamicVal
		}
		out = append(out, v)
	}
	return out
}

// referred reports whether an edge or an open path of inst is at or under
// the attribute name, or above it: what the configuration writes there reads
// another value, which may be unknown.
func referred(inst *unit.Instance, name string) bool {
	at := func(p []string) bool { return len(p) == 0 || p[0] == name }
	return slices.ContainsFunc(inst.Edges, func(e unit.Edge) bool { return at(e.Path) }) || slices.ContainsFunc(inst.Open, at)
}

// tuple reads the keys of s in the element e at path of inst. A key whose
// value is unknown or sensitive is an unknown part; ok is false when a key is
// missing, null or not a string.
func (s *joinSide) tuple(inst *unit.Instance, e cty.Value, path cty.Path) (t tuple, ok bool) {
	for _, key := range s.keys {
		v, p := e, slices.Clone(path)
		for _, name := range key {
			v, p = attr(v, name), p.GetAttr(name)
		}
		switch {
		case !v.IsKnown() || slices.ContainsFunc(inst.Sensitive, p.HasPrefix):
			t.parts = append(t.parts, nil)
		case v.IsNull() || v.Type() != cty.String:
			return tuple{}, false
		default:
			s := v.AsString()
			t.parts = append(t.parts, &s)
		}
	}
	return t, true
}

// attr is the attribute name of v: unknown when v is, null when v is null or
// has no such attribute.
func attr(v cty.Value, name string) cty.Value {
	switch {
	case !v.IsKnown():
		return cty.DynamicVal
	case v.IsNull() || !v.Type().IsObjectType() || !v.Type().HasAttribute(name):
		return cty.NullVal(cty.DynamicPseudoType)
	}
	return v.GetAttr(name)
}
