/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package plan

import (
	"slices"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	tfjson "github.com/hashicorp/terraform-json"
	"github.com/zclconf/go-cty/cty"

	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/schema"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/unit"
)

// addEdges gives the instances of u their edges from the configuration of p:
// the references of each expression, and the literals of every known string
// (unit.AddLiterals). An output of the root module, an instance
// of terraform.output, has the references of its expression at its value; an
// unknown one with no expression is open.
//
// A plan has evaluated each expression, so a known value is certain to the
// instance it references when that instance is the only one but the referrer
// with it in an identifying attribute: an aws_iam_role's id is its name.
// Every instance it references is a candidate. An unknown value is a candidate of each instance
// it references, and is open when it reads something the plan does not
// resolve to instances, such as a local value. It is also a candidate of what
// the attribute it reads is, and open where it is: the edges and open paths
// of the target at that attribute, or all of them for an attribute the target
// does not configure, which the provider may set from what it configures, as
// the output of terraform_data is its input, and open when it is Optional and
// Computed and does not identify the target, which the provider may fill
// from the account instead, as the vpc_id of a security group that writes
// none is the default VPC's. A variable of a module is
// resolved to the argument of its call, and a module output to its
// expression. A plan does not show the shape of an expression: a template
// that reads an id holds it without equaling it, so only equality certifies.
// Nor does it show the expressions of a dynamic block: an unknown value that
// no expression writes, in a block or an attribute of objects that a block
// can write, is open.
func addEdges(p *tfjson.Plan, u *unit.Unit) {
	ids := unit.IdentitiesOf(u)
	unit.AddLiterals(u, unit.NamesOf(u))
	if p.Config == nil || p.Config.RootModule == nil {
		return
	}
	r := &resolver{byBlock: map[string][]unit.Addr{}, instances: map[string]*unit.Instance{}, memo: map[string]*resolved{}}
	for _, inst := range u.Instances {
		k := blockKey(callNames(inst.Addr.Module), inst.Addr.Mode, inst.Addr.Type, inst.Addr.Name)
		r.byBlock[k] = append(r.byBlock[k], inst.Addr)
		r.instances[inst.Addr.String()] = inst
	}
	b := &builder{root: p.Config.RootModule, r: r, ids: ids, built: map[*unit.Instance]bool{},
		writes: map[*unit.Instance]map[string]bool{}}
	for _, inst := range u.Instances {
		b.build(inst)
	}
	for _, inst := range u.Instances {
		for i := range inst.Literals {
			l := &inst.Literals[i]
			l.Referring = slices.ContainsFunc(inst.Referring, func(r []string) bool { return under(l.Path, r) })
		}
	}
}

// builder gives the instances of a unit their edges, each after the
// instances it references, whose edges it reads.
type builder struct {
	root  *tfjson.ConfigModule
	r     *resolver
	ids   unit.Identities
	built map[*unit.Instance]bool
	// writes holds the attributes each built instance configures. An
	// unknown value that reads an instance gets the edges and open paths of
	// its expressions with references (unit.Instance.Referring). A literal
	// is a candidate of the ids it equals, not of what a value derived from
	// it is.
	// The open values of a block a plan has no expression for are not
	// passed on: a plan cannot tell a dynamic block from an omitted one, and
	// every omitted block would make each reference to an unknown id open.
	writes map[*unit.Instance]map[string]bool
}

func (b *builder) build(inst *unit.Instance) {
	if b.built[inst] {
		return
	}
	// Marked first: a reference cycle, which Terraform refuses, ends here.
	b.built[inst] = true
	s, exprs := b.expressions(inst)
	if exprs == nil {
		return
	}
	writes := map[string]bool{}
	for name := range exprs {
		writes[name] = true
	}
	b.writes[inst] = writes
	var written [][]string
	walkExpressions(exprs, nil, func(path []string, refs []string) {
		written = append(written, path)
		if len(refs) == 0 {
			return
		}
		inst.Referring = append(inst.Referring, path)
		targets, open := b.r.resolve(s, refs)
		first := len(inst.Edges)
		if edgesAt(inst, path, targets, open, b.ids, b.r.instances) {
			b.inherit(inst, path, inst.Edges[first:])
		}
	})
	openDynamic(inst, written)
}

// outputAttr is the attribute that holds the value of an output in its
// document.
const outputAttr = "value"

// expressions returns the scope inst is read in and the expressions of its
// block, nil when the configuration has none. The expression of an output of
// the root module writes its value; the other declarations have none.
func (b *builder) expressions(inst *unit.Instance) (s *scope, exprs map[string]*tfjson.Expression) {
	if inst.Addr.Declaration() {
		if inst.Addr.Mode != unit.Output || len(inst.Addr.Module) > 0 {
			return nil, nil
		}
		out := b.root.Outputs[inst.Addr.Name]
		if out == nil || out.Expression == nil {
			return nil, nil
		}
		return &scope{module: b.root}, map[string]*tfjson.Expression{outputAttr: out.Expression}
	}
	s, cfg := scopeOf(b.root, &inst.Addr)
	if cfg == nil {
		return nil, nil
	}
	return s, cfg.Expressions
}

// inherit makes each edge of inst at path, whose value is unknown, an edge
// via its target (unit.Edge.Via) at the attribute it reads, and opens path
// where that attribute of a target may be open. Its edges, from edges, are
// those edgesAt gave the targets.
func (b *builder) inherit(inst *unit.Instance, path []string, edges []unit.Edge) {
	open := false
	for i := range edges {
		e := &edges[i]
		from := b.r.instances[e.To.String()]
		if from == nil {
			continue
		}
		b.build(from)
		at := b.readAt(from, e.ToAttr)
		e.Via, e.Through = true, at
		open = open || b.fromAccount(from, e.ToAttr)
		referring := func(p []string) bool {
			return slices.ContainsFunc(from.Referring, func(r []string) bool { return under(p, r) })
		}
		// An attribute that identifies from is from's whatever it reads.
		open = open || !schema.Identifies(from.Addr.TypeKey(), from.Major, e.ToAttr) && slices.ContainsFunc(from.Open, func(o []string) bool {
			n := min(len(o), len(at))
			return slices.Equal(o[:n], at[:n]) && referring(o)
		})
	}
	if open {
		inst.Open = append(inst.Open, path)
	}
}

// fromAccount reports whether attr is an attribute from does not configure
// that its provider may fill from the account, not from what from configures.
func (b *builder) fromAccount(from *unit.Instance, attr string) bool {
	return attr != "" && !b.writes[from][attr] && schema.FromAccount(from.Addr.TypeKey(), from.Major, attr)
}

// readAt is the path of the edges and open paths of from a value read from
// its attribute attr gets: attr when from configures it, else nil, all of
// them.
func (b *builder) readAt(from *unit.Instance, attr string) []string {
	if attr == "" || !b.writes[from][attr] {
		return nil
	}
	return []string{attr}
}

// openDynamic makes open each unknown value of inst that no expression of
// written writes, under a block or an attribute of objects.
func openDynamic(inst *unit.Instance, written [][]string) {
	res, ok := schema.LookupType(inst.Addr.TypeKey(), inst.Major)
	if !ok || !inst.Value.Type().IsObjectType() {
		return
	}
	opened := map[string]bool{}
	_ = cty.Walk(inst.Value, func(p cty.Path, v cty.Value) (bool, error) {
		if v.IsKnown() || len(p) == 0 {
			return true, nil
		}
		path := unit.AttrNames(p)
		if !blockWritten(res.Block, path[0]) || slices.ContainsFunc(written, func(w []string) bool { return under(path, w) }) {
			return false, nil
		}
		inst.OpenOnce(opened, path)
		return false, nil
	})
}

// blockWritten reports whether a block can write the attribute name of b: a
// block, or an attribute of a list or set of objects that the configuration
// may set.
func blockWritten(b *schema.Block, name string) bool {
	if b.Blocks[name] != nil {
		return true
	}
	a := b.Attributes[name]
	if a == nil || a.Computed && !a.Optional && !a.Required {
		return false
	}
	t := a.ImpliedType()
	return (t.IsListType() || t.IsSetType()) && t.ElementType().IsObjectType()
}

// under reports whether path is at or under prefix.
func under(path, prefix []string) bool {
	return len(path) >= len(prefix) && slices.Equal(path[:len(prefix)], prefix)
}

// edgesAt adds to inst the edges of the expression at path, which references
// targets, and anything else when open is true. It reports whether the value
// at path is unknown.
func edgesAt(
	inst *unit.Instance, path []string, targets []unit.Target, open bool, ids unit.Identities, instances map[string]*unit.Instance,
) bool {
	values := valuesAt(inst.Value, path)
	known := len(values) > 0
	for _, v := range values {
		known = known && v.IsWhollyKnown()
	}
	if !known {
		for _, t := range targets {
			inst.Edges = append(inst.Edges, unit.Edge{Path: path, To: t.Addr, ToAttr: t.Attr})
		}
		if open || len(targets) == 0 {
			inst.Open = append(inst.Open, path)
		}
		return true
	}
	certain := certainEdges(inst, path, values, targets, ids)
	// A known value that equals no identifying attribute of what it
	// references, such as the cluster_identifier of an aws_redshift_cluster,
	// may still be the referenced value: each target stays a candidate,
	// unless the attribute it reads is unknown in the plan. A value read
	// from an unknown one is unknown, so the known value comes from another
	// part of the expression, the other branch of a conditional.
	for _, t := range targets {
		if !certain[t.Addr.String()] && !unknownAttr(instances[t.Addr.String()], t.Attr) {
			inst.Edges = append(inst.Edges, unit.Edge{Path: path, To: t.Addr, ToAttr: t.Attr})
		}
	}
	return false
}

// certainEdges adds to inst a certain edge at path to each target whose
// identifying attribute a string of values equals, and returns their
// addresses.
func certainEdges(inst *unit.Instance, path []string, values []cty.Value, targets []unit.Target, ids unit.Identities) map[string]bool {
	referenced := map[string]bool{}
	for _, t := range targets {
		referenced[t.Addr.String()] = true
	}
	self := inst.Addr.String()
	certain := map[string]bool{}
	for _, v := range values {
		_ = cty.Walk(v, func(_ cty.Path, s cty.Value) (bool, error) {
			if s.Type() != cty.String || s.IsNull() {
				return true, nil
			}
			if t, ok := onlyOther(ids[s.AsString()], self); ok && referenced[t.Addr.String()] {
				inst.Edges = append(inst.Edges, unit.Edge{Path: path, To: t.Addr, ToAttr: t.Attr, Certain: true})
				certain[t.Addr.String()] = true
			}
			return true, nil
		})
	}
	return certain
}

// unknownAttr reports whether the attribute attr of inst is unknown as a
// whole in its planned value.
func unknownAttr(inst *unit.Instance, attr string) bool {
	if inst == nil || attr == "" {
		return false
	}
	v, _ := inst.Value.UnmarkDeep()
	if !v.IsKnown() {
		return true
	}
	if v.IsNull() || !v.Type().IsObjectType() || !v.Type().HasAttribute(attr) {
		return false
	}
	return !v.GetAttr(attr).IsKnown()
}

// attrID is the attribute every instance has.
const attrID = "id"

// onlyOther returns the target of found on the one instance other than self
// that found holds, and whether there is one: by id when it is one of its
// attributes, else by the first attribute by name.
func onlyOther(found []unit.Target, self string) (unit.Target, bool) {
	var out unit.Target
	for _, t := range found {
		switch addr := t.Addr.String(); {
		case addr == self:
		case out.Attr == "":
			out = t
		case out.Addr.String() != addr:
			return unit.Target{}, false
		case t.Attr == attrID || out.Attr != attrID && t.Attr < out.Attr:
			out = t
		}
	}
	return out, out.Attr != ""
}

// walkExpressions calls f with the path and references of each expression of
// exprs that is not a block, under path, in nested blocks too.
func walkExpressions(exprs map[string]*tfjson.Expression, path []string, f func(path, refs []string)) {
	for name, e := range exprs {
		if e == nil || e.ExpressionData == nil {
			continue
		}
		at := append(append([]string{}, path...), name)
		for _, block := range e.NestedBlocks {
			walkExpressions(block, at, f)
		}
		if e.NestedBlocks == nil {
			f(at, e.References)
		}
	}
}

// valuesAt returns the values at the attribute names path of v, through the
// elements of each list, set or map on the way.
func valuesAt(v cty.Value, path []string) []cty.Value {
	if len(path) == 0 {
		return []cty.Value{v}
	}
	switch t := v.Type(); {
	case !v.IsKnown():
		return []cty.Value{v}
	case v.IsNull():
		return nil
	case t.IsObjectType():
		if !t.HasAttribute(path[0]) {
			return nil
		}
		return valuesAt(v.GetAttr(path[0]), path[1:])
	case v.CanIterateElements():
		var out []cty.Value
		for it := v.ElementIterator(); it.Next(); {
			_, e := it.Element()
			out = append(out, valuesAt(e, path)...)
		}
		return out
	}
	return nil
}

// resolver finds the instances a reference names, in the module it is read
// in.
type resolver struct {
	// byBlock holds the instances of each block, by the names of the module
	// calls on their path and their address in the module.
	byBlock map[string][]unit.Addr
	// instances holds each instance by its address.
	instances map[string]*unit.Instance
	// memo holds what each variable of a module instance and each output of
	// one resolves to (resolveOnce).
	memo map[string]*resolved
}

// resolved is what a variable or an output resolves to, once done.
type resolved struct {
	targets    []unit.Target
	open, done bool
}

// resolveOnce is resolve of refs in s, once for key, the variable or output
// they are the expression of: a reference that leads back to key while it
// resolves is a cycle, which Terraform refuses, and open.
func (r *resolver) resolveOnce(key string, s *scope, refs []string) ([]unit.Target, bool) {
	if m, ok := r.memo[key]; ok {
		if !m.done {
			return nil, true
		}
		return m.targets, m.open
	}
	m := &resolved{}
	r.memo[key] = m
	m.targets, m.open = r.resolve(s, refs)
	m.done = true
	return m.targets, m.open
}

// scope is a module instance a reference is read in: its configuration, the
// module calls to it and, for a module call, the scope that calls it.
type scope struct {
	module *tfjson.ConfigModule
	steps  []unit.Step
	call   *tfjson.ModuleCall
	parent *scope
}

// scopeOf returns the scope of the module addr is in and the configuration of
// its block, nil when the configuration has none.
func scopeOf(root *tfjson.ConfigModule, addr *unit.Addr) (*scope, *tfjson.ConfigResource) {
	s := &scope{module: root}
	for i, step := range addr.Module {
		call := s.module.ModuleCalls[step.Name]
		if call == nil || call.Module == nil {
			return nil, nil
		}
		s = &scope{module: call.Module, steps: addr.Module[:i+1], call: call, parent: s}
	}
	// The address of a block in its module, which some plans of the rule
	// fixtures keep beside a name that is not its label.
	local := unit.Addr{Mode: addr.Mode, Type: addr.Type, Name: addr.Name}
	for _, res := range s.module.Resources {
		if res.Address == local.String() {
			return s, res
		}
	}
	return nil, nil
}

// resolve returns the instances refs name in s, with the attribute each
// reads, "" for the whole instance, and whether one of refs names something
// else.
func (r *resolver) resolve(s *scope, refs []string) (targets []unit.Target, open bool) {
	seen := map[string]bool{}
	add := func(found []unit.Target) {
		for _, t := range found {
			if k := t.Addr.String() + "\x00" + t.Attr; !seen[k] {
				seen[k] = true
				targets = append(targets, t)
			}
		}
	}
	for _, ref := range longest(refs) {
		tr, diags := hclsyntax.ParseTraversalAbs([]byte(ref), "", hcl.InitialPos)
		if diags.HasErrors() || len(tr) < 2 {
			open = true
			continue
		}
		found, isOpen := r.reference(s, tr)
		add(found)
		open = open || isOpen
	}
	return targets, open
}

// The root names of references.
const (
	rootData   = "data"
	rootModule = "module"
	rootVar    = "var"
)

// reference returns the instances tr names in s, and whether it names
// something else.
func (r *resolver) reference(s *scope, tr hcl.Traversal) ([]unit.Target, bool) {
	switch root := tr.RootName(); {
	case root == rootVar && s.parent != nil:
		// The variable of the module s calls resolves to its argument, read
		// in the calling scope; with none, to its default, a constant.
		name := attrName(tr[1])
		e := s.call.Expressions[name]
		if e == nil || e.ExpressionData == nil {
			return nil, false
		}
		return r.resolveOnce("var "+(&unit.Addr{Module: s.steps}).ModulePath()+" "+name, s.parent, e.References)
	case root == rootModule:
		return r.output(s, tr)
	case root == rootData:
		return r.block(s, unit.Data, tr[1:])
	case strings.Contains(root, "_") && !reserved[root]:
		return r.block(s, unit.Managed, tr)
	case root == "count" || root == "path" || root == "terraform" || root == rootVar:
		// A number, a path, or a variable of the root module, whose value the
		// plan knows: none names an instance.
		return nil, false
	}
	return nil, true
}

// longest returns refs without the references another one of refs extends:
// Terraform lists aws_s3_bucket.b beside aws_s3_bucket.b.id.
func longest(refs []string) []string {
	var out []string
	for _, ref := range refs {
		extended := false
		for _, other := range refs {
			if len(other) > len(ref) && strings.HasPrefix(other, ref) && (other[len(ref)] == '.' || other[len(ref)] == '[') {
				extended = true
				break
			}
		}
		if !extended {
			out = append(out, ref)
		}
	}
	return out
}

// reserved are the root names of references that are not resource types.
var reserved = map[string]bool{"each": true, "self": true}

// block returns the instances of the block tr names in s, with the attribute
// tr reads: type, name, an optional key and an optional attribute.
func (r *resolver) block(s *scope, mode unit.Mode, tr hcl.Traversal) ([]unit.Target, bool) {
	if len(tr) < 2 {
		return nil, true
	}
	typ, name := attrName(tr[0]), attrName(tr[1])
	key, rest := splitKey(tr[2:])
	attr := ""
	if len(rest) > 0 {
		attr = attrName(rest[0])
	}
	var out []unit.Target
	for _, a := range r.byBlock[blockKey(callNames(s.steps), mode, typ, name)] {
		if sameSteps(a.Module, s.steps) && (key == nil || a.Key != nil && a.Key.IsKnown() && a.Key.RawEquals(*key)) {
			out = append(out, unit.Target{Addr: a, Attr: attr})
		}
	}
	return out, false
}

// output resolves module.<call>.<output> to the expression of the output, in
// each instance of the call the reference may read.
func (r *resolver) output(s *scope, tr hcl.Traversal) ([]unit.Target, bool) {
	name := attrName(tr[1])
	call := s.module.ModuleCalls[name]
	if call == nil || call.Module == nil {
		return nil, true
	}
	key, rest := splitKey(tr[2:])
	if len(rest) == 0 {
		// The whole module object: every output.
		return nil, true
	}
	out := call.Module.Outputs[attrName(rest[0])]
	if out == nil || out.Expression == nil || out.Expression.ExpressionData == nil {
		return nil, true
	}
	steps := append(append([]unit.Step{}, s.steps...), unit.Step{Name: name, Key: key})
	child := &scope{module: call.Module, steps: steps, call: call, parent: s}
	return r.resolveOnce("output "+(&unit.Addr{Module: steps}).ModulePath()+" "+attrName(rest[0]), child, out.Expression.References)
}

// splitKey splits the instance key off the front of tr, nil when tr does not
// start with one.
func splitKey(tr hcl.Traversal) (*cty.Value, hcl.Traversal) {
	if len(tr) > 0 {
		if idx, ok := tr[0].(hcl.TraverseIndex); ok {
			return &idx.Key, tr[1:]
		}
	}
	return nil, tr
}

func attrName(t hcl.Traverser) string {
	switch t := t.(type) {
	case hcl.TraverseAttr:
		return t.Name
	case hcl.TraverseRoot:
		return t.Name
	}
	return ""
}

func callNames(steps []unit.Step) []string {
	names := make([]string, len(steps))
	for i, s := range steps {
		names[i] = s.Name
	}
	return names
}

func blockKey(calls []string, mode unit.Mode, typ, name string) string {
	return strings.Join(calls, ".") + "\x00" + string(mode) + "\x00" + typ + "\x00" + name
}

// sameSteps reports whether the module calls of an instance are steps, a
// step with no key standing for any key of its call.
func sameSteps(got, steps []unit.Step) bool {
	if len(got) != len(steps) {
		return false
	}
	for i := range got {
		k := steps[i].Key
		if got[i].Name != steps[i].Name || k != nil && (got[i].Key == nil || !got[i].Key.RawEquals(*k)) {
			return false
		}
	}
	return true
}
