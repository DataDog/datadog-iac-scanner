/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package tfeval

import (
	"context"
	"slices"

	"github.com/DataDog/datadog-iac-scanner/pkg/ctyutil"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
)

// moduleCall is a module block whose source resolved to a directory.
type moduleCall struct {
	block                  *hclsyntax.Block
	label, source, version string
	dir, packageRoot       string
}

func (e *Evaluator) resolveModuleCall(
	ctx context.Context, fsys vfs.FS, mb *hclsyntax.Block, evalCtx *hcl.EvalContext, callerDir, packageRoot string,
) (moduleCall, bool) {
	label := blockLabel(mb)
	if label == "" {
		return moduleCall{}, false
	}
	source := ctyutil.StringFromAttribute(mb.Body.Attributes["source"], evalCtx)
	if source == "" {
		return moduleCall{}, false
	}
	version := ctyutil.StringFromAttribute(mb.Body.Attributes["version"], evalCtx)
	dir, childPackageRoot, ok := e.resolveModuleDir(
		ctx, fsys, callerDir, packageRoot, source, version, mb.TypeRange.Filename, label,
	)
	if !ok {
		return moduleCall{}, false
	}
	return moduleCall{
		block: mb, label: label, source: source, version: version, dir: dir, packageRoot: childPackageRoot,
	}, true
}

func (c *moduleCall) site(scope *ModuleScope) CallSite {
	return CallSite{
		ModuleName:      c.label,
		Source:          c.source,
		Version:         c.version,
		CalledFrom:      c.block.TypeRange.Filename,
		CalledLine:      c.block.TypeRange.Start.Line,
		CalledEndLine:   c.block.Range().End.Line,
		CalledColumn:    c.block.TypeRange.Start.Column,
		CalledEndColumn: c.block.Range().End.Column,
		Body:            c.block.Body,
		Caller:          scope,
	}
}

// moduleExpansion is how a module call's count or for_each expanded.
type moduleExpansion int

const (
	expansionNone moduleExpansion = iota
	expansionCount
	expansionForEach
	// expansionUnknown is a count or for_each that could not be resolved; the
	// call is evaluated once with an unknown count.index or each.
	expansionUnknown
)

// moduleInstance is one instance of a module call: the key Terraform addresses
// it by and the context its arguments are evaluated in.
type moduleInstance struct {
	key        cty.Value
	unknownKey bool
	// invalid means Terraform refuses the call's count or for_each.
	invalid bool
	// overBudget means the call's instances are past the instance limit.
	overBudget bool
	ctx        *hcl.EvalContext
}

func (i moduleInstance) address(parent, label string) string {
	seg := "module." + label
	if i.key != cty.NilVal {
		if formatted, ok := ctyutil.FormatIndexKey(i.key); ok {
			seg += formatted
		}
	}
	return joinAddr(parent, seg)
}

// moduleExpansionPlan is the result of expanding a module call's count or
// for_each. Its instances are built one at a time, when evaluated: a call to a
// module that cannot be evaluated is skipped before its count is.
type moduleExpansionPlan struct {
	mode moduleExpansion
	base *hcl.EvalContext
	plan *Plan
	n    int
	// overBudget means the call's instances are past the instance limit, so
	// it is expanded as if its count or for_each were unknown.
	overBudget bool
}

// Len is the number of instances of the call.
func (p moduleExpansionPlan) Len() int {
	return p.n
}

// At is the i-th instance of the call.
func (p moduleExpansionPlan) At(i int) moduleInstance {
	switch p.mode {
	case expansionNone:
		return moduleInstance{ctx: p.base}
	case expansionUnknown:
		return moduleInstance{
			unknownKey: true, invalid: p.plan.Invalid, overBudget: p.overBudget, ctx: instanceContext(p.base, p.plan, Item{}),
		}
	}
	item := p.plan.At(i)
	return moduleInstance{key: item.Key, ctx: instanceContext(p.base, p.plan, item)}
}

// moduleInstances expands a module call's count or for_each under evalCtx.
// A canceled ctx stops count and for_each planning before instances are built.
func moduleInstances(ctx context.Context, mb *hclsyntax.Block, evalCtx *hcl.EvalContext) moduleExpansionPlan {
	count, forEach := Attributes(mb.Body)
	plan := Resolve(ctx, count, forEach, evalCtx)
	return modulePlan(ctx, &plan, evalCtx)
}

// modulePlan adds caller contexts and the module-specific unresolved fallback.
// Expansion decisions and iteration bindings come from the shared resolver.
func modulePlan(ctx context.Context, plan *Plan, evalCtx *hcl.EvalContext) moduleExpansionPlan {
	if plan.Kind == "" {
		return moduleExpansionPlan{mode: expansionNone, base: evalCtx, n: 1}
	}
	if plan.Unresolved {
		return moduleExpansionPlan{mode: expansionUnknown, base: evalCtx, plan: plan, n: 1}
	}
	mode := expansionForEach
	if plan.Kind == KindCount {
		mode = expansionCount
	}
	n := 0
	if ctx.Err() == nil {
		n = plan.Len()
	}
	return moduleExpansionPlan{mode: mode, base: evalCtx, plan: plan, n: n}
}

// refused is p, or an unknown expansion of its call marked invalid when an
// evaluator with a decoder reads its count as Terraform does, which refuses a
// negative count. Legacy scans, which set no decoder, give such a call no
// instance.
func (e *Evaluator) refused(p moduleExpansionPlan) moduleExpansionPlan {
	if e.decoder == nil || p.mode != expansionCount || !p.plan.negative {
		return p
	}
	invalid := *p.plan
	invalid.Unresolved, invalid.Invalid = true, true
	return moduleExpansionPlan{mode: expansionUnknown, base: p.base, plan: &invalid, n: 1}
}

// expandCall resolves the module call mb and plans its instances, and reports
// whether they are evaluated: not when the call does not resolve, which an
// evaluator with a decoder counts when the call has instances, nor when
// the evaluation is past the instance limit. A call whose instances are more
// than the limit has left is one instance with an unknown key, marked
// OverBudget (see SetMaxInstances).
func (e *Evaluator) expandCall(
	ctx context.Context, fsys vfs.FS, mb *hclsyntax.Block, evalCtx *hcl.EvalContext, callerDir, packageRoot string,
) (moduleCall, moduleExpansionPlan, bool) {
	call, ok := e.resolveModuleCall(ctx, fsys, mb, evalCtx, callerDir, packageRoot)
	if !ok {
		if p := moduleInstances(ctx, mb, evalCtx); p.mode == expansionUnknown || p.Len() > 0 {
			e.countUnresolved(ctx, nil)
		}
		return call, moduleExpansionPlan{}, false
	}
	plan := e.refused(moduleInstances(ctx, mb, evalCtx))
	switch e.admit(plan.Len()) {
	case admitNone:
		return call, plan, false
	case admitOne:
		unresolved := *plan.plan
		unresolved.Unresolved = true
		plan = moduleExpansionPlan{mode: expansionUnknown, base: plan.base, plan: &unresolved, n: 1, overBudget: true}
	}
	return call, plan, true
}

func instanceContext(ctx *hcl.EvalContext, plan *Plan, item Item) *hcl.EvalContext {
	name, value := plan.Variable(item)
	child := ctx.NewChild()
	child.Variables = map[string]cty.Value{name: value}
	return child
}

func isForEachCollection(v cty.Value) bool { return ForEachCollection(v) }

// maxOutputShape bounds the collection an expansion that did not run to
// completion is materialized as: beyond it, the whole value is unknown instead
// of a shape with unknown tails too large to be worth building.
const maxOutputShape = 512

// moduleOutputsValue is what module.<label> evaluates to in the caller: the
// outputs object of a single call, a tuple of them for count and an object of
// them keyed like for_each. outs holds every instance that was evaluated,
// cty.NilVal for one that failed. Instances after a failed one were never
// evaluated — what stopped one stops every instance of the call — so they are
// unknown, keeping the full shape while it fits within maxOutputShape and
// making the whole value unknown beyond it.
func moduleOutputsValue(plan moduleExpansionPlan, outs []cty.Value) (cty.Value, bool) {
	switch plan.mode {
	case expansionUnknown:
		return cty.DynamicVal, true
	case expansionCount:
		if len(outs) < plan.Len() && plan.Len() > maxOutputShape {
			return cty.DynamicVal, true
		}
		n := plan.Len()
		if len(outs) == plan.Len() {
			n = len(outs)
		}
		elems := make([]cty.Value, n)
		for i := range elems {
			if i < len(outs) {
				elems[i] = orUnknown(outs[i])
			} else {
				elems[i] = cty.DynamicVal
			}
		}
		return cty.TupleVal(elems), true
	case expansionForEach:
		if len(outs) < plan.Len() && plan.Len() > maxOutputShape {
			return cty.DynamicVal, true
		}
		byKey := make(map[string]cty.Value, plan.Len())
		for i := range plan.Len() {
			key, _ := ctyutil.ConcreteString(plan.plan.At(i).Key)
			if i < len(outs) {
				byKey[key] = orUnknown(outs[i])
			} else {
				byKey[key] = cty.DynamicVal
			}
		}
		return objectOrEmpty(byKey), true
	}
	if len(outs) == 1 && outs[0] != cty.NilVal {
		return outs[0], true
	}
	return cty.NilVal, false
}

func orUnknown(v cty.Value) cty.Value {
	if v == cty.NilVal {
		return cty.DynamicVal
	}
	return v
}

// siblingReads is what a module call reads that the calls evaluated before
// it can change: module outputs by call name, and locals by name.
type siblingReads struct {
	modules []string
	locals  []string
	// wholeModule is a read of module.* other than by a static call name.
	wholeModule bool
	// opaque is a read whose value cannot be narrowed to named outputs and
	// locals: module.* or local.* as a whole, or data.*.
	opaque bool
}

func callSiblingReads(moduleBlocks []*hclsyntax.Block) []siblingReads {
	out := make([]siblingReads, len(moduleBlocks))
	for i, mb := range moduleBlocks {
		out[i].addBody(mb.Body)
	}
	return out
}

func (r *siblingReads) addBody(body *hclsyntax.Body) {
	for _, attr := range body.Attributes {
		for _, traversal := range attr.Expr.Variables() {
			r.add(traversal)
		}
	}
	for _, block := range body.Blocks {
		r.addBody(block.Body)
	}
}

func (r *siblingReads) add(traversal hcl.Traversal) {
	switch traversal.RootName() {
	case blockTypeModule:
		if name, ok := staticAttributeName(traversal); ok {
			r.modules = append(r.modules, name)
			return
		}
		r.wholeModule, r.opaque = true, true
	case "local":
		if name, ok := terraform.LocalTraversalName(traversal); ok {
			r.locals = append(r.locals, name)
			return
		}
		r.opaque = true
	case blockTypeData:
		r.opaque = true
	}
}

// staticAttributeName is the attribute a traversal's first step names, as
// LocalTraversalName reads it for local.
func staticAttributeName(traversal hcl.Traversal) (string, bool) {
	if len(traversal) < 2 {
		return "", false
	}
	switch step := traversal[1].(type) {
	case hcl.TraverseAttr:
		return step.Name, true
	case hcl.TraverseIndex:
		if step.Key.IsKnown() && !step.Key.IsNull() && step.Key.Type() == cty.String {
			return step.Key.AsString(), true
		}
	}
	return "", false
}

// namedObject is the object of the values the names select, leaving out the
// names values has none for, as the whole object would have them missing.
func namedObject(values map[string]cty.Value, names []string) cty.Value {
	attrs := make(map[string]cty.Value, len(names))
	for _, name := range names {
		if v, ok := values[name]; ok {
			attrs[name] = v
		}
	}
	return cty.ObjectVal(attrs)
}

// siblingOutputs gives each module call of a module the module.* and local.*
// values it would see if the outputs of every call evaluated before it were
// published, without publishing them after every call. Publishing rebuilds
// the whole module.* object and re-resolves every local reading it, so doing
// it after each of S calls reading an earlier call made the calls cost S^2.
// A call reading only named outputs and locals gets a context holding just
// those, computed the way publishing would compute them; any other read
// publishes first. The caller publishes the complete outputs once all calls
// are evaluated. It is only used when the data blocks do not read module
// outputs, so publishing never refreshes data and data.* stays as it is.
type siblingOutputs struct {
	e       *Evaluator
	ctx     context.Context
	evalCtx *hcl.EvalContext
	scope   *ModuleScope
	data    *moduleData
	outputs map[string]cty.Value
	// stale is set when outputs changed since evalCtx last published them.
	stale bool
}

func (s *siblingOutputs) set(label string, value cty.Value) {
	s.outputs[label] = value
	s.stale = true
}

func (s *siblingOutputs) publish() *hcl.EvalContext {
	if s.stale {
		s.e.installModuleOutputs(s.ctx, s.evalCtx, s.scope, s.data, s.outputs)
		s.stale = false
	}
	return s.evalCtx
}

// contextFor returns the context to evaluate a call reading r in.
func (s *siblingOutputs) contextFor(r *siblingReads) *hcl.EvalContext {
	if !s.stale {
		return s.evalCtx
	}
	if r.opaque || s.scope == nil || s.scope.localCache == nil {
		return s.publish()
	}
	following, ok := s.followingLocals(r.locals)
	if !ok {
		return s.publish()
	}
	if len(r.modules) == 0 && len(following) == 0 {
		// Nothing the call reads changes when the outputs are published.
		return s.evalCtx
	}
	modules := make(map[string]cty.Value, len(r.modules))
	s.addOutputs(modules, r.modules)
	members, values, ok := s.localsFollowing(following, modules)
	if !ok {
		return s.publish()
	}
	child := s.evalCtx.NewChild()
	child.Variables = map[string]cty.Value{blockTypeModule: cty.ObjectVal(modules)}
	if len(r.locals) == 0 {
		return child
	}
	child.Variables["local"] = s.localsObject(r.locals, members, values, child)
	return child
}

// followingLocals returns the named locals following module outputs. It fails
// for a local it does not know or one reading data, which publishing would
// re-resolve against data.*.
func (s *siblingOutputs) followingLocals(names []string) ([]int, bool) {
	g := s.scope.localGraph
	var following []int
	for _, name := range names {
		v, ok := g.index[name]
		if !ok || g.deps[v].data {
			return nil, false
		}
		if g.deps[v].modules {
			following = append(following, v)
		}
	}
	return following, true
}

// localsObject is the object of the named locals as publishing would leave
// them: it re-resolves the locals following module outputs, members here,
// into values, which keeps the others they read at their last value.
func (s *siblingOutputs) localsObject(
	names []string, members []int, values map[string]cty.Value, ctx *hcl.EvalContext,
) cty.Value {
	if len(members) == 0 {
		values = s.scope.localCache
	} else {
		s.e.resolveLocals(s.scope.localGraph, ctx, values, members)
		for _, name := range names {
			if _, ok := values[name]; !ok {
				values[name] = s.scope.localCache[name]
			}
		}
	}
	return namedObject(values, names)
}

// addOutputs adds the outputs of the named calls to modules, leaving out the
// calls with none, as the whole module.* object would have them missing.
func (s *siblingOutputs) addOutputs(modules map[string]cty.Value, names []string) {
	for _, name := range names {
		if v, ok := s.outputs[name]; ok {
			modules[name] = v
		}
	}
}

// localsFollowing returns the locals following module outputs that the named
// ones read, themselves included, in dependency order, and the values of the
// other locals they read. It adds the module outputs they read to modules,
// and fails when one reads something it cannot narrow.
func (s *siblingOutputs) localsFollowing(
	following []int, modules map[string]cty.Value,
) (members []int, values map[string]cty.Value, ok bool) {
	g := s.scope.localGraph
	values = map[string]cty.Value{}
	seen := make(map[int]bool, len(following))
	queue := append([]int(nil), following...)
	for len(queue) > 0 {
		v := queue[len(queue)-1]
		queue = queue[:len(queue)-1]
		if seen[v] {
			continue
		}
		seen[v] = true
		members = append(members, v)
		r := &g.siblings[v]
		if r.opaque {
			return nil, nil, false
		}
		s.addOutputs(modules, r.modules)
		for _, l := range r.locals {
			w, known := g.index[l]
			switch {
			case !known || g.deps[w].data:
				return nil, nil, false
			case g.deps[w].modules:
				queue = append(queue, w)
			default:
				values[l] = s.scope.localCache[l]
			}
		}
	}
	slices.SortFunc(members, func(a, b int) int { return g.rank[a] - g.rank[b] })
	return members, values, true
}

// moduleCallResources emits the completed declaration-order prefix immediately.
// Only calls evaluated ahead of that prefix retain child-result slices.
type moduleCallResources[T any] struct {
	resources []T
	pending   []moduleCallResult[T]
	next      int
}

type moduleCallResult[T any] struct {
	instances [][]T
	complete  bool
}

func newModuleCallResources[T any](order []int) moduleCallResources[T] {
	for i, index := range order {
		if i != index {
			return moduleCallResources[T]{pending: make([]moduleCallResult[T], len(order))}
		}
	}
	return moduleCallResources[T]{}
}

func (r *moduleCallResources[T]) add(call int, resources []T) {
	if r.pending == nil || call == r.next {
		r.resources = append(r.resources, resources...)
	} else if len(resources) > 0 {
		r.pending[call].instances = append(r.pending[call].instances, resources)
	}
}

func (r *moduleCallResources[T]) finish(call int) {
	if r.pending == nil {
		return
	}
	r.pending[call].complete = true
	for r.next < len(r.pending) && r.pending[r.next].complete {
		for _, resources := range r.pending[r.next].instances {
			r.resources = append(r.resources, resources...)
		}
		// Drop both the instance headers and their resource backing arrays.
		r.pending[r.next] = moduleCallResult[T]{}
		r.next++
	}
}

func (r *moduleCallResources[T]) values() []T {
	return r.resources
}
