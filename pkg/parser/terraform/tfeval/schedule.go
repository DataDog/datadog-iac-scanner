/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package tfeval

import (
	"context"
	"maps"
	"path/filepath"
	"slices"

	"github.com/DataDog/datadog-iac-scanner/pkg/logger"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform"
	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
)

const scheduledResource = "resource"

// blockGraph is shared by every evaluation of a parsed directory. Resources
// and data sources are units; local references contribute the dependencies
// of the local expressions. Each unit runs after the values it reads are final.
// Results remain in declaration order, independently of evaluation order.
type blockGraph struct {
	blocks          []*hclsyntax.Block
	resources, data int
	edges, locals   [][]int
	components      [][]int
	cyclic          []bool
	providerDeps    []int
	outputDeps      []int
	moduleDeps      []int
}

func newBlockGraph(dp *dirParse) *blockGraph {
	g := &blockGraph{resources: len(dp.resources), data: len(dp.locals.dataBlocks)}
	g.blocks = append(g.blocks, dp.resources...)
	g.blocks = append(g.blocks, dp.locals.dataBlocks...)
	byName := map[string][]int{}
	byRoot := map[string][]int{}
	for i, b := range g.blocks {
		root, name := b.Type, blockLabel(b)
		if b.Type == scheduledResource {
			root = b.Labels[0]
			name = b.Labels[1]
		}
		if b.Type == blockTypeData {
			name = b.Labels[0] + "." + b.Labels[1]
		}
		byName[root+"."+name] = append(byName[root+"."+name], i)
		byRoot[root] = append(byRoot[root], i)
	}
	localReads := &localUnitReads{graph: dp.locals, byName: byName, byRoot: byRoot, memo: map[int][]int{}}
	g.edges = make([][]int, len(g.blocks))
	g.locals = make([][]int, len(g.blocks))
	for i, b := range g.blocks {
		reads := dependencyReads{
			byName: byName, byRoot: byRoot, graph: dp.locals, units: localReads,
			trackLocals: true,
		}
		for _, t := range terraform.BodyTraversals(b.Body) {
			reads.add(t)
		}
		if len(reads.deps) > 0 {
			edges := make([]int, 0, len(reads.deps))
			for v := range reads.deps {
				edges = append(edges, v)
			}
			slices.Sort(edges)
			g.edges[i] = edges
		}
		if len(reads.locals) > 0 {
			locals := make([]int, 0, len(reads.locals))
			for v := range reads.locals {
				locals = append(locals, v)
			}
			slices.SortFunc(locals, func(a, b int) int { return dp.locals.rank[a] - dp.locals.rank[b] })
			g.locals[i] = locals
		}
	}
	g.components = stronglyConnected(g.edges)
	for _, c := range g.components {
		g.cyclic = append(g.cyclic, len(c) > 1 || slices.Contains(g.edges[c[0]], c[0]))
	}
	g.providerDeps = collectBlockBodyDeps(allWrittenAndMergedProviders(dp), byName, byRoot, dp.locals, localReads)
	g.outputDeps = collectOutputExprDeps(dp.outputs, byName, byRoot, dp.locals, localReads)
	g.moduleDeps = collectBlockBodyDeps(dp.modules, byName, byRoot, dp.locals, localReads)
	return g
}

func allWrittenAndMergedProviders(dp *dirParse) []*hclsyntax.Block {
	out := slices.Clone(dp.providers)
	for _, body := range dp.bodies {
		for _, block := range body.Blocks {
			if block.Type == KindProvider && len(block.Labels) >= 1 {
				out = append(out, block)
			}
		}
	}
	return out
}

func collectBlockBodyDeps(
	blocks []*hclsyntax.Block,
	byName, byRoot map[string][]int,
	locals *localGraph,
	units *localUnitReads,
) []int {
	if len(blocks) == 0 {
		return nil
	}
	reads := dependencyReads{byName: byName, byRoot: byRoot, graph: locals, units: units}
	for _, b := range blocks {
		for _, t := range terraform.BodyTraversals(b.Body) {
			reads.add(t)
		}
	}
	return sortedMapKeys(reads.deps)
}

func collectOutputExprDeps(
	outputs map[string]hclsyntax.Expression,
	byName, byRoot map[string][]int,
	locals *localGraph,
	units *localUnitReads,
) []int {
	if len(outputs) == 0 {
		return nil
	}
	reads := dependencyReads{byName: byName, byRoot: byRoot, graph: locals, units: units}
	for _, expr := range outputs {
		for _, t := range expr.Variables() {
			reads.add(t)
		}
	}
	return sortedMapKeys(reads.deps)
}

func sortedMapKeys(m map[int]bool) []int {
	if len(m) == 0 {
		return nil
	}
	out := make([]int, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// dependencyReads expands local aliases while classifying declared addresses.
type dependencyReads struct {
	byName, byRoot map[string][]int
	graph          *localGraph
	deps, locals   map[int]bool
	trackLocals    bool
	units          *localUnitReads
}

// Local closures are memoized as unit dependencies, not copied as lists of
// every intermediate alias into each consumer's scope.
type localUnitReads struct {
	graph          *localGraph
	byName, byRoot map[string][]int
	memo           map[int][]int
}

func (l *localUnitReads) of(v int) []int {
	if units, done := l.memo[v]; done {
		return units
	}
	if l.graph.cyclic[v] {
		return nil
	}
	l.memo[v] = nil // Break broad namespace reads that include this local itself.
	r := dependencyReads{byName: l.byName, byRoot: l.byRoot, graph: l.graph, units: l, deps: map[int]bool{}}
	for _, t := range l.graph.exprs[v].Variables() {
		r.add(t)
	}
	units := make([]int, 0, len(r.deps))
	for unit := range r.deps {
		units = append(units, unit)
	}
	slices.Sort(units)
	l.memo[v] = units
	return units
}
func (r *dependencyReads) local(v int) {
	if r.trackLocals {
		if r.locals == nil {
			r.locals = make(map[int]bool)
		}
		r.locals[v] = true
	}
	for _, unit := range r.units.of(v) {
		if r.deps == nil {
			r.deps = make(map[int]bool)
		}
		r.deps[unit] = true
	}
}
func (r *dependencyReads) add(t hcl.Traversal) {
	if len(t) == 0 {
		return
	}
	root := t.RootName()
	name, named := staticAttributeName(t)
	if root == rootLocal {
		if named {
			if v, ok := r.graph.index[name]; ok {
				r.local(v)
			}
		} else {
			for v := range r.graph.names {
				r.local(v)
			}
		}
		return
	}
	if root == blockTypeData && named {
		if len(t) > 2 {
			if n, ok := staticAttributeName(hcl.Traversal{hcl.TraverseRoot{}, t[2]}); ok {
				name += "." + n
			} else {
				named = false
			}
		} else {
			named = false
		}
	}
	units := r.byRoot[root]
	if named {
		units = r.byName[root+"."+name]
	}
	for _, v := range units {
		if r.deps == nil {
			r.deps = make(map[int]bool)
		}
		r.deps[v] = true
	}
}

// resourceSchedule evaluates the resources and data blocks of one module after
// the existing module-call orchestration has published its outputs. Module
// inputs/outputs require a finer dependency graph and are not scheduled here.
// Each completed block's cty reference value and each final local are built
// once; consumers receive only their directly required names.
type resourceSchedule struct {
	e                  *Evaluator
	ctx                context.Context
	graph              *blockGraph
	scope              *ModuleScope
	base               *hcl.EvalContext
	globals            map[string]cty.Value
	staticCtx          *hcl.EvalContext
	staticLocalCount   int
	data               *moduleData
	addr               string
	chain              *callChain
	resources, exposed [][]ResolvedResource
	references         map[int]cty.Value
	cyclic             []bool
	localValues        map[string]cty.Value
}

func (e *Evaluator) scheduleResources(
	ctx context.Context, blocks []*hclsyntax.Block, scope *ModuleScope, evalCtx *hcl.EvalContext,
	data *moduleData, addr string, chain *callChain, hasOutputs, allowFilter bool,
) []ResolvedResource {
	g := scope.static.resources
	s := &resourceSchedule{
		e: e, ctx: ctx, graph: g, scope: scope, base: evalCtx, data: data, addr: addr, chain: chain,
		resources: make([][]ResolvedResource, len(g.blocks)), exposed: make([][]ResolvedResource, len(g.blocks)),
		references: map[int]cty.Value{}, cyclic: make([]bool, len(g.blocks)), localValues: map[string]cty.Value{},
		globals: maps.Clone(evalCtx.Variables),
	}
	// The pre-module phase may have provisional managed values. Never let those
	// leak into a unit whose dependencies have not run in this schedule.
	for _, b := range blocks {
		delete(s.globals, b.Labels[0])
	}
	delete(s.globals, blockTypeData)
	delete(s.globals, rootLocal)
	for name, v := range scope.localCache {
		local := scope.localGraph.index[name]
		deps := scope.localGraph.deps[local]
		if !deps.resources && !deps.data {
			s.localValues[name] = v
		}
	}
	staticVars := maps.Clone(s.globals)
	staticVars[blockTypeData] = cty.EmptyObjectVal
	staticVars[rootLocal] = objectOrEmpty(s.localValues)
	s.staticCtx = &hcl.EvalContext{Variables: staticVars, Functions: evalCtx.Functions}
	s.staticLocalCount = len(s.localValues)

	var needed []bool
	if allowFilter {
		needed = neededScheduleUnits(g, scope.fileInputs, e.rootResourceFilter)
	}
	for i, c := range g.components {
		if ctx.Err() != nil {
			break
		}
		if len(needed) > 0 && !needed[c[0]] {
			continue
		}
		if g.cyclic[i] {
			s.cycle(c)
			continue
		}
		s.evaluate(c[0])
	}
	if ctx.Err() == nil {
		s.finish(hasOutputs, allowFilter, needed)
	}
	var resources []ResolvedResource
	for i := range g.resources {
		resources = append(resources, s.resources[i]...)
	}
	return resources
}

func blockReadsData(b *hclsyntax.Block) bool {
	if b == nil || b.Body == nil {
		return false
	}
	for _, trav := range terraform.BodyTraversals(b.Body) {
		if len(trav) >= 2 && trav.RootName() == blockTypeData {
			return true
		}
	}
	return false
}

func neededScheduleUnits(g *blockGraph, inputs *fileInputs, filter func(string) bool) []bool {
	needed := make([]bool, len(g.blocks))
	queue := make([]int, 0, len(g.blocks))
	mark := func(u int) {
		if !needed[u] {
			needed[u] = true
			queue = append(queue, u)
		}
	}
	for i, b := range g.blocks {
		if filter(b.Labels[0]) || inputs.forBody(b.Body) != nil || blockReadsData(b) {
			mark(i)
		}
	}
	for _, u := range g.providerDeps {
		mark(u)
	}
	for _, u := range g.outputDeps {
		mark(u)
	}
	for _, u := range g.moduleDeps {
		mark(u)
	}
	compOf := make([]int, len(g.blocks))
	for ci, comp := range g.components {
		for _, u := range comp {
			compOf[u] = ci
		}
	}
	for len(queue) > 0 {
		u := queue[len(queue)-1]
		queue = queue[:len(queue)-1]
		for _, dep := range g.edges[u] {
			mark(dep)
		}
		if comp := g.components[compOf[u]]; len(comp) > 1 {
			for _, member := range comp {
				mark(member)
			}
		}
	}
	return needed
}

func (s *resourceSchedule) reference(unit int) cty.Value {
	if v, ok := s.references[unit]; ok {
		return v
	}
	if s.cyclic[unit] {
		return cty.DynamicVal
	}
	b := s.graph.blocks[unit]
	instances := s.exposed[unit]
	if len(instances) == 0 {
		if _, count := b.Body.Attributes[metaArgCount]; count {
			return cty.EmptyTupleVal
		}
		if _, each := b.Body.Attributes[metaArgForEach]; each {
			return cty.EmptyObjectVal
		}
		return cty.NilVal
	}
	for i := range instances {
		r := &instances[i]
		if r.InstanceKey != cty.NilVal && !r.InstanceKey.IsKnown() {
			return cty.DynamicVal
		}
	}
	ctx := &hcl.EvalContext{Variables: map[string]cty.Value{}}
	var referenced map[string][]string
	if b.Type == scheduledResource {
		referenced = s.scope.static.resourceAttrs
	}
	injectResourceRefs(ctx, instances, referenced)
	// Reference injection groups expanded instance names under their base name.
	// A malformed declaration may itself use instance-like labels, so its
	// declared name is not guaranteed to exist in that namespace.
	v := cty.DynamicVal
	if refs, ok := ctx.Variables[b.Labels[0]]; ok && refs.IsKnown() && !refs.IsNull() &&
		refs.Type().IsObjectType() && refs.Type().HasAttribute(b.Labels[1]) {
		v = refs.GetAttr(b.Labels[1])
	}
	s.references[unit] = v
	return v
}

func (s *resourceSchedule) canUseStaticContext(units, locals []int) bool {
	if len(units) != 0 || s.staticCtx == nil || len(s.localValues) != s.staticLocalCount {
		return false
	}
	for _, v := range locals {
		if _, ok := s.localValues[s.scope.localGraph.names[v]]; !ok {
			return false
		}
	}
	return true
}

func (s *resourceSchedule) populateContextUnits(ctx *hcl.EvalContext, units []int) {
	if len(units) == 0 {
		ctx.Variables[blockTypeData] = cty.EmptyObjectVal
		return
	}
	var resources, data map[string]map[string]cty.Value
	for _, unit := range units {
		b := s.graph.blocks[unit]
		value := s.reference(unit)
		if value == cty.NilVal {
			continue
		}
		typ, name := b.Labels[0], b.Labels[1]
		target := &resources
		if b.Type == blockTypeData {
			target = &data
		}
		if *target == nil {
			*target = map[string]map[string]cty.Value{}
		}
		if (*target)[typ] == nil {
			(*target)[typ] = map[string]cty.Value{}
		}
		if _, exists := (*target)[typ][name]; !exists {
			(*target)[typ][name] = value
		}
	}
	for typ, values := range resources {
		ctx.Variables[typ] = objectOrEmpty(values)
	}
	if len(data) == 0 {
		ctx.Variables[blockTypeData] = cty.EmptyObjectVal
		return
	}
	dtypes := make(map[string]cty.Value, len(data))
	for typ, values := range data {
		dtypes[typ] = objectOrEmpty(values)
	}
	ctx.Variables[blockTypeData] = objectOrEmpty(dtypes)
}

func (s *resourceSchedule) context(units, locals []int) *hcl.EvalContext {
	if s.canUseStaticContext(units, locals) {
		return s.staticCtx
	}
	ctx := &hcl.EvalContext{Variables: maps.Clone(s.globals), Functions: s.base.Functions}
	s.populateContextUnits(ctx, units)
	if len(locals) == 0 {
		ctx.Variables[rootLocal] = cty.EmptyObjectVal
		return ctx
	}
	values := make(map[string]cty.Value, len(locals))
	for _, v := range locals {
		s.local(v, ctx)
		values[s.scope.localGraph.names[v]] = s.localValues[s.scope.localGraph.names[v]]
	}
	ctx.Variables[rootLocal] = objectOrEmpty(values)
	return ctx
}

func (s *resourceSchedule) local(v int, ctx *hcl.EvalContext) {
	g := s.scope.localGraph
	name := g.names[v]
	if _, done := s.localValues[name]; done {
		return
	}
	if g.cyclic[v] {
		s.localValues[name] = cty.DynamicVal
		return
	}
	for _, read := range g.reads[v] {
		s.local(read, ctx)
	}
	s.e.resolveLocals(g, ctx, s.localValues, []int{v})
}

func (s *resourceSchedule) evaluate(unit int) {
	b := s.graph.blocks[unit]
	overrides := s.scope.fileInputs.forBody(b.Body)
	dependencies := s.graph.edges[unit]
	if overrides != nil {
		// A file selection can re-evaluate a local data source and needs the
		// already scheduled dependencies that originally produced that value.
		dependencies = dependencyClosure(s.graph.edges, dependencies)
	}
	ctx := s.context(dependencies, s.graph.locals[unit])
	if b.Type == scheduledResource {
		s.resources[unit] = s.e.expandBlock(s.ctx, b, ctx, s.addr, s.chain, false, overrides)
		s.exposed[unit] = s.resources[unit]
		return
	}
	cached := s.data.evaluateBlock(s.ctx, b, ctx)
	s.resources[unit], s.exposed[unit] = cached.instances, cached.exposed
}

func dependencyClosure(edges [][]int, dependencies []int) []int {
	seen := make(map[int]bool)
	pending := slices.Clone(dependencies)
	var result []int
	for len(pending) != 0 {
		unit := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		if !seen[unit] {
			seen[unit] = true
			result = append(result, unit)
			pending = append(pending, edges[unit]...)
		}
	}
	slices.Sort(result)
	return result
}

func (s *resourceSchedule) cycle(component []int) {
	dir := filepath.Dir(s.graph.blocks[component[0]].TypeRange.Filename)
	if _, seen := s.e.cycleWarned.LoadOrStore(dir, true); !seen {
		names := make([]string, 0, len(component))
		for _, v := range component {
			b := s.graph.blocks[v]
			names = append(names, b.Type+"."+b.Labels[0]+"."+b.Labels[1])
		}
		log := logger.FromContext(s.ctx)
		log.Warn().Strs("blocks", names).Msgf("tfeval: resource/data reference cycle at %s; the blocks are read as unknown", dir)
	}
	for _, unit := range component {
		s.cyclic[unit] = true
		b := s.graph.blocks[unit]
		copyBlock, copyBody := *b, *b.Body
		copyBody.Attributes = maps.Clone(b.Body.Attributes)
		for name, a := range copyBody.Attributes {
			copyAttr := *a
			copyAttr.Expr = &hclsyntax.LiteralValueExpr{Val: cty.DynamicVal, SrcRange: a.Expr.Range()}
			copyBody.Attributes[name] = &copyAttr
		}
		copyBlock.Body = &copyBody
		rs := s.e.expandBlock(s.ctx, &copyBlock, s.base, s.addr, s.chain, b.Type == blockTypeData, nil)
		for i := range rs {
			rs[i].Body = b.Body
			for name := range rs[i].Attributes {
				rs[i].Attributes[name] = cty.DynamicVal
			}
		}
		s.resources[unit], s.exposed[unit] = rs, rs
	}
}

func (s *resourceSchedule) finish(hasOutputs, allowFilter bool, needed []bool) {
	needManagedRefs := !allowFilter || hasOutputs || s.graph.data > 0 ||
		len(s.graph.providerDeps) > 0 || len(s.graph.moduleDeps) > 0
	if !needManagedRefs {
		for _, v := range s.scope.localGraph.order {
			if _, done := s.localValues[s.scope.localGraph.names[v]]; !done && s.scope.localGraph.deps[v].resources {
				needManagedRefs = true
				break
			}
		}
	}
	var units []int
	if needManagedRefs {
		units = make([]int, 0, len(s.graph.blocks))
		for i := range s.graph.blocks {
			if len(needed) == 0 || needed[i] {
				units = append(units, i)
			}
		}
	}
	ctx := s.context(units, s.scope.localGraph.order)
	s.base.Variables = ctx.Variables
	s.scope.localCache = s.localValues
	if s.data != nil {
		s.data.instances = nil
		for i := s.graph.resources; i < s.graph.resources+s.graph.data; i++ {
			s.data.instances = append(s.data.instances, s.resources[i]...)
		}
	}
}
