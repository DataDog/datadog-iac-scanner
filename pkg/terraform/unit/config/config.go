/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

// Package config decodes a Terraform root module into a unit, with the values
// in the shape the plan decoder gives them: main's tfeval evaluates the module,
// and its decoder hook decodes each instance against the schema of its type,
// with hcldec and ext/dynblock, as Terraform does.
//
// What a plan would show that the configuration cannot is unknown: a Computed
// attribute the configuration leaves null, a write-only attribute, and a
// reference only known after apply. The provider facts of package facts set
// an omitted attribute to the value the provider plans for it, for the major
// version of the provider the root module selects; an omitted attribute with
// no fact is unknown, as the provider may plan a value for it, but in a type
// Terraform plans itself. path.root and path.module read in a body are
// Terraform's; a string tfeval built from its own absolute paths,
// through a local for example, is unknown.
//
// A type with no schema is a gap, and its instances keep the values tfeval
// gives them. A body hcldec rejects, or with an expression that does not
// evaluate, makes its type a gap: Terraform would not plan it. So does a block
// whose count or for_each Terraform refuses, or which a module call with such
// a count or for_each declares, and it has no instance: a count that is null,
// negative or not a whole number, a for_each of a tuple or derived from a
// sensitive value, or one that does not evaluate. A block whose count or
// for_each is unknown, or which a module call with an unknown one
// declares, is one representative instance, addressed x[*]: its values that
// read count.index or each are unknown, and the others hold in each instance
// Terraform would plan (Addr.Maybe). Every other block is every instance
// Terraform would plan, however many, within the unit's instance limit,
// resolver.DefaultMaxInstances, over the instances of resource, data and
// module blocks. A block or module call whose instances are more than the
// limit has left is one representative in the same way, never cut to a
// prefix of them, and its type is a gap, since the unit lacks addresses
// Terraform knows. A unit that has no room left even for that fails, before
// its instances are built, with a *resolver.BudgetExceededError. A dynamic block whose for_each is unknown is
// one representative block, as a block whose count is unknown.
// An address declared twice is the instance of its first declaration, and
// its type is a gap. A variable declared twice makes every type a gap. An
// override file changes a block as Terraform merges it, whether either file
// is HCL or JSON. The variables, outputs and module calls of the root and of
// each module a call of it calls are declarations, as a plan has them
// (unit.NewVariable): a root output has the value tfeval gives it.
//
// Origin records the range of each value the configuration writes, which
// Locate reads.
package config

import (
	"context"
	"fmt"
	"reflect"
	"slices"
	"sync"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"

	"github.com/DataDog/datadog-iac-scanner/pkg/logger"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/modules/resolver"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/tfeval"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/facts"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/schema"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/unit"
	"github.com/DataDog/datadog-iac-scanner/pkg/tfpath"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
)

// Decode evaluates the root module in dir, read through fsys, with the
// variables Terraform would load for it (terraform.tfvars and *.auto.tfvars)
// and, over them, vars: the scan's own inputs, as Terraform reads -var-file.
// A module call whose source is not local reads the directory modules
// resolves it to, when modules is not nil: a module the scan fetched.
// It fails when the module does not evaluate; a module call tfeval declines to
// evaluate, such as one in a cycle, and a module call with instances whose
// source resolves to no directory make every type of the unit a gap, and a
// file of the root or of a module it calls that does not parse the types its
// block headers declare (headerTypes).
//
// The facts of table give the value a provider plans for an attribute the
// configuration omits; with none, such an attribute is unknown.
//
// It returns as well the resource tfeval resolved for each instance a module
// call declares, whose CallChain is the calls from the root module down to it:
// main attributes a finding on such a resource to the root call.
func Decode(ctx context.Context, fsys vfs.FS, dir string, vars map[string]cty.Value, modules tfeval.RemoteResolver,
	table facts.Table) (*unit.Unit, map[*unit.Instance]*tfeval.ResolvedResource, error) {
	return decodeWithFacts(ctx, fsys, dir, vars, modules, table, resolver.DefaultMaxInstances)
}

// decodeWithFacts is Decode with the instance limit limit.
func decodeWithFacts(ctx context.Context, fsys vfs.FS, dir string, vars map[string]cty.Value, modules tfeval.RemoteResolver,
	table facts.Table, limit int) (*unit.Unit, map[*unit.Instance]*tfeval.ResolvedResource, error) {
	// tfeval binds path.root to dir, which the decoder finds in strings.
	dir = vfs.AbsOrClean(fsys, dir)
	// A fork of the shared parse of ctx when it has one for fsys, or a new
	// evaluator. Filesystems that cannot be compared are not the same.
	var e *tfeval.Evaluator
	shared := false
	p, ok := ctx.Value(parseKey{}).(*sharedParse)
	if ok && reflect.TypeOf(p.fsys) == reflect.TypeOf(fsys) &&
		reflect.TypeOf(fsys) != nil && reflect.TypeOf(fsys).Comparable() && p.fsys == fsys {
		e, shared = p.base.ForkRoot(), true
	} else {
		// A fork of its own, which reads the directories its evaluations
		// reach alone, not those the versions read.
		e = tfeval.NewWithFS(fsys).ForkRoot()
	}
	defer e.ReleaseCaches()
	if shared {
		// Once the root is decoded, after its evaluators release the parses
		// they used, those of the directories no other root reaches go.
		defer p.decoded(dir)
		defer e.Unpin()
	}
	// A fork, which the second evaluation runs on, inherits the limit.
	e.SetMaxInstances(limit)
	// The versions read the files through e's parse cache, which its
	// evaluations then read. The fork traces the syntax as they do
	// (tracer.SyntaxKey), so that it never traces again what another root
	// evaluates.
	parse := e.Fork()
	if shared {
		defer parse.Unpin()
	}
	parse.SetTracer(&tracer{})
	versions := facts.Select(facts.WithBodies(ctx, func(dir string) []*hclsyntax.Body {
		return parse.ParsedBodies(ctx, dir)
	}), fsys, dir)
	u, pending, calls, err := evaluate(ctx, e, fsys, dir, vars, modules, table, versions, nil)
	if err != nil {
		return nil, nil, err
	}
	var sentinels map[string]cty.Value
	if blocks, types := sentinelBlocks(pending); len(blocks) > 0 {
		// The fork reads the files the first evaluation parsed. Of the root's
		// resource and data blocks, it evaluates those of the types of the
		// blocks it decodes and what they read alone: certify reads nothing
		// else of it, and those blocks derive from what they read only. A
		// module call is evaluated whole.
		fork := e.Fork()
		if shared {
			defer fork.Unpin()
		}
		fork.SetRootResourceFilter(func(t string) bool { return types[t] })
		if _, traces, _, err := evaluate(ctx, fork, fsys, dir, vars, modules, table, versions, blocks); err == nil {
			// An instance of a type with no schema has no trace, and no edge
			// its sentinel could decide.
			sentinels = map[string]cty.Value{}
			for inst, d := range traces {
				sentinels[inst.Addr.String()] = d.traced
			}
		} else {
			// With no sentinels, an edge whose value is unknown is not certain.
			contextLogger := logger.FromContext(ctx)
			contextLogger.Debug().Err(err).Msgf("the second evaluation of %s failed: its edges of unknown values are not certain", dir)
		}
	}
	if shared {
		// Both evaluations of the root are done with its files.
		e.ForgetParsedRoot(dir)
	}
	certify(u, pending, sentinels)
	resolveLinks(u, pending, table)
	unit.AddLiterals(u, unit.IdentitiesOf(u))
	return u, calls, nil
}

// resolveLinks gives the value of each attribute the decoder left unknown for
// a row of table with a link condition (facts.Table.Linked), once the edges
// of u are certified: the attribute is omitted when its traced value, as
// hcldec decodes it before the facts, is null, and the target at a link path
// is linkTarget's. The payload and the merge of a plan with u read the
// result.
func resolveLinks(u *unit.Unit, pending map[*unit.Instance]*decoded, table facts.Table) {
	if len(table) == 0 {
		return
	}
	byAddr := make(map[string]*unit.Instance, len(u.Instances))
	for _, inst := range u.Instances {
		byAddr[inst.Addr.String()] = inst
	}
	for _, inst := range u.Instances {
		d, ok := pending[inst]
		if !ok || u.Gaps.ValuesIncomplete(inst.Addr.TypeKey()) {
			continue
		}
		omitted := func(path []string, _ cty.Value, _ func(cty.Value) (bool, bool)) bool {
			t := d.traced
			return t.Type().IsObjectType() && t.Type().HasAttribute(path[0]) && t.GetAttr(path[0]).IsNull()
		}
		target := func(path string) (string, cty.Value, bool) { return u.LinkTarget(byAddr, inst, path) }
		inst.Value = table.Linked(inst.Addr.TypeKey(), inst.Major, inst.Value, omitted, target)
	}
}

// parseKey is the key of the parse a context shares (WithParse).
type parseKey struct{}

// sharedParse is the evaluator whose parse cache the roots of a scan share,
// and the filesystem it reads.
type sharedParse struct {
	fsys vfs.FS
	base *tfeval.Evaluator
	// reach holds the module directories each root may reach, and left, under
	// mu, the number of roots not yet decoded that reach each.
	mu    sync.Mutex
	reach map[string][]string
	left  map[string]int
}

// decoded drops the parses of the module directories that no root left to
// decode reaches, once root is decoded.
func (p *sharedParse) decoded(root string) {
	p.mu.Lock()
	var done map[string]bool
	for _, dir := range p.reach[root] {
		p.left[dir]--
		if p.left[dir] == 0 {
			if done == nil {
				done = map[string]bool{}
			}
			done[dir] = true
		}
	}
	delete(p.reach, root)
	p.mu.Unlock()
	if done != nil {
		p.base.ForgetParsedDirs(done)
	}
}

// WithParse returns ctx with a parse cache that Decode shares between the
// root modules it decodes through fsys: the roots that call a module parse
// it once. The files must not change while ctx is in use.
func WithParse(ctx context.Context, fsys vfs.FS) context.Context {
	return WithParseReach(ctx, fsys, nil)
}

// WithParseReach is WithParse for roots that reach, each, the module
// directories of reach at most: the parse of a directory is dropped once
// every root that reaches it is decoded, and parsed again should another
// reach it.
func WithParseReach(ctx context.Context, fsys vfs.FS, reach map[string][]string) context.Context {
	left := map[string]int{}
	for _, dirs := range reach {
		for _, dir := range dirs {
			left[dir]++
		}
	}
	return context.WithValue(ctx, parseKey{}, &sharedParse{fsys: fsys, base: tfeval.NewWithFS(fsys), reach: reach, left: left})
}

// evaluate decodes the unit of dir with e, an evaluator of fsys, the facts
// of table for the provider versions of dir (facts.Select), and a tracer, and
// returns what the tracer found in each instance with a schema, and the
// resolved resource of each resource instance a module call declares.
// With sentinels, it is the second evaluation, which decodes the instances of
// the blocks sentinels holds alone (sentinelBlocks). The first evaluation has
// the declarations of the unit too. e keeps its parse cache alone, for a fork
// to read.
func evaluate(ctx context.Context, e *tfeval.Evaluator, fsys vfs.FS, dir string, vars map[string]cty.Value,
	modules tfeval.RemoteResolver, table facts.Table, versions facts.Versions, sentinels map[declaration]bool,
) (u *unit.Unit, traces map[*unit.Instance]*decoded, calls map[*unit.Instance]*tfeval.ResolvedResource, err error) {
	d := &decoder{fsys: fsys, fileBlocks: map[string][]*hcl.Block{}, sources: map[string][]byte{}}
	d.facts, d.versions = table, versions
	d.trace = &tracer{sentinels: sentinels != nil, addrs: map[string]unit.Addr{}, versions: versions}
	d.sentinels = sentinels
	e.SetResourceDecoder(d.decode)
	e.SetRemoteResolver(modules)
	e.SetExplicitRootVars(vars)
	e.SetTracer(d.trace)
	defer e.ReleaseEvalCache()
	resources, outputs, _, err := e.EvaluateModule(ctx, dir, e.LoadRootVarsWithContext(ctx, dir))
	if err != nil {
		return nil, nil, nil, fmt.Errorf("config: %w", err)
	}
	u = &unit.Unit{Gaps: moduleGaps(e)}
	unparsedAny := unparsedGaps(e, fsys, u)
	traces = map[*unit.Instance]*decoded{}
	calls = map[*unit.Instance]*tfeval.ResolvedResource{}
	seen := map[string]bool{}
	providers := &providerConfigs{blocks: map[[2]string][]*tfeval.ProviderConfig{}, values: map[[2]string]cty.Value{}}
	for _, p := range e.RootFileProviders() {
		k := [2]string{p.Name, p.Alias}
		providers.blocks[k] = append(providers.blocks[k], p)
	}
	for i := range resources {
		inst := instance(&resources[i], u)
		if inst == nil {
			continue
		}
		inst.ProviderConfig = providers.of(&resources[i])
		// Terraform refuses a module that declares an address twice: the first
		// declaration is kept, and its type is a gap.
		addr := inst.Addr.String()
		if seen[addr] {
			u.Gaps.Types[inst.Addr.TypeKey()] = true
			continue
		}
		seen[addr] = true
		u.Instances = append(u.Instances, inst)
		if len(resources[i].CallChain) > 0 {
			calls[inst] = &resources[i]
		}
		if d, ok := resources[i].Decoded.(decoded); ok {
			// Instances may share d, so an append to the paths of one never
			// writes into those of another.
			inst.Open = slices.Clip(d.open)
			traces[inst] = &d
		}
	}
	if u.Gaps.Settled != nil && !unparsedAny {
		// A module call that could not be expanded may declare instances of
		// any type, but writes none of the values of those the unit has: what
		// one reads of its outputs is unknown.
		for _, inst := range u.Instances {
			u.Gaps.Settled[inst.Addr.TypeKey()] = true
		}
	}
	if sentinels == nil {
		declarations(ctx, e, dir, outputs, u)
	}
	return u, traces, calls, nil
}

// unparsedGaps makes gaps of u the types the files tfeval could not parse may
// declare, read from their headers, and reports whether one may declare any.
func unparsedGaps(e *tfeval.Evaluator, fsys vfs.FS, u *unit.Unit) (anyType bool) {
	for _, f := range e.UnparsedFiles() {
		for _, t := range headerTypes(fsys, f) {
			u.Gaps.Types[t] = true
			anyType = anyType || t == "*"
		}
	}
	return anyType
}

// moduleGaps are the gaps of the modules e evaluated. A module call tfeval did
// not evaluate or could not fetch may declare any type. It may hold
// declarations too, but the declarations the unit has are written where they
// are, as the source and the inputs of a call by its caller, and read
// wholly, as are the values of the other instances it has (evaluate). Terraform refuses a module that declares a variable twice, so it
// plans none of the unit's types, and no value of them.
func moduleGaps(e *tfeval.Evaluator) unit.Gaps {
	g := unit.Gaps{Types: map[string]bool{}}
	if e.RedeclaresVariable() {
		g.Types["*"] = true
		return g
	}
	if len(e.NotEvaluatedDirs()) > 0 || e.UnresolvedCalls() > 0 {
		g.Types["*"] = true
		g.Settled = map[string]bool{}
		for _, t := range unit.DeclarationTypes {
			g.Settled[t] = true
		}
	}
	return g
}

// sentinelBlocks returns the blocks that declare an instance of pending with
// a leaf edge that may be certain by its sentinel: certify reads the second
// evaluation of those instances alone, and tfeval does not read what the
// decoder gives, so the second evaluation decodes no other. It returns the
// types of their instances too.
func sentinelBlocks(pending map[*unit.Instance]*decoded) (blocks map[declaration]bool, types map[string]bool) {
	for inst, d := range pending {
		if slices.ContainsFunc(d.edges, func(le leafEdge) bool { return le.bySentinel() }) {
			if blocks == nil {
				blocks, types = map[declaration]bool{}, map[string]bool{}
			}
			blocks[declarationAt(inst.Origin.Range.Filename, inst.Origin.Range.Start)] = true
			types[inst.Addr.Type] = true
		}
	}
	return blocks, types
}

// instance builds the instance of r, or returns nil when Terraform refuses the
// count or for_each of r or of a module call that declares it.
func instance(r *tfeval.ResolvedResource, u *unit.Unit) *unit.Instance {
	addr := address(r, r.CallChain)
	lookup := addr.TypeKey()
	overBudget, invalid := r.OverBudget, r.Invalid
	for i := range r.CallChain {
		call := &r.CallChain[i]
		overBudget, invalid = overBudget || call.OverBudget, invalid || call.Invalid
	}
	if overBudget || invalid {
		u.Gaps.Types[lookup] = true
	}
	if invalid {
		return nil
	}
	d, ok := r.Decoded.(decoded)
	if !ok {
		d.value = written(r.Attributes)
	}
	if !ok || d.rejected {
		u.Gaps.Types[lookup] = true
	}
	v, marks := d.value, []cty.PathValueMarks(nil)
	if !d.unmarked {
		v, marks = d.value.UnmarkDeepWithPaths()
	}
	origin := d.origin
	origin.Range = hcl.Range{
		Filename: r.DefinedIn,
		Start:    blockStart(r.DefinedIn, hcl.Pos{Line: r.DefLine, Column: r.DefColumn}, r.Body),
		End:      hcl.Pos{Line: r.DefEndLine, Column: r.DefEndColumn},
	}
	return &unit.Instance{
		Addr:         addr,
		Provider:     schema.ProviderAddress(lookup),
		Major:        d.major,
		Value:        v,
		Sensitive:    sensitivePaths(v, lookup, d.major, marks),
		Encoded:      d.encoded,
		Partial:      d.partial,
		Provisioners: d.provisioners,
		Origin:       origin,
	}
}

// address is the address of r, declared through the module calls calls.
func address(r *tfeval.ResolvedResource, calls []tfeval.CallSite) unit.Addr {
	addr := unit.Addr{Mode: unit.Managed, Type: r.Type, Name: tfeval.ResourceBaseName(r.Name), Key: key(r.InstanceKey)}
	if r.Data {
		addr.Mode = unit.Data
	}
	for i := range calls {
		addr.Module = append(addr.Module, unit.Step{Name: calls[i].ModuleName, Key: key(calls[i].InstanceKey)})
	}
	return addr
}

// key returns an instance key, nil for none. A key that is unknown or null,
// which Terraform would not plan, is unknown.
func key(k cty.Value) *cty.Value {
	if k == cty.NilVal {
		return nil
	}
	k, _ = k.UnmarkDeep()
	if !k.IsKnown() || k.IsNull() {
		k = cty.DynamicVal
	}
	return &k
}

// written is the value tfeval gives the instance of a type with no schema,
// without the meta-arguments.
func written(attrs map[string]cty.Value) cty.Value {
	out := make(map[string]cty.Value, len(attrs))
	for name, v := range attrs {
		if !metaNames[name] {
			out[name] = v
		}
	}
	return cty.ObjectVal(out)
}

// blockStart is where the block of body, declared in file with its type at
// typeStart, starts. Every block of a JSON file shares the range of its type's
// key, so a JSON block starts at the brace of its own object.
func blockStart(file string, typeStart hcl.Pos, body *hclsyntax.Body) hcl.Pos {
	if tfpath.IsJSONConfig(file) && body != nil && body.SrcRange.Start.Line > 0 {
		return body.SrcRange.Start
	}
	return typeStart
}

// metaSchema holds the meta-arguments of resource and data blocks, which are
// not part of their schema.
var metaSchema = &hcl.BodySchema{
	Attributes: []hcl.AttributeSchema{{Name: "count"}, {Name: "for_each"}, {Name: "provider"}, {Name: "depends_on"}},
	Blocks: []hcl.BlockHeaderSchema{
		{Type: "lifecycle"}, {Type: "connection"}, {Type: "provisioner", LabelNames: []string{"type"}},
	},
}

// metaNames are the names of metaSchema.
var metaNames = func() map[string]bool {
	names := map[string]bool{}
	for _, a := range metaSchema.Attributes {
		names[a.Name] = true
	}
	for _, b := range metaSchema.Blocks {
		names[b.Type] = true
	}
	return names
}()

// lookupOf is the name schema.LookupType reads the type of block under.
func lookupOf(block *hclsyntax.Block) string {
	if block.Type == "data" {
		return "data." + block.Labels[0]
	}
	return block.Labels[0]
}
