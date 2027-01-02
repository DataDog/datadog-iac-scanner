/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

// Package schemapath validates a results rule statically: the schema paths it
// reads, its payload reads outside data.datadog.scoped, and forms that
// conclude from unknown values. See docs/scoped-contract.md#validation.
//
// Paths are followed statically: an array of names and indexes, a variable
// bound by := to a path, array.concat of paths, and a ground constant of the
// module or of the shared library (data.datadog.policy), of which an object
// indexed by a resource's type is each of its values, for the type its key
// names, as each element of one is in some x in d[r.type]. A type or a step
// may be a variable that takes the strings of such a constant or of a literal
// collection: the path is read for each of them. A
// function of the module or of the shared library is checked at each call,
// with its parameters bound to what the caller passes. A read whose resource
// or path the checker cannot follow is a problem: the check fails closed. So
// is a resource, or a value of attrs that holds attributes, passed to a
// builtin, iterated by key or walked from the resource, which may read any of
// its attributes. A read of computed must name a key the scanner derives for
// the type (project.ComputedKeys).
package schemapath

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/zclconf/go-cty/cty"

	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/facts"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/project"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/schema"
)

// Problem is a path that the schema of its resource type does not have, or a
// read whose resource or path the checker cannot follow.
type Problem struct {
	Location *ast.Location
	// Type is the resource type the path is read from, "?" when Unresolved.
	Type string
	// Path is the path as the rule writes it, with * for an iterated step, or
	// the term the checker cannot follow when Unresolved.
	Path string
	// Reason says which step the schema does not have, or what to write
	// instead when Unresolved.
	Reason string
	// Unresolved is set for a read whose resource or path the checker cannot
	// follow.
	Unresolved bool
	// Code is the code of a problem of the forms check or of the payload
	// check (forms.go), "" for a path.
	Code string
	// Major is the provider major a facts problem needs a row of, 0 for the
	// others.
	Major int
}

func (p Problem) String() string {
	if p.Code != "" {
		return fmt.Sprintf("%s: %s", p.Path, p.Reason)
	}
	if p.Unresolved {
		return fmt.Sprintf("the gate cannot follow %s: %s", p.Path, p.Reason)
	}
	return fmt.Sprintf("%s has no %s: %s", p.Type, p.Path, p.Reason)
}

// The reasons of a read the checker cannot follow, which say what to write
// instead.
const (
	reasonResource = "the resource of this read is not one the gate can type: bind it from input.resources " +
		"(some r in input.resources.<type>, of a type a variable takes from a literal collection or a constant, or of " +
		"any type) or from instances(<type>), or pass such a resource to the function that reads it"
	reasonPath = "the path of this read is not one the gate can follow: write it as an array of names and indexes, " +
		"a variable bound by := to one, array.concat of such paths, or a ground constant of the module or of the " +
		"shared library, which may be an object indexed by the resource's type"
	reasonWhole = "this passes a resource, or a value of its attrs that holds attributes (attrs itself, a block, an " +
		"object), to %s, which reads attributes the gate cannot tell: read each attribute by its path, with value(…), " +
		"absent(…) or fields(…)"
	reasonKeys = "this iterates a resource, or a value of its attrs that holds attributes (attrs itself, a block, an " +
		"object), by its keys, so the gate cannot tell which attribute each element is: read each attribute by its " +
		"path, with value(…), absent(…) or fields(…), or iterate keys(…) of a map"
	reasonKeysOf = "this asks for the keys of a value whose keys are attributes (attrs itself, a block, an object), " +
		"which say which attributes a configuration writes, so the gate cannot tell which one it needs a row for: ask " +
		"value(…) or absent(…) of each attribute, or fields(…) of them"
	reasonWalk = "this walks a resource from its root, which reads its fields the gate cannot tell: walk value(…) of " +
		"a literal path, or read each attribute by its path"
)

// readsNothing are the builtins that read no attribute of a value they are
// passed: count reads its length, the type checks its type. A builtin not in
// it, nor a function of data.datadog.scoped or data.datadog.output, nor one of
// the module or of the shared library, which the checker follows, may read
// any attribute of a value that holds some (wholeRead).
var readsNothing = map[string]bool{
	opCount: true, "is_array": true, "is_object": true, "is_set": true, opIsString: true, opIsNumber: true,
	opIsBoolean: true, "is_null": true, "type_name": true, "print": true,
	// Bindings, and membership, whose iteration bindElement checks.
	opAssign: true, opEq: true, opMember: true, opKeyedMember: true,
}

// valueFunction is the data.datadog.scoped function whose answer is the value at
// its path, which resolve follows to the reads under it.
const valueFunction = "value"

// instancesFunction is the data.datadog.scoped function whose answer is the
// resources of its type, which resolve follows like input.resources[t].
const instancesFunction = "instances"

// keysFunction is the data.datadog.scoped function whose answer is the keys at
// its path.
const keysFunction = "keys"

// pathArgs is the index of the attrs path argument of each data.datadog.scoped
// function that reads one: value(r, "attrs", path) and its siblings.
var pathArgs = map[string]int{
	valueFunction: 2, "state": 2, absentFunction: 2, keysFunction: 2, startsFunction: 2, endsFunction: 2, fieldsFunction: 2,
	someKeysFunction: 2,
}

var (
	outputRef = ast.MustParseRef("data.datadog.output")
	scopedRef = ast.MustParseRef("data.datadog.scoped")
	policyRef = ast.MustParseRef("data.datadog.policy")
	concatRef = ast.MustParseRef("array.concat")
	// stringConcatRef is concat, which joins strings.
	stringConcatRef = ast.Concat.Ref()
	walkRef         = ast.Ref{ast.VarTerm("walk")}
)

// wildcard is a step that iterates: a variable in a ref, or some … in. names
// are the strings it takes, when it is a variable bound to strings the checker
// can list.
type wildcard struct{ names []string }

// kind is what a binding holds.
type kind int

const (
	noKind    kind = iota
	allSets        // input.resources: the resources of every type, by type
	resources      // input.resources[t]: every resource of the types of alts
	resource       // one resource of the types of alts
	typeOf         // the type of a resource of the types of alts
	value          // the value at a path of alts in the attrs of a resource, as value() gives it
	path           // a path of alts, each for the types it names or any type
	names          // one of the strings names
	elements       // a collection whose elements hold elem
	object         // an object whose fields hold fields
	ground         // the ground value term
)

// alt is one alternative of a binding: a resource of types, or of a type the
// module does not name when opaque, and a path. A path whose types are nil
// and that is not opaque holds for any type.
type alt struct {
	types  []string
	opaque bool
	path   []any
}

// binding is what a variable or a term holds.
type binding struct {
	kind   kind
	alts   []alt
	names  []string
	elem   *binding
	fields map[string]binding
	term   *ast.Term
	// items are what the elements of an array that is not ground hold, nil
	// for one the checker cannot follow, when the binding is that array.
	items []*binding
	// passed is set on a value a function was passed as an argument, and on
	// what is under it: a helper of values may read fields of several shapes,
	// and a field a value lacks is absent, so Analyze does not report a step of
	// it the schema lacks. Unfacted still gates the steps the schema has.
	passed bool
	// cl is what the forms check knows of a variable, nil when it cannot
	// tell; none is set on a variable that holds nothing else the checker
	// follows.
	cl   *class
	none bool
}

// key identifies what b holds, for the calls the checker has checked.
func (b *binding) key() string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "%d %t %t %s", b.kind, b.passed, b.none, b.cl.key())
	for _, a := range b.alts {
		fmt.Fprintf(&sb, "|%v %t %s", a.types, a.opaque, format(a.path))
	}
	fmt.Fprintf(&sb, "|%v", b.names)
	if b.elem != nil {
		fmt.Fprintf(&sb, "[%s]", b.elem.key())
	}
	for _, k := range slices.Sorted(maps.Keys(b.fields)) {
		f := b.fields[k]
		fmt.Fprintf(&sb, "{%s:%s}", k, f.key())
	}
	if b.term != nil {
		fmt.Fprintf(&sb, "%p", b.term)
	}
	for _, it := range b.items {
		if it == nil {
			sb.WriteString("(-)")
		} else {
			fmt.Fprintf(&sb, "(%s)", it.key())
		}
	}
	return sb.String()
}

// moduleInfo is what the checker reads of a module: the aliases it imports
// data.datadog.scoped and data.datadog.policy as, its constants, and its
// functions and complete rules by name.
type moduleInfo struct {
	scoped, policy, output map[string]bool
	// constants are the rules that are a ground value with no body.
	constants map[string]*ast.Term
	// functions are the rules with arguments, and the complete rules with a
	// value that are not constants, which a call or a ref evaluates.
	functions map[string][]*ast.Rule
	// sets are the partial set rules, which a ref evaluates to the
	// collection of their elements.
	sets map[string][]*ast.Rule
}

func newModuleInfo(module *ast.Module) *moduleInfo {
	m := &moduleInfo{scoped: aliases(module, scopedRef), policy: aliases(module, policyRef), output: aliases(module, outputRef),
		constants: constants(module),
		functions: map[string][]*ast.Rule{}, sets: map[string][]*ast.Rule{}}
	for _, rule := range module.Rules {
		ref, head := rule.Head.Ref(), rule.Head
		v, ok := ref[0].Value.(ast.Var)
		if !ok || len(ref) != 1 {
			continue
		}
		_, isConst := m.constants[string(v)]
		switch {
		case head.Key != nil && head.Value == nil && len(head.Args) == 0:
			m.sets[string(v)] = append(m.sets[string(v)], rule)
		case head.Key == nil && head.Value != nil && !isConst:
			m.functions[string(v)] = append(m.functions[string(v)], rule)
		}
	}
	return m
}

// aliases are the names module imports pkg as.
func aliases(module *ast.Module, pkg ast.Ref) map[string]bool {
	out := map[string]bool{}
	for _, imp := range module.Imports {
		if ref, ok := imp.Path.Value.(ast.Ref); ok && ref.Equal(pkg) {
			name := string(pkg[len(pkg)-1].Value.(ast.String))
			if imp.Alias != "" {
				name = string(imp.Alias)
			}
			out[name] = true
		}
	}
	return out
}

// constants returns the rules of module that are a ground value with no
// arguments and no body, by name.
func constants(module *ast.Module) map[string]*ast.Term {
	out := map[string]*ast.Term{}
	always := ast.NewBody(ast.NewExpr(ast.BooleanTerm(true)))
	// A default is a rule of a name that has others: the name is no constant.
	defined := map[string]int{}
	for _, rule := range module.Rules {
		defined[rule.Head.Ref()[0].String()]++
	}
	for _, rule := range module.Rules {
		ref, head := rule.Head.Ref(), rule.Head
		v, ok := ref[0].Value.(ast.Var)
		if !ok || len(ref) != 1 || len(head.Args) > 0 || head.Key != nil || head.Value == nil || !ast.IsConstant(head.Value.Value) {
			continue
		}
		if rule.Else == nil && rule.Body.Equal(always) && defined[string(v)] == 1 {
			out[string(v)] = head.Value
		}
	}
	return out
}

type checker struct {
	// cur is the module of the rule being checked; lib is the shared
	// library, nil when it is not supplied.
	cur, lib *moduleInfo
	problems []Problem
	// reads are the paths the schema has, with the type they are read from,
	// and the reads the checker cannot follow, for Unfacted. A read of
	// opaque has no type.
	reads []read
	// absents are the reads of absent in attrs, whose path the facts gate
	// checks a provider plans null when omitted (Absents).
	absents []read
	// site is the call, in the module checked, whose callee is being
	// checked: a read in the callee is reported there. nil in the module's
	// own rules.
	site *ast.Term
	// via are the functions called from site down to the one being checked.
	via []string
	// suppress is set while a function is checked at its definition, where
	// its parameters are unbound: a read the checker cannot follow there is
	// checked at each call instead.
	suppress bool
	// seen are the reads already checked; calls the results of the calls
	// already checked, by function and arguments, and active those being
	// checked, a cycle of the call graph when one calls itself again.
	seen   map[string]bool
	calls  map[string]callResult
	active map[string]bool
	// passed are the reads under a value a function was passed, by the term
	// that reads it: the problem of a read the schema of no caller's type
	// has, and whether the schema of one has it.
	passed map[string]*passedRead
	// fs is the state of the forms check (forms.go).
	fs formsState
}

// passedRead is a read under a value a function was passed: a helper may read
// fields of several shapes, and a field one shape lacks is absent there, so it
// is a problem only when no call reads it from a shape that has it.
type passedRead struct {
	problem Problem
	found   bool
}

type callResult struct {
	b  binding
	ok bool
	// cl is what the forms check knows of the value; reads is set when the
	// function reads resources itself.
	cl    class
	reads bool
	// bare are the refs of the fields of what it is passed, that may be left
	// out, the function reads.
	bare map[string]bool
}

type read struct {
	at     *ast.Term
	typ    string
	opaque bool
	path   []any
	// unresolved is a read whose resource or path, the term text, the
	// checker cannot follow, for reason.
	unresolved   bool
	reason, text string
	// whole is set for a read that observes the whole value at path, as
	// value does: each attribute and field under it is read too.
	whole bool
	// src is the term that makes the read, in a function the read at calls.
	src *ast.Term
}

// Analyze returns the problems of module, from one walk: its schema paths,
// the reads it cannot follow, its payload reads (payload.go), its forms over
// values that may be unknown (forms.go) and its whole reads (wholeReads).
// library is the shared library module imports as data.datadog.policy, or
// nil; a module that is the library is checked alone, its functions' reads
// of their parameters at each call in the rules that call them.
func Analyze(module, library *ast.Module) []Problem {
	c := check(module, library)
	return append(append(c.problems, c.forms()...), c.wholeReads(module, library)...)
}

func check(module, library *ast.Module) *checker {
	root := newModuleInfo(module)
	c := &checker{cur: root, seen: map[string]bool{}, calls: map[string]callResult{}, active: map[string]bool{},
		passed: map[string]*passedRead{}, fs: formsState{binds: map[*ast.Expr]bool{}, sites: map[string]*siteState{}}}
	switch {
	case library != nil:
		c.lib = newModuleInfo(library)
	case module.Package != nil && module.Package.Path.Equal(policyRef):
		c.lib = root
	}
	c.checkPayload(module)
	for _, rule := range module.Rules {
		c.suppress = len(rule.Head.Args) > 0
		c.fs.on = rule.Head.Name.String() == resultsRule || rule.Head.Ref()[0].String() == resultsRule
		if c.fs.on && rule.Head.Key == nil {
			// The forms are checked in a body: a complete results rule
			// builds its findings in its value, out of their reach.
			c.problems = append(c.problems, Problem{Location: rule.Head.Location, Code: codeUnknown, Path: resultsRule,
				Reason: "results is a partial set: write results contains result if { … }"})
		}
		for r := rule; r != nil; r = r.Else {
			c.checkRule(r)
		}
		c.fs.on = false
	}
	keys := slices.Sorted(maps.Keys(c.passed))
	for _, k := range keys {
		if p := c.passed[k]; !p.found {
			c.problems = append(c.problems, p.problem)
		}
	}
	return c
}

// env is what the variables in scope hold.
type env map[ast.Var]binding

// checkRule checks the head and the body of rule with the variables its body
// binds.
func (c *checker) checkRule(rule *ast.Rule) {
	for _, vars := range c.scope(env{}, rule.Body) {
		c.checkNode(vars, rule.Head)
		c.checkNode(vars, rule.Body)
		if c.fs.on {
			c.fs.record = true
			c.formBody(vars, rule.Body)
			c.fs.record = false
		}
	}
}

// resultsRule is the entry point of a rule of the scoped contract.
const resultsRule = "results"

// scope returns outer with the variables body binds, in the order its
// expressions come: one env for each element of a ground collection body
// iterates, so that a key and its value, or a type and what a constant gives
// for it, are read together. A comprehension or every in body binds its
// variables in a scope of its own, which checkNode makes.
func (c *checker) scope(outer env, body ast.Body) []env {
	rec := c.fs.record
	c.fs.record = false
	envs := []env{maps.Clone(outer)}
	for _, e := range body {
		var next []env
		for _, vars := range envs {
			next = append(next, c.bind(vars, e)...)
		}
		envs = next
	}
	c.fs.record = rec
	return envs
}

// checkNode checks every ref and call in node, and the comprehensions and
// every in it each in its own scope.
func (c *checker) checkNode(vars env, node any) {
	ast.NewGenericVisitor(func(x any) bool {
		switch x := x.(type) {
		case *ast.Expr:
			// A call that is a whole expression, as dd.value(r, "attrs", p)
			// alone, is an expression's terms, not a call term.
			if terms, ok := x.Terms.([]*ast.Term); ok && x.IsCall() {
				c.checkCall(vars, ast.Call(terms), terms[0])
			}
		case *ast.Every:
			c.checkNode(vars, x.Domain)
			for _, inner := range c.bindElement(vars, x.Key, x.Value, x.Domain) {
				for _, body := range c.scope(inner, x.Body) {
					c.checkNode(body, x.Body)
				}
			}
			return true
		case *ast.ArrayComprehension:
			c.checkComprehension(vars, x.Body, x.Term)
			return true
		case *ast.SetComprehension:
			c.checkComprehension(vars, x.Body, x.Term)
			return true
		case *ast.ObjectComprehension:
			c.checkComprehension(vars, x.Body, x.Key, x.Value)
			return true
		case *ast.Term:
			c.checkTerm(vars, x)
		}
		return false
	}).Walk(node)
}

// checkTerm checks a ref of a resource, a ref under the value value() gives,
// and a call.
func (c *checker) checkTerm(vars env, x *ast.Term) {
	switch v := x.Value.(type) {
	case ast.Ref:
		c.checkRecordKey(vars, x, v)
		c.checkPrivate(vars, x, v)
		if b, ok := c.resolve(vars, x); ok && b.kind == value {
			for _, a := range b.alts {
				if len(a.path) > 0 {
					c.checkAttrs(x, a.types, a.opaque, a.path, b.passed, false)
				}
			}
		}
	case ast.Call:
		c.checkCall(vars, v, x)
	}
}

func (c *checker) checkComprehension(outer env, body ast.Body, heads ...*ast.Term) {
	for _, vars := range c.scope(outer, body) {
		for _, head := range heads {
			c.checkNode(vars, head)
		}
		c.checkNode(vars, body)
	}
}

// bind binds the variables e binds in vars, and returns the envs that follow
// it: vars, or one for each element of a ground collection e iterates.
//
//nolint:gocyclo // a dispatch over the expressions that bind
func (c *checker) bind(vars env, e *ast.Expr) []env {
	switch terms := e.Terms.(type) {
	case []*ast.Term:
		switch {
		case (e.IsAssignment() || e.IsEquality()) && len(terms) == 3:
			l, r := terms[1], terms[2]
			if rv, isVar := r.Value.(ast.Var); isVar && e.IsEquality() {
				// x = y binds whichever side is not bound yet.
				if _, bound := vars[rv]; !bound {
					l, r = r, l
				}
			}
			if e.IsEquality() {
				if _, seen := c.fs.binds[e]; !seen {
					v, isVar := l.Value.(ast.Var)
					_, bound := vars[v]
					c.fs.binds[e] = isVar && !bound
				}
			}
			if e.IsEquality() && !c.fs.binds[e] {
				// x = y over bound terms compares them.
				break
			}
			cl := c.cls(vars, r)
			b, ok := c.resolve(vars, r)
			c.bindTo(vars, l, &b, ok, cl)
		case e.IsCall() && len(terms) == 3 && isOperator(terms[0], walkRef):
			c.bindWalk(vars, terms[1], terms[2])
		}
		return []env{vars}
	case *ast.SomeDecl:
		return c.bindSome(vars, terms)
	}
	return []env{vars}
}

// bindTo binds pat, a variable or an array of them, to what a term holds: b
// when ok, and cl for the forms check. A variable bound before keeps what it
// holds, unless the checker follows only what it is bound to now, as before.
func (c *checker) bindTo(vars env, pat *ast.Term, b *binding, ok bool, cl class) { //nolint:gocritic // cl is the class bound
	switch p := pat.Value.(type) {
	case ast.Var:
		if p.IsWildcard() {
			return
		}
		old, bound := vars[p]
		switch {
		case ok:
			nb := *b
			nb.cl = &cl
			vars[p] = nb
		case !bound:
			vars[p] = binding{none: true, cl: &cl}
		case old.cl == nil:
			old.cl = &cl
			vars[p] = old
		}
	case *ast.Array:
		for j := range p.Len() {
			item := elemOf(&cl)
			if len(cl.items) == p.Len() {
				item = cl.items[j]
			}
			var ib binding
			iok := ok && j < len(b.items) && b.items[j] != nil
			if iok {
				ib = *b.items[j]
			}
			c.bindTo(vars, p.Elem(j), &ib, iok, item)
		}
	}
}

// bindSome binds the variables of some … in, and returns the envs that follow.
func (c *checker) bindSome(vars env, decl *ast.SomeDecl) []env {
	envs := []env{vars}
	for _, s := range decl.Symbols {
		call, ok := s.Value.(ast.Call)
		if !ok || len(call) < 3 {
			continue
		}
		var key *ast.Term
		if len(call) == keyedMember {
			key = call[1]
		}
		var next []env
		for _, vars := range envs {
			next = append(next, c.bindElement(vars, key, call[len(call)-2], call[len(call)-1])...)
		}
		envs = next
	}
	return envs
}

// bindWalk binds v of walk(x, [p, v]) to the value at p under x, a value
// under attrs.
func (c *checker) bindWalk(vars env, x, pair *ast.Term) {
	arr, ok := pair.Value.(*ast.Array)
	if !ok || arr.Len() != 2 {
		return
	}
	// Walking a wholly known value gives known nodes; a partial value or a
	// resource gives nodes that may lack their unknown members.
	xc := c.cls(vars, x)
	pc, vc := class{t: min(xc.t, certain)}, class{t: xc.t, unk: xc.unk}
	if xc.t == partial || xc.handle || xc.handles {
		vc = class{t: partial}
	}
	c.bindTo(vars, arr.Elem(0), &binding{}, false, pc)
	_, isVar := arr.Elem(1).Value.(ast.Var)
	base, ok := c.resolve(vars, x)
	if !isVar || !ok || base.kind != value {
		c.bindTo(vars, arr.Elem(1), &binding{}, false, vc)
		return
	}
	p, ok := c.pathOf(vars, arr.Elem(0))
	c.bindTo(vars, arr.Elem(1), &binding{kind: value, alts: extend(base.alts, p), passed: base.passed}, ok, vc)
}

// keyedMember is the length of the call some k, v in d is: member_3(k, v, d).
const keyedMember = 4

// bindElement binds elem, and key when it is not nil, to an element of domain
// and its key, and returns the envs that follow: one for each element of a
// ground collection, with its key, or vars with elem bound to a resource of
// a set of resources, the value one step under a value, or what an element
// of a collection holds.
func (c *checker) bindElement(vars env, key, elem, domain *ast.Term) []env {
	if envs, ok := c.bindByType(vars, key, elem, domain); ok {
		return envs
	}
	d := c.cls(vars, domain)
	ec, kc := elemOf(&d), keyOf(&d)
	b, ok := c.resolve(vars, domain)
	if ok && c.holdsAttributes(&b, true) {
		c.unresolved(domain, domain, reasonKeys)
	}
	if ok && b.kind == ground {
		if envs := splitGround(vars, key, elem, b.term); len(envs) > 0 {
			return envs
		}
	}
	var e binding
	if ok {
		e, ok = elementOf(&b)
	}
	if key != nil {
		c.bindTo(vars, key, &binding{}, false, kc)
	}
	c.bindTo(vars, elem, &e, ok, ec)
	return []env{vars}
}

// bindByType binds key and elem to the elements of domain, a ground object
// indexed by the type of a resource, d[r.type], as some name in d[r.type]
// iterates them: one env for each key of d that may be the type of r, with r
// a resource of that type only and elem an element of its value. Each element
// is read for the type its key names. It returns false for another domain.
func (c *checker) bindByType(vars env, key, elem, domain *ast.Term) ([]env, bool) {
	obj, v, ok := c.byTypeDomain(vars, domain)
	if !ok {
		return nil, false
	}
	r := vars[v]
	var envs []env
	for _, k := range obj.Keys() {
		typ, ok := k.Value.(ast.String)
		if !ok {
			continue
		}
		var alts []alt
		for _, a := range r.alts {
			if a.opaque || slices.Contains(a.types, string(typ)) {
				alts = append(alts, alt{types: []string{string(typ)}, path: a.path})
			}
		}
		if len(alts) == 0 {
			continue
		}
		next := maps.Clone(vars)
		narrowed := r
		narrowed.alts = alts
		next[v] = narrowed
		envs = append(envs, c.bindElement(next, key, elem, obj.Get(k))...)
	}
	return envs, len(envs) > 0
}

// byTypeDomain returns the ground object d and the variable r of domain,
// d[r.type] for r bound to a resource, or false.
func (c *checker) byTypeDomain(vars env, domain *ast.Term) (ast.Object, ast.Var, bool) {
	ref, ok := domain.Value.(ast.Ref)
	if !ok || len(ref) < 2 {
		return nil, "", false
	}
	typeRef, ok := ref[len(ref)-1].Value.(ast.Ref)
	if !ok || len(typeRef) != 2 || !isString(typeRef[1], "type") {
		return nil, "", false
	}
	v, ok := typeRef[0].Value.(ast.Var)
	if !ok || vars[v].kind != resource {
		return nil, "", false
	}
	base, ok := c.resolve(vars, ast.NewTerm(ref[:len(ref)-1]))
	if !ok || base.kind != ground {
		return nil, "", false
	}
	obj, ok := base.term.Value.(ast.Object)
	return obj, v, ok
}

// splitGround returns vars with key and elem bound to each key and element of
// t, a ground collection: none when it has no element.
func splitGround(vars env, key, elem, t *ast.Term) []env {
	var pairs [][2]*ast.Term
	switch v := t.Value.(type) {
	case ast.Set:
		for _, x := range v.Slice() {
			pairs = append(pairs, [2]*ast.Term{x, x})
		}
	case *ast.Array:
		for i := range v.Len() {
			pairs = append(pairs, [2]*ast.Term{ast.IntNumberTerm(i), v.Elem(i)})
		}
	case ast.Object:
		for _, k := range v.Keys() {
			pairs = append(pairs, [2]*ast.Term{k, v.Get(k)})
		}
	}
	envs := make([]env, 0, len(pairs))
	for _, p := range pairs {
		next := maps.Clone(vars)
		if key != nil {
			if v, ok := key.Value.(ast.Var); ok {
				next[v] = binding{kind: ground, term: p[0], cl: &class{lit: p[0], scalar: true}}
			}
		}
		if v, ok := elem.Value.(ast.Var); ok {
			cl := groundClass(p[1])
			next[v] = binding{kind: ground, term: p[1], cl: &cl}
		}
		envs = append(envs, next)
	}
	return envs
}

func namesOf(ns []string) binding {
	ns = slices.Clone(ns)
	slices.Sort(ns)
	return binding{kind: names, names: slices.Compact(ns)}
}

// elementOf is what an element of b holds.
func elementOf(b *binding) (binding, bool) {
	switch b.kind {
	case allSets:
		return binding{kind: resources, alts: []alt{{opaque: true}}}, true
	case resources:
		return binding{kind: resource, alts: b.alts}, true
	case value:
		alts := make([]alt, len(b.alts))
		for i, a := range b.alts {
			alts[i] = alt{types: a.types, opaque: a.opaque, path: with(a.path, wildcard{})}
		}
		return binding{kind: value, alts: alts, passed: b.passed}, true
	case elements:
		return *b.elem, true
	case ground:
		terms, _ := membersOf(b.term)
		bs := make([]binding, len(terms))
		for i, t := range terms {
			bs[i] = binding{kind: ground, term: t}
		}
		return union(bs)
	}
	return binding{}, false
}

// union is a binding that holds what any of bs holds: one of them, strings,
// paths, resources or values of any of their alternatives, objects whose
// fields hold the union of theirs, or collections of the union of their
// elements.
func union(bs []binding) (binding, bool) {
	switch len(bs) {
	case 0:
		return binding{}, false
	case 1:
		return bs[0], true
	}
	if ns, ok := unionNames(bs); ok {
		return namesOf(ns), true
	}
	k := bs[0].kind
	for i := range bs[1:] {
		if bs[i+1].kind != k {
			k = noKind
		}
	}
	switch k {
	case resources, resource, typeOf, value:
		out := binding{kind: k, passed: true}
		for i := range bs {
			out.alts = append(out.alts, bs[i].alts...)
			out.passed = out.passed && bs[i].passed
		}
		return out, true
	case object:
		return unionObjects(bs), true
	case elements:
		es := make([]binding, len(bs))
		for i := range bs {
			es[i] = *bs[i].elem
		}
		e, ok := union(es)
		if !ok {
			return binding{}, false
		}
		return binding{kind: elements, elem: &e}, true
	}
	var alts []alt
	for i := range bs {
		p, ok := asPath(&bs[i])
		if !ok {
			return binding{}, false
		}
		alts = append(alts, p...)
	}
	return binding{kind: path, alts: alts}, true
}

// unionNames returns the strings bs hold, when each holds strings.
func unionNames(bs []binding) ([]string, bool) {
	var ns []string
	for i := range bs {
		n, ok := namesIn(&bs[i])
		if !ok {
			return nil, false
		}
		ns = append(ns, n...)
	}
	return ns, true
}

// unionObjects is an object whose fields, those of every object of bs, hold
// what the field of any of them holds.
func unionObjects(bs []binding) binding {
	out := binding{kind: object, fields: map[string]binding{}}
	for name := range bs[0].fields {
		fs := make([]binding, 0, len(bs))
		for i := range bs {
			if f, ok := bs[i].fields[name]; ok {
				fs = append(fs, f)
			}
		}
		if f, ok := union(fs); ok && len(fs) == len(bs) {
			out.fields[name] = f
		}
	}
	return out
}

// namesIn returns the strings b holds.
func namesIn(b *binding) ([]string, bool) {
	switch b.kind {
	case names:
		return b.names, true
	case ground:
		if s, ok := b.term.Value.(ast.String); ok {
			return []string{string(s)}, true
		}
	}
	return nil, false
}

// asPath returns the paths b holds: a path, or a ground array of names and
// indexes.
func asPath(b *binding) ([]alt, bool) {
	switch b.kind {
	case path:
		return b.alts, true
	case ground:
		steps, ok := literalPath(b.term)
		return []alt{{path: steps}}, ok
	}
	return nil, false
}

// extend returns each path of ext under each alternative of base, for the
// types both hold for: an alternative of ext with types holds for them only.
func extend(base, ext []alt) []alt {
	var out []alt
	for _, b := range base {
		for _, e := range ext {
			types, opaque := b.types, b.opaque
			switch {
			case e.types == nil:
			case b.opaque || b.types == nil:
				types, opaque = e.types, false
			default:
				types = slices.DeleteFunc(slices.Clone(b.types), func(t string) bool { return !slices.Contains(e.types, t) })
				if len(types) == 0 {
					continue
				}
			}
			out = append(out, alt{types: types, opaque: opaque, path: with(b.path, e.path...)})
		}
	}
	return out
}

// resolve returns what term holds: input.resources and what is under it, a
// value() call, an instances() call, a path, a constant, the strings of a ground collection, the
// value a function returns, or a comprehension of any of those.
func (c *checker) resolve(vars env, term *ast.Term) (binding, bool) {
	switch v := term.Value.(type) {
	case ast.Var:
		return c.resolveVar(vars, term, v)
	case ast.Call:
		return c.resolveCall(vars, term, v)
	case ast.Ref:
		return c.resolveRef(vars, term, v)
	case *ast.ArrayComprehension:
		return c.comprehension(vars, v.Body, v.Term)
	case *ast.SetComprehension:
		return c.comprehension(vars, v.Body, v.Term)
	}
	if ast.IsConstant(term.Value) {
		return binding{kind: ground, term: term}, true
	}
	switch v := term.Value.(type) {
	case *ast.Array:
		return c.resolveArray(vars, v), true
	case ast.Object:
		return c.resolveObject(vars, v), true
	}
	return binding{}, false
}

// resolveVar is what the variable v holds: what vars binds it to, or a
// constant, a complete rule or a partial set rule of the module.
func (c *checker) resolveVar(vars env, term *ast.Term, v ast.Var) (binding, bool) {
	if b, ok := vars[v]; ok {
		return b, !b.none
	}
	return c.resolveName(vars, term, c.cur, string(v))
}

// resolveName is what the name of a rule of mod holds: a constant, or what
// the complete or partial set rule a ref evaluates gives.
func (c *checker) resolveName(vars env, term *ast.Term, mod *moduleInfo, name string) (binding, bool) {
	if t, rules := mod.named(name); t != nil {
		return binding{kind: ground, term: t}, true
	} else if rules != nil {
		return c.call(vars, term, name, mod, rules, nil)
	}
	return binding{}, false
}

// named is the constant name is in m, or the rules a ref to name evaluates:
// a complete rule or a partial set rule.
func (m *moduleInfo) named(name string) (*ast.Term, []*ast.Rule) {
	switch {
	case m == nil:
		return nil, nil
	case m.constants[name] != nil:
		return m.constants[name], nil
	case len(m.functions[name]) > 0 && len(m.functions[name][0].Head.Args) == 0:
		return nil, m.functions[name]
	}
	return nil, m.sets[name]
}

// resolveArray is the path an array that is not ground is, with what each of
// its elements holds.
func (c *checker) resolveArray(vars env, v *ast.Array) binding {
	steps := make([]any, 0, v.Len())
	items := make([]*binding, v.Len())
	for i := range v.Len() {
		steps = append(steps, c.stepOf(vars, v.Elem(i)))
		if b, ok := c.resolve(vars, v.Elem(i)); ok {
			items[i] = &b
		}
	}
	return binding{kind: path, alts: []alt{{path: steps}}, items: items}
}

// resolveObject is an object that is not ground, with what each field it
// names with a string holds.
func (c *checker) resolveObject(vars env, v ast.Object) binding {
	fields := map[string]binding{}
	for _, k := range v.Keys() {
		s, isName := k.Value.(ast.String)
		if b, ok := c.resolve(vars, v.Get(k)); isName && ok {
			fields[string(s)] = b
		}
	}
	return binding{kind: object, fields: fields}
}

func (c *checker) comprehension(outer env, body ast.Body, head *ast.Term) (binding, bool) {
	var bs []binding
	for _, vars := range c.scope(outer, body) {
		b, ok := c.resolve(vars, head)
		if !ok {
			return binding{}, false
		}
		bs = append(bs, b)
	}
	b, ok := union(bs)
	if !ok {
		return binding{}, false
	}
	return binding{kind: elements, elem: &b}, true
}

func (c *checker) resolveCall(vars env, term *ast.Term, call ast.Call) (binding, bool) {
	switch {
	case c.function(call) == valueFunction && len(call) == 4:
		r, ok := c.resolve(vars, call[1])
		p, isPath := c.pathOf(vars, call[3])
		if !ok || r.kind != resource || !isString(call[2], "attrs") || !isPath {
			return binding{}, false
		}
		return binding{kind: value, alts: extend(r.alts, p)}, true
	case c.function(call) == instancesFunction && len(call) == 2:
		return c.step(vars, &binding{kind: allSets}, call[1])
	case isOperator(call[0], concatRef) && len(call) == 3:
		a, okA := c.pathOf(vars, call[1])
		b, okB := c.pathOf(vars, call[2])
		if !okA || !okB {
			return binding{}, false
		}
		return binding{kind: path, alts: extend(a, b)}, true
	case isOperator(call[0], stringConcatRef):
		return c.groundConcat(vars, call[1:])
	}
	if name, mod, rules, ok := c.callee(call); ok {
		return c.call(vars, term, name, mod, rules, call[1:])
	}
	return binding{}, false
}

// groundConcat is the constant concat(sep, parts) is when sep and each
// element of parts, an array, resolve to a constant string: the strings a
// constant joins, as a caller's literal a function joins to a suffix, are a
// constant, so what a path of it reads is known.
func (c *checker) groundConcat(vars env, args []*ast.Term) (binding, bool) {
	if len(args) != 2 {
		return binding{}, false
	}
	s, ok := c.joinConstants(vars, args[0], args[1])
	if !ok {
		return binding{}, false
	}
	return binding{kind: ground, term: ast.StringTerm(s)}, true
}

// joinConstants is concat(sep, parts) when sep and each element of parts
// resolve to a constant string.
func (c *checker) joinConstants(vars env, sep, parts *ast.Term) (string, bool) {
	str := func(t *ast.Term) (string, bool) {
		b, ok := c.resolve(vars, t)
		if !ok || b.kind != ground {
			return "", false
		}
		s, ok := b.term.Value.(ast.String)
		return string(s), ok
	}
	sp, ok := str(sep)
	arr, isArr := parts.Value.(*ast.Array)
	if !ok || !isArr {
		return "", false
	}
	elems := make([]string, 0, arr.Len())
	for i := range arr.Len() {
		e, ok := str(arr.Elem(i))
		if !ok {
			return "", false
		}
		elems = append(elems, e)
	}
	return strings.Join(elems, sp), true
}

// callee is the function of the module or of the shared library call calls.
func (c *checker) callee(call ast.Call) (string, *moduleInfo, []*ast.Rule, bool) {
	ref, ok := call[0].Value.(ast.Ref)
	if !ok {
		return "", nil, nil, false
	}
	mod, name := c.cur, ""
	switch n := c.policyLen(ref); {
	case n > 0 && len(ref) == n+1:
		s, ok := ref[n].Value.(ast.String)
		if !ok {
			return "", nil, nil, false
		}
		mod, name = c.lib, string(s)
	case len(ref) == 1:
		v, ok := ref[0].Value.(ast.Var)
		if !ok {
			return "", nil, nil, false
		}
		name = string(v)
	default:
		return "", nil, nil, false
	}
	rules, ok := mod.functions[name]
	return name, mod, rules, ok && len(rules[0].Head.Args) > 0
}

// policyLen is the length of the prefix of ref that names the shared
// library: an alias of it, or data.datadog.policy; 0 when there is none or
// the library is not supplied.
func (c *checker) policyLen(ref ast.Ref) int {
	if c.lib == nil {
		return 0
	}
	if v, ok := ref[0].Value.(ast.Var); ok && c.cur.policy[string(v)] {
		return 1
	}
	if len(ref) > len(policyRef) && ref[:len(policyRef)].Equal(policyRef) {
		return len(policyRef)
	}
	return 0
}

// call checks the rules of a function called with args, or of a complete or
// partial set rule when args is nil, with their parameters bound to what args
// hold. It returns the value they give, or the collection of the elements a
// partial set rule gives, when each gives one the checker can follow. A read
// in them is reported at the call, in the module checked. A call being
// checked, which a cycle of the call graph calls again, gives nothing.
func (c *checker) call(vars env, term *ast.Term, name string, mod *moduleInfo, rules []*ast.Rule, args []*ast.Term) (binding, bool) {
	r := c.invoke(vars, term, name, mod, rules, args)
	return r.b, r.ok
}

// invoke is call, with what the forms check knows of the value: a rule
// whose else or default gives a constant when its body is undefined, and
// whose body reads resources itself or is passed a term that may lack its
// unknown members, carries those constants as fallbacks.
//
//nolint:gocyclo // the rules, elses and defaults of a call, with their fallbacks
func (c *checker) invoke(vars env, term *ast.Term, name string, mod *moduleInfo, rules []*ast.Rule, args []*ast.Term) callResult {
	bound := make([]binding, len(args))
	key := fmt.Sprintf("%p %s %t %t %t", mod, name, c.suppress, c.fs.on, c.fs.record)
	for i, a := range args {
		cl := c.cls(vars, a)
		b, ok := c.resolve(vars, a)
		if ok {
			b.passed = b.passed || b.kind == value
		} else {
			b = binding{none: true}
		}
		b.cl = &cl
		bound[i] = b
		key += " " + b.key()
	}
	if r, ok := c.calls[key]; ok {
		c.fs.gate = c.fs.gate || r.reads
		for at := range r.bare {
			c.fs.readBare(at)
		}
		return r
	}
	if c.active[key] {
		return callResult{cl: class{unk: true}}
	}
	c.active[key] = true
	cur, site, via, libSite, gate, bare := c.cur, c.site, c.via, c.fs.libSite, c.fs.gate, c.fs.bare
	c.cur, c.via, c.fs.gate = mod, append(slices.Clip(via), name), false
	if site == nil {
		c.site = term
	}
	if mod == c.lib && cur != c.lib {
		c.fs.libSite = term
	}
	var outs []binding
	ok := true
	var out class
	first, paramBad, fbOpen := true, false, false
	// read are the refs of the fields that may be left out the bodies read,
	// and unguarded is set when an else or a default gives a value with a
	// body that does not read each one the bodies before it read: it stands
	// for such a field then.
	var read map[string]bool
	unguarded, deflt := false, false
	var fb []*ast.Term
	isSet := rules[0].Head.Value == nil
	always := ast.NewBody(ast.NewExpr(ast.BooleanTerm(true)))
	for _, rule := range rules {
		for r := rule; r != nil; r = r.Else {
			c.fs.bare = nil
			o, resolved, h, hok, bad := c.checkCallee(rule, r, bound)
			reads := c.fs.bare
			outs, ok = append(outs, o...), ok && resolved
			alwaysBody := r.Body.Equal(always)
			if r == rule || !alwaysBody {
				paramBad = paramBad || bad
			}
			if r != rule || rule.Default {
				// an else is evaluated when what comes before it is
				// undefined, with or without a body of its own
				head := r.Head.Value
				deflt = deflt || rule.Default
				for at := range read {
					unguarded = unguarded || !rule.Default && !reads[at]
				}
				if ast.IsConstant(head.Value) {
					fb = append(fb, head)
				} else {
					fbOpen = true
				}
			}
			for at := range reads {
				if read == nil {
					read = map[string]bool{}
				}
				read[at] = true
			}
			if (r != rule || rule.Default) && (alwaysBody || rule.Default) {
				continue
			}
			if !hok {
				continue
			}
			if isSet {
				e := h
				h = class{t: h.t, unk: h.unk, elem: &e}
			}
			if first {
				out, first = h, false
			} else {
				out = join(out, h)
			}
		}
	}
	inside := c.fs.gate
	c.cur, c.site, c.via, c.fs.libSite = cur, site, via, libSite
	c.fs.gate, c.fs.bare = gate || inside, bare
	for at := range read {
		c.fs.readBare(at)
	}
	bareRead := len(read) > 0
	unguarded = unguarded || deflt && bareRead
	delete(c.active, key)
	if first {
		out = class{unk: true}
	}
	if isSet && (inside || out.t == partial) && out.t != pure {
		out.t = partial
	}
	if isSet {
		out.lit, out.empty, out.handle = nil, false, false
	}
	if (inside || paramBad || bareRead && unguarded) && (len(fb) > 0 || fbOpen) {
		out.fb, out.fbOpen = append(slices.Clip(out.fb), fb...), out.fbOpen || fbOpen
	}
	if bareRead {
		out.gated = true
	}
	if inside {
		out.gated = true
		if out.t == pure {
			out.t = certain
		}
	}
	result := callResult{cl: out, reads: inside, bare: read}
	if ok {
		result.b, result.ok = union(outs)
	}
	if result.ok && isSet {
		elem := result.b
		result.b = binding{kind: elements, elem: &elem}
	}
	c.calls[key] = result
	return result
}

// checkCallee checks r, rule or one of its else, with its parameters bound
// to bound, and returns the values it gives, and whether the checker can
// follow each, and for the forms check what its head holds, whether it has
// one, and whether a parameter holds a term that may lack its unknown
// members.
//
//nolint:gocyclo // the parameters, bodies and head of a callee
func (c *checker) checkCallee(rule, r *ast.Rule, bound []binding) (outs []binding, ok bool, h class, hok, bad bool) {
	params := r.Head.Args
	if len(params) == 0 {
		params = rule.Head.Args
	}
	inner := env{}
	for i, p := range params {
		if i < len(bound) {
			c.bindTo(inner, p, &bound[i], !bound[i].none, *bound[i].cl)
		}
	}
	out := r.Head.Value
	if out == nil {
		out = r.Head.Key
	}
	ok = true
	for _, body := range c.scope(inner, r.Body) {
		c.checkNode(body, r.Head)
		c.checkNode(body, r.Body)
		if c.fs.on {
			c.formBody(body, r.Body)
		}
		for _, p := range params {
			if v, isVar := p.Value.(ast.Var); isVar {
				if x, ok := body[v]; ok && x.cl != nil && (x.cl.by((*class).bad) || x.cl.links) {
					bad = true
				}
			}
		}
		x := c.cls(body, out)
		if !hok {
			h, hok = x, true
		} else {
			h = join(h, x)
		}
		if b, resolved := c.resolve(body, out); resolved {
			outs = append(outs, b)
		} else {
			ok = false
		}
	}
	return outs, ok, h, hok, bad
}

func (c *checker) resolveRef(vars env, term *ast.Term, ref ast.Ref) (binding, bool) {
	var b binding
	var rest ast.Ref
	switch n := c.policyLen(ref); {
	case len(ref) >= 2 && ref[0].Equal(ast.InputRootDocument) && isString(ref[1], "resources"):
		b, rest = binding{kind: allSets}, ref[2:]
	case n > 0 && len(ref) > n:
		s, ok := ref[n].Value.(ast.String)
		if !ok {
			return binding{}, false
		}
		b, ok := c.resolveName(vars, term, c.lib, string(s))
		if !ok {
			return binding{}, false
		}
		return c.steps(vars, &b, ref[n+1:])
	default:
		base, ok := c.resolve(vars, ref[0])
		if !ok {
			return binding{}, false
		}
		b, rest = base, ref[1:]
	}
	return c.steps(vars, &b, rest)
}

// steps is what the ref steps rest under b hold.
func (c *checker) steps(vars env, start *binding, rest ast.Ref) (binding, bool) {
	b := *start
	for _, s := range rest {
		var ok bool
		if b, ok = c.step(vars, &b, s); !ok {
			return binding{}, false
		}
	}
	return b, true
}

// step is what the ref step under b holds.
func (c *checker) step(vars env, b *binding, step *ast.Term) (binding, bool) {
	switch b.kind {
	case allSets:
		if w, ok := c.stepOf(vars, step).(wildcard); ok && len(w.names) > 0 {
			return binding{kind: resources, alts: []alt{{types: w.names}}}, true
		} else if typ, ok := step.Value.(ast.String); ok {
			return binding{kind: resources, alts: []alt{{types: []string{string(typ)}}}}, true
		}
		return binding{kind: resources, alts: []alt{{opaque: true}}}, true
	case resources:
		return binding{kind: resource, alts: b.alts}, true
	case resource:
		if isString(step, "type") {
			return binding{kind: typeOf, alts: b.alts}, true
		}
		return binding{}, false // id, or attrs and computed, which are private
	case value:
		s := c.stepOf(vars, step)
		alts := make([]alt, len(b.alts))
		for i, a := range b.alts {
			alts[i] = alt{types: a.types, opaque: a.opaque, path: with(a.path, s)}
		}
		return binding{kind: value, alts: alts, passed: b.passed}, true
	case object:
		if s, ok := step.Value.(ast.String); ok {
			f, ok := b.fields[string(s)]
			return f, ok
		}
	case ground:
		return c.index(vars, b.term, step)
	}
	return binding{}, false
}

// index is what the ground value t holds under step: the child a literal
// step, or a variable bound to a constant, names; each child the strings of a variable name; for a resource's
// type, the value of each key of an object that may be its type, read for
// that type only; or any child.
func (c *checker) index(vars env, t, step *ast.Term) (binding, bool) {
	if ast.IsConstant(step.Value) {
		x, ok := child(t, step)
		return binding{kind: ground, term: x}, ok
	}
	sb, resolved := c.resolve(vars, step)
	obj, isObject := t.Value.(ast.Object)
	switch {
	case resolved && sb.kind == ground:
		// A variable bound to a constant, as a parameter a caller passes a
		// literal, names its child.
		if x, ok := child(t, sb.term); ok {
			return binding{kind: ground, term: x}, true
		}
	case resolved && sb.kind == typeOf && isObject:
		return byType(obj, sb.alts)
	case resolved && sb.kind == names:
		var bs []binding
		for _, n := range sb.names {
			if x, ok := child(t, ast.StringTerm(n)); ok {
				bs = append(bs, binding{kind: ground, term: x})
			}
		}
		return union(bs)
	}
	return elementOf(&binding{kind: ground, term: t})
}

// byType is what the ground object obj holds at the type of a resource of
// alts: the value of each key that may be its type, a path read for that type
// only.
func byType(obj ast.Object, alts []alt) (binding, bool) {
	var bs []binding
	var paths []alt
	allPaths := true
	for _, k := range obj.Keys() {
		typ, ok := k.Value.(ast.String)
		if !ok || !slices.ContainsFunc(alts, func(a alt) bool { return a.opaque || slices.Contains(a.types, string(typ)) }) {
			continue
		}
		x := binding{kind: ground, term: obj.Get(k)}
		bs = append(bs, x)
		p, ok := asPath(&x)
		allPaths = allPaths && ok
		for _, a := range p {
			paths = append(paths, alt{types: []string{string(typ)}, path: a.path})
		}
	}
	if allPaths && len(paths) > 0 {
		return binding{kind: path, alts: paths}, true
	}
	return union(bs)
}

// child is the value of t, an object or an array, at k.
func child(t, k *ast.Term) (*ast.Term, bool) {
	switch v := t.Value.(type) {
	case ast.Object:
		x := v.Get(k)
		return x, x != nil
	case *ast.Array:
		if n, ok := k.Value.(ast.Number); ok {
			if i, ok := n.Int(); ok && i >= 0 && i < v.Len() {
				return v.Elem(i), true
			}
		}
	}
	return nil, false
}

// checkCall checks the path a data.datadog.scoped call reads: the attrs path
// of value and its siblings, and the referring path of links; the path walk
// reads under the value value() gives; and the reads of the function of the
// module or of the shared library it calls.
//
//nolint:gocyclo // a dispatch over the reads a call makes
func (c *checker) checkCall(vars env, call ast.Call, term *ast.Term) {
	c.checkParsedID(vars, call)
	name := c.function(call)
	if i, ok := pathArgs[name]; ok && len(call) > i+1 && isString(call[2], "computed") {
		if r, ok := c.resolve(vars, call[1]); ok && r.kind == resource {
			if arr, ok := call[i+1].Value.(*ast.Array); ok && arr.Len() > 0 {
				c.checkComputed(call[i+1], &r, c.stepOf(vars, arr.Elem(0)))
			}
		}
	}
	if name == fieldsFunction && len(call) == 5 && isString(call[2], "attrs") {
		c.checkFields(vars, call)
	} else if i, ok := pathArgs[name]; ok && len(call) > i+1 && isString(call[2], "attrs") {
		// value and state observe the whole value at the path:
		// one unknown member makes it unknown. absent is true of an absent
		// value alone, keys reads the keys there, and starts_with and
		// ends_with a string.
		c.checkRead(vars, call[1], call[i+1], name == valueFunction || name == "state")
		if name == absentFunction {
			c.recordAbsent(vars, call[1], call[i+1])
		}
		if name == keysFunction || name == someKeysFunction {
			c.checkKeys(vars, call[1], call[i+1])
		}
	}
	if name == linksFunction && len(call) == 5 {
		c.checkLinkPath(vars, call)
	}
	if isOperator(call[0], walkRef) && len(call) == 3 {
		c.checkWalk(vars, call[1], call[2])
	}
	if name, mod, rules, ok := c.callee(call); ok {
		c.call(vars, term, name, mod, rules, call[1:])
		return
	}
	if name == "" && !c.isOutput(call) && !isOperator(call[0], walkRef) {
		c.checkWhole(vars, call)
	}
}

// checkWhole checks the arguments of a call of a builtin, not of a function
// under data, which the checker follows or validation rejects: one that is a
// resource, or a value that holds attributes, is a read the gate cannot
// follow, since the builtin may read any of them. A comparison with null or
// an empty collection reads none, and a builtin of readsNothing none either.
func (c *checker) checkWhole(vars env, call ast.Call) {
	op := call[0].String()
	_, builtin := ast.BuiltinMap[op]
	withEmpty := (op == opEqual || op == opNeq) && len(call) == 3 && (c.empty(vars, call[1]) || c.empty(vars, call[2]))
	if !builtin || readsNothing[op] || withEmpty {
		return
	}
	for _, arg := range call[1:] {
		if b, ok := c.resolve(vars, arg); ok && c.holdsAttributes(&b, false) {
			c.unresolved(arg, arg, fmt.Sprintf(reasonWhole, op))
		}
	}
}

// empty reports whether t is null or an empty array, object or set, written
// out or a constant.
func (c *checker) empty(vars env, t *ast.Term) bool {
	b, ok := c.resolve(vars, t)
	return isEmpty(t) || ok && b.kind == ground && isEmpty(b.term)
}

// isEmpty reports whether t is null or an empty array, object or set.
func isEmpty(t *ast.Term) bool {
	switch v := t.Value.(type) {
	case ast.Null:
		return true
	case *ast.Array:
		return v.Len() == 0
	case ast.Object:
		return v.Len() == 0
	case ast.Set:
		return v.Len() == 0
	}
	return false
}

// isOutput reports whether call calls a function of data.datadog.output, which
// reads no attribute of the resource it is given.
func (c *checker) isOutput(call ast.Call) bool {
	ref, ok := call[0].Value.(ast.Ref)
	if !ok {
		return false
	}
	if v, ok := ref[0].Value.(ast.Var); ok && c.cur.output[string(v)] {
		return true
	}
	return len(ref) > len(outputRef) && ref[:len(outputRef)].Equal(outputRef)
}

// holdsAttributes reports whether b is input.resources, the resources of a
// type, a resource, or a value of attrs that holds attributes: attrs itself, a
// block, an object, or with keyed set, one whose keys are attributes, not
// indexes or the keys of a map. A value of a type without a schema, of a
// type the module does not name, at a step that is a variable taking no
// literal names, or of a dynamic type, holds none the gate can name: Unfacted
// refuses the read of the first three, and no row names the attributes of the
// last.
func (c *checker) holdsAttributes(b *binding, keyed bool) bool {
	switch b.kind {
	case allSets, resources:
		return !keyed
	case resource:
		return true
	case value:
		for _, a := range b.alts {
			for _, typ := range a.types {
				for _, ts := range typeSchemas(typ) {
					if blockHolds(ts.block, a.path, keyed) {
						return true
					}
				}
			}
		}
	case elements:
		return !keyed && b.elem != nil && c.holdsAttributes(b.elem, false)
	}
	return false
}

// blockHolds is holdsAttributes at path in a block of the schema: the block
// itself, whose keys are its attributes, or a list of blocks, which holds
// attributes in its elements; a step the schema does not have holds none, as
// the schema paths report it.
func blockHolds(b *schema.Block, path []any, keyed bool) bool {
	if len(path) == 0 {
		return true
	}
	switch step := path[0].(type) {
	case wildcard:
		for _, name := range step.names {
			if blockHolds(b, with([]any{name}, path[1:]...), keyed) {
				return true
			}
		}
		return false
	case string:
		if a, ok := b.Attributes[step]; ok {
			return typeHolds(a.ImpliedType(), path[1:], keyed)
		}
		nb, ok := b.Blocks[step]
		if !ok {
			return false
		}
		if len(path) == 1 {
			return !keyed
		}
		if _, isName := path[1].(string); isName {
			return false
		}
		return blockHolds(nb.Block, path[2:], keyed)
	}
	return false
}

// typeHolds is blockHolds at path in a value of type t.
func typeHolds(t cty.Type, path []any, keyed bool) bool {
	switch {
	case t == cty.DynamicPseudoType:
		return false
	case len(path) == 0 && keyed:
		return t.IsObjectType()
	case len(path) == 0:
		return containsObject(t)
	case t.IsObjectType():
		switch step := path[0].(type) {
		case string:
			return t.HasAttribute(step) && typeHolds(t.AttributeType(step), path[1:], keyed)
		case wildcard:
			for _, name := range step.names {
				if t.HasAttribute(name) && typeHolds(t.AttributeType(name), path[1:], keyed) {
					return true
				}
			}
		}
		return false
	case t.IsListType() || t.IsSetType() || t.IsMapType():
		return typeHolds(t.ElementType(), path[1:], keyed)
	}
	return false
}

// containsObject reports whether a value of type t holds an object.
func containsObject(t cty.Type) bool {
	switch {
	case t.IsObjectType():
		return true
	case t.IsListType() || t.IsSetType() || t.IsMapType():
		return containsObject(t.ElementType())
	case t.IsTupleType():
		for _, e := range t.TupleElementTypes() {
			if containsObject(e) {
				return true
			}
		}
	}
	return false
}

// checkKeys checks keys(r, "attrs", p) at a value whose keys are attributes,
// attrs itself, a block or an object: which keys it has says which of them a
// configuration writes, so it reads each, and an Optional one needs a row as
// a read of it does. The gate cannot tell which one the rule asks for.
func (c *checker) checkKeys(vars env, r, p *ast.Term) {
	res, ok := c.resolve(vars, r)
	if !ok || res.kind != resource {
		return
	}
	paths, ok := c.pathOf(vars, p)
	if !ok {
		return
	}
	if b := (binding{kind: value, alts: extend(res.alts, paths)}); c.holdsAttributes(&b, true) {
		c.unresolved(p, p, reasonKeysOf)
	}
}

// checkComputed checks the key first, a step under the computed of a
// resource of r, against the keys the scanner derives for its types
// (project.ComputedKeys): a key it never derives is never set.
func (c *checker) checkComputed(at *ast.Term, r *binding, first any) {
	var names []string
	switch s := first.(type) {
	case string:
		names = []string{s}
	case wildcard:
		names = s.names
	}
	for _, a := range r.alts {
		for _, typ := range a.types {
			if len(typeSchemas(typ)) == 0 {
				continue
			}
			keys := project.ComputedKeys(typ)
			for _, n := range names {
				if slices.Contains(keys, n) || !c.once(at, "computed", typ, n) {
					continue
				}
				site, via := c.where(at)
				c.problems = append(c.problems, Problem{Location: site.Location, Type: typ, Path: "computed." + n,
					Reason: fmt.Sprintf("the scanner derives no computed key %q for it, only %s%s", n, strings.Join(keys, ", "), via)})
			}
		}
	}
}

// checkFields checks the reads of fields(r, "attrs", path, names): each name
// of the constant names under path.
func (c *checker) checkFields(vars env, call ast.Call) {
	res, ok := c.resolve(vars, call[1])
	if !ok || res.kind != resource {
		c.unresolved(call[1], call[1], reasonResource)
		return
	}
	paths, ok := c.pathOf(vars, call[3])
	nb, named := c.resolve(vars, call[4])
	ns, isNames := stringsOf(nb.term)
	if !ok || !named || nb.kind != ground || !isNames {
		c.unresolved(call[3], call[3], reasonPath)
		return
	}
	for _, n := range ns {
		for _, a := range extend(res.alts, extend(paths, []alt{{path: []any{n}}})) {
			c.checkAttrs(call[3], a.types, a.opaque, a.path, false, true)
		}
	}
}

// checkRead checks the read of p in the attrs of r, of the whole value there
// when whole is set.
func (c *checker) checkRead(vars env, r, p *ast.Term, whole bool) {
	res, ok := c.resolve(vars, r)
	if !ok || res.kind != resource {
		c.unresolved(r, r, reasonResource)
		return
	}
	paths, ok := c.pathOf(vars, p)
	if !ok {
		c.unresolved(p, p, reasonPath)
		return
	}
	for _, a := range extend(res.alts, paths) {
		c.checkAttrs(p, a.types, a.opaque, a.path, false, whole)
	}
}

// recordAbsent records the read of absent(r, "attrs", p) for Absents, for
// each type of r the module names.
func (c *checker) recordAbsent(vars env, r, p *ast.Term) {
	res, ok := c.resolve(vars, r)
	if c.suppress || !ok || res.kind != resource {
		return
	}
	paths, ok := c.pathOf(vars, p)
	if !ok {
		return
	}
	site, _ := c.where(p)
	for _, a := range extend(res.alts, paths) {
		for _, typ := range a.types {
			if c.once(p, "absent", typ, fmt.Sprint(a.path)) {
				c.absents = append(c.absents, read{at: site, typ: typ, path: a.path})
			}
		}
	}
}

// checkWalk checks the path walk(x, [p, v]) reads under x, a value value()
// gives.
func (c *checker) checkWalk(vars env, x, pair *ast.Term) {
	base, ok := c.resolve(vars, x)
	if ok && base.kind != value && c.holdsAttributes(&base, false) {
		c.unresolved(x, x, reasonWalk)
		return
	}
	if !ok || base.kind != value {
		return
	}
	arr, ok := pair.Value.(*ast.Array)
	if !ok || arr.Len() != 2 {
		return
	}
	p, ok := c.pathOf(vars, arr.Elem(0))
	if !ok {
		c.unresolved(arr.Elem(0), arr.Elem(0), reasonPath)
		return
	}
	for _, a := range extend(base.alts, p) {
		if len(a.path) > 0 {
			c.checkAttrs(arr.Elem(0), a.types, a.opaque, a.path, base.passed, false)
		}
	}
}

// reasonLinkPath is the reason of the path of links the checker cannot tell
// is a literal.
const reasonLinkPath = "the path of links is not one the gate can tell: write it as an array of names, a variable bound by " +
	":= to one, or a ground constant, not one built with concat, sprintf or a step that takes any name"

// checkLinkPath checks the path of links(r, direction, type, path): a path
// of names whose every step the checker can tell, each in the schema of the
// referring type; a step over a listed set of names is each of them. A path
// built from a value, as with sprintf, or with a step that takes any name, may
// name any attribute, so which links it reads is not known.
func (c *checker) checkLinkPath(vars env, call ast.Call) {
	paths, ok := c.pathOf(vars, call[4])
	for _, a := range paths {
		if slices.ContainsFunc(a.path, func(s any) bool { w, ok := s.(wildcard); return ok && w.names == nil }) {
			ok = false
		}
	}
	if !ok {
		c.recordProblem(call[4], codePossible, reasonLinkPath)
		return
	}
	for _, typ := range c.referringTypes(vars, call) {
		for _, a := range paths {
			if a.types == nil || slices.Contains(a.types, typ) {
				c.checkLink(call[4], typ, a.path)
			}
		}
	}
}

// referringTypes are the types whose attribute links(r, direction, type,
// path) reads path of: the types of r for "out", type for "in", none when
// they are not literal or type is "*".
func (c *checker) referringTypes(vars env, call ast.Call) []string {
	switch {
	case isString(call[2], "out"):
		if r, ok := c.resolve(vars, call[1]); ok && r.kind == resource {
			var out []string
			for _, a := range r.alts {
				out = append(out, a.types...)
			}
			return out
		}
	case isString(call[2], "in"):
		if b, ok := c.resolve(vars, call[3]); ok {
			ns, _ := namesIn(&b)
			return slices.DeleteFunc(ns, func(s string) bool { return s == "*" })
		}
	}
	return nil
}

// function is the name of the data.datadog.scoped function call calls, or "".
func (c *checker) function(call ast.Call) string {
	ref, ok := call[0].Value.(ast.Ref)
	if !ok {
		return ""
	}
	if v, ok := ref[0].Value.(ast.Var); ok && len(ref) == 2 && c.cur.scoped[string(v)] {
		name, _ := ref[1].Value.(ast.String)
		return string(name)
	}
	if len(ref) == 4 && ref[:3].Equal(scopedRef) {
		name, _ := ref[3].Value.(ast.String)
		return string(name)
	}
	return ""
}

func isOperator(t *ast.Term, op ast.Ref) bool {
	ref, ok := t.Value.(ast.Ref)
	return ok && ref.Equal(op)
}

// where is the term a read at at is reported at: at, or the call in the
// module checked whose callee makes it, and what to append to its reason:
// the functions called down to the read and where it is.
func (c *checker) where(at *ast.Term) (site *ast.Term, suffix string) {
	if c.site == nil {
		return at, ""
	}
	loc := ""
	if at.Location != nil {
		loc = fmt.Sprintf(" at %s:%d", at.Location.File, at.Location.Row)
	}
	return c.site, fmt.Sprintf(" (read in %s%s)", strings.Join(c.via, " → "), loc)
}

// once reports whether the read at at, with parts, is checked for the first
// time.
func (c *checker) once(at *ast.Term, parts ...any) bool {
	key := fmt.Sprintf("%p %v", at, parts)
	if c.seen[key] {
		return false
	}
	c.seen[key] = true
	return true
}

// unresolved records the read at at whose resource or path, the term what,
// the checker cannot follow, for both the paths and the facts gate; not where a
// function is checked at its definition, with its parameters unbound.
func (c *checker) unresolved(at, what *ast.Term, reason string) {
	if c.suppress || !c.once(at, reason) {
		return
	}
	site, via := c.where(at)
	text := what.String()
	c.problems = append(c.problems, Problem{Location: site.Location, Type: "?", Path: text, Reason: reason + via, Unresolved: true})
	c.reads = append(c.reads, read{at: site, unresolved: true, reason: reason + via, text: text})
}

// checkAttrs checks path in the attrs of a resource of each of types, and
// records it as a read of each for Unfacted, or of no type when opaque, of
// the whole value at path when whole is set. A
// path under a value a function was passed (passed) that the schema lacks is
// absent there, and reported only when no call passes a value whose schema
// has it.
func (c *checker) checkAttrs(at *ast.Term, types []string, opaque bool, path []any, passed, whole bool) {
	if !c.once(at, types, opaque, fmt.Sprint(path), whole) {
		return
	}
	site, via := c.where(at)
	if opaque {
		c.reads = append(c.reads, read{at: site, opaque: true, path: path})
	}
	for _, typ := range types {
		reason, ok := walkMajors(typ, path, false)
		if !ok {
			c.problems = append(c.problems, Problem{Location: site.Location, Type: typ, Path: format(path), Reason: noSchema + via})
			continue
		}
		switch {
		case reason != "" && !passed:
			c.problems = append(c.problems, Problem{Location: site.Location, Type: typ, Path: format(path), Reason: reason + via})
		case reason != "":
			p := c.passedAt(at)
			if p.problem.Reason == "" {
				p.problem = Problem{Location: site.Location, Type: typ, Path: format(path),
					Reason: reason + ", nor does the type of any value passed there" + via}
			}
		default:
			if passed {
				c.passedAt(at).found = true
			}
			c.reads = append(c.reads, read{at: site, typ: typ, path: path, whole: whole, src: at})
		}
	}
}

// passedAt is the passedRead of the read at, a term under a value a function
// was passed.
func (c *checker) passedAt(at *ast.Term) *passedRead {
	k := fmt.Sprintf("%p", at)
	if at.Location != nil {
		k = at.Location.String()
	}
	if c.passed[k] == nil {
		c.passed[k] = &passedRead{}
	}
	return c.passed[k]
}

func (c *checker) checkLink(at *ast.Term, typ string, path []any) {
	reason, ok := walkMajors(typ, path, true)
	if !c.once(at, "link", typ, fmt.Sprint(path)) {
		return
	}
	if !ok {
		reason = noSchema
	}
	for _, s := range path {
		if _, isIndex := s.(int); isIndex {
			reason = "a link path names attributes, with no index"
		}
	}
	if reason != "" {
		site, via := c.where(at)
		c.problems = append(c.problems, Problem{Location: site.Location, Type: typ, Path: format(path), Reason: reason + via})
	}
}

// noSchema is the reason of a read of a type no embedded major has a schema
// of: the decoder reads its instances as a gap, whose values are unknown, so
// the read never decides, and its path cannot be checked.
const noSchema = "the scanner embeds no schema of it at any major, so its values are unknown and the read never decides"

// walkMajors is walkBlock in the schema of typ at each embedded major of its
// provider (typeSchemas): "" when one has path, as a rule may read both names
// of an attribute a major renames, and otherwise the reason of the pinned
// version's schema, or of the first that has typ. It is false when none has
// typ.
func walkMajors(typ string, path []any, link bool) (string, bool) {
	pinned := facts.EmbeddedMajor(schema.ProviderAddress(typ))
	reason, found := "", false
	for _, ts := range typeSchemas(typ) {
		r := walkBlock(ts.block, path, link)
		if r == "" {
			return "", true
		}
		if !found || ts.major == pinned {
			reason = r
		}
		found = true
	}
	return reason, found
}

// walkBlock follows path from a block of the schema. In the payload a nested
// block is always an array, so its next step is an index; a link path names
// attributes only, and steps into blocks and lists without one. A wildcard
// that takes names is followed for each.
func walkBlock(b *schema.Block, path []any, link bool) string {
	if len(path) == 0 {
		return ""
	}
	if w, isAny := path[0].(wildcard); isAny {
		for _, name := range w.names {
			if reason := walkBlock(b, with([]any{name}, path[1:]...), link); reason != "" {
				return reason
			}
		}
		return "" // r.attrs[k] iterates the attributes
	}
	name, ok := path[0].(string)
	if !ok {
		return fmt.Sprintf("a block has attributes, not elements, so it has no %s", format(path[:1]))
	}
	if a, ok := b.Attributes[name]; ok {
		return walkType(a.ImpliedType(), path[1:], link)
	}
	nb, ok := b.Blocks[name]
	if !ok {
		return fmt.Sprintf("it has no attribute or block %q", name)
	}
	rest := path[1:]
	if len(rest) == 0 {
		return ""
	}
	if _, isName := rest[0].(string); isName && !link {
		return fmt.Sprintf("%s is a block, an array in the payload, so %q needs an index before it", name, rest[0])
	}
	if !link {
		rest = rest[1:]
	}
	return walkBlock(nb.Block, rest, link)
}

func walkType(t cty.Type, path []any, link bool) string {
	if len(path) == 0 || t == cty.DynamicPseudoType {
		return ""
	}
	_, isName := path[0].(string)
	_, isIndex := path[0].(int)
	switch {
	case t.IsObjectType():
		return walkObject(t, path, link)
	case t.IsMapType() && !isIndex:
		return walkType(t.ElementType(), path[1:], link)
	case (t.IsListType() || t.IsSetType()) && isName && link:
		return walkType(t.ElementType(), path, link)
	case (t.IsListType() || t.IsSetType()) && !isName:
		return walkType(t.ElementType(), path[1:], link)
	case t.IsTupleType() && !isName:
		return ""
	}
	return fmt.Sprintf("a value of type %s has no %s", t.FriendlyName(), format(path[:1]))
}

// walkObject follows path from an object type. A wildcard that takes names
// is followed for each; one that takes any iterates its attributes, whose
// types may differ, so the rest is not checked.
func walkObject(t cty.Type, path []any, link bool) string {
	switch step := path[0].(type) {
	case wildcard:
		for _, name := range step.names {
			if reason := walkObject(t, with([]any{name}, path[1:]...), link); reason != "" {
				return reason
			}
		}
		return ""
	case string:
		if !t.HasAttribute(step) {
			return fmt.Sprintf("it has no attribute %q", step)
		}
		return walkType(t.AttributeType(step), path[1:], link)
	}
	return fmt.Sprintf("an object has attributes, not elements, so it has no %s", format(path[:1]))
}

// pathOf returns the paths term holds.
func (c *checker) pathOf(vars env, term *ast.Term) ([]alt, bool) {
	b, ok := c.resolve(vars, term)
	if !ok {
		return nil, false
	}
	return asPath(&b)
}

// stepOf is the step a path element or ref step t takes: a name or an index
// when it is literal; a wildcard with the strings a variable or a term takes,
// when the checker can list them; or a wildcard that takes any.
func (c *checker) stepOf(vars env, t *ast.Term) any {
	switch v := t.Value.(type) {
	case ast.String, ast.Number:
		return stepOf(t)
	case ast.Var:
		if b, ok := vars[v]; ok {
			if ns, ok := namesIn(&b); ok {
				return wildcard{names: ns}
			}
			return wildcard{}
		}
	}
	if b, ok := c.resolve(vars, t); ok {
		if ns, ok := namesIn(&b); ok {
			if len(ns) == 1 {
				return ns[0]
			}
			return wildcard{names: ns}
		}
	}
	return wildcard{}
}

// literalPath returns the steps of an array of strings and numbers.
func literalPath(term *ast.Term) ([]any, bool) {
	arr, ok := term.Value.(*ast.Array)
	if !ok {
		return nil, false
	}
	path := make([]any, 0, arr.Len())
	for i := range arr.Len() {
		step := stepOf(arr.Elem(i))
		if _, isAny := step.(wildcard); isAny {
			return nil, false
		}
		path = append(path, step)
	}
	return path, true
}

// stepOf is the step a ref or path element takes: a name, an index, or a
// wildcard for a variable or any other term.
func stepOf(t *ast.Term) any {
	switch v := t.Value.(type) {
	case ast.String:
		return string(v)
	case ast.Number:
		if i, ok := v.Int(); ok {
			return i
		}
	}
	return wildcard{}
}

func isString(t *ast.Term, s string) bool {
	v, ok := t.Value.(ast.String)
	return ok && string(v) == s
}

func format(path []any) string {
	parts := make([]string, len(path))
	for i, s := range path {
		switch s := s.(type) {
		case wildcard:
			parts[i] = "*"
		default:
			parts[i] = fmt.Sprint(s)
		}
	}
	return strings.Join(parts, ".")
}
