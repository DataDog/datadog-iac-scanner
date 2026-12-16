/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package rego

import (
	"strings"
	"unicode/utf8"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/topdown"
	"github.com/open-policy-agent/opa/v1/types"
)

// The reads of datadog.scoped that results rules make on every resource they
// read are builtins, which value, state, absent, keys, starts_with and ends_with of
// scoped.rego call: in Rego, the calls of the functions they were made of
// cost most of a scan with results rules. Each builtin takes the arguments of
// its function and the types of input._incomplete, which a builtin cannot
// read. They answer as the Rego they replace did, on any value: a step of
// Rego that would be undefined, such as count of a number, makes its
// condition false.
//
// They are registered once, for every compiler of the process, so the scan,
// the custom rule validation, the rule test harness and the tests of this
// package compile scoped.rego with them. OPA keeps its builtins in globals,
// which init writes before any compiler reads them. So any rule could call
// them, but they are internal to data.datadog.scoped and no part of the rule
// API: Regal rejects a results rule that calls them, and they may change with
// the library.
func init() { //nolint:gochecknoinits // registration must precede every compiler
	read := types.NewFunction(types.Args(types.A, types.A, types.A, types.A), types.A)
	register("datadog_scoped_value", read, func(args []*ast.Term) *ast.Term {
		return value(args[0], args[1], args[2], args[3])
	})
	register("datadog_scoped_state", read, func(args []*ast.Term) *ast.Term {
		return state(args[0], args[1], args[2], args[3])
	})
	register("datadog_scoped_absent", read, func(args []*ast.Term) *ast.Term {
		if state(args[0], args[1], args[2], args[3]) == absentTerm {
			return trueTerm
		}
		return nil
	})
	register("datadog_scoped_keys", read, func(args []*ast.Term) *ast.Term {
		return keys(args[0], args[1], args[2], args[3])
	})
	register("datadog_scoped_known_but", types.NewFunction(types.Args(types.A, types.A, types.A, types.A, types.A), types.A),
		func(args []*ast.Term) *ast.Term {
			return knownBut(args[0], args[1], args[2], args[3], args[4])
		})
	affix := types.NewFunction(types.Args(types.A, types.A, types.A, types.A, types.A), types.A)
	for _, b := range []struct {
		name  string
		has   func(string, string) bool
		known *ast.Term
	}{
		{"datadog_scoped_starts_with", strings.HasPrefix, prefixTerm},
		{"datadog_scoped_ends_with", strings.HasSuffix, suffixTerm},
	} {
		register(b.name, affix, func(args []*ast.Term) *ast.Term {
			return withAffix(args[0], args[1], args[2], args[3], args[4], b.has, b.known)
		})
	}
}

// register registers the builtin name, of the declaration decl, which answers
// f of its arguments, or is undefined when f returns nil. It reads nothing of
// the evaluation, so OPA builds no context for its calls (CanSkipBctx), which
// rego.RegisterBuiltin4 would have it build for each: a scan makes a call for
// each value its results rules read, and those contexts were about a tenth of
// what a scan with results rules allocates.
func register(name string, decl *types.Function, f func(args []*ast.Term) *ast.Term) {
	ast.RegisterBuiltin(&ast.Builtin{Name: name, Decl: decl, CanSkipBctx: true})
	topdown.RegisterBuiltinFunc(name, func(_ topdown.BuiltinContext, args []*ast.Term, iter func(*ast.Term) error) error {
		if result := f(args); result != nil {
			return iter(result)
		}
		return nil
	})
}

// CallBuiltins is a stage of a compiler of results rules, after ResolveRefs:
// it makes each call of value, state, absent, keys, starts_with or ends_with of
// data.datadog.scoped a call of its builtin with
// data.datadog.scoped._incomplete_types, which is what the body of the
// function calls. OPA caches the result of a call of a function of Rego by its
// arguments, a whole resource among them, though a scan reads each value of a
// resource once; a builtin is not cached. The functions stay in scoped.rego
// for a compiler without the stage, such as opa test.
//
// Each read of the incomplete types looks up their rule and its cached value,
// about a quarter of the evaluation of results rules when every call reads
// them, so a body reads them once (oneTypesRead).
var CallBuiltins = ast.CompilerStageDefinition{
	Name:       "CallScopedBuiltins",
	MetricName: "compile_stage_call_scoped_builtins",
	Stage: func(c *ast.Compiler) *ast.Error {
		for _, mod := range c.Modules {
			ast.WalkTerms(mod, func(t *ast.Term) bool {
				if call, ok := t.Value.(ast.Call); ok {
					t.Value = ast.Call(withTypes(call, len(call)-1))
				}
				return false
			})
			ast.WalkExprs(mod, func(e *ast.Expr) bool {
				if terms, ok := e.Terms.([]*ast.Term); ok {
					e.Terms = withTypes(terms, len(terms)-1)
				}
				return false
			})
			for _, rule := range mod.Rules {
				for r := rule; r != nil; r = r.Else {
					r.Body = oneTypesRead(r.Body)
				}
			}
		}
		return nil
	},
}

// builtinOf maps each function of data.datadog.scoped a builtin answers to
// the builtin and the number of its arguments in Rego.
var builtinOf = map[string]struct {
	ref   ast.Ref
	arity int
}{
	"data.datadog.scoped.value":       {ast.Ref{ast.VarTerm("datadog_scoped_value")}, 3},
	"data.datadog.scoped.state":       {ast.Ref{ast.VarTerm("datadog_scoped_state")}, 3},
	"data.datadog.scoped.absent":      {ast.Ref{ast.VarTerm("datadog_scoped_absent")}, 3},
	"data.datadog.scoped.keys":        {ast.Ref{ast.VarTerm("datadog_scoped_keys")}, 3},
	"data.datadog.scoped.known_but":   {ast.Ref{ast.VarTerm("datadog_scoped_known_but")}, 4},
	"data.datadog.scoped.starts_with": {ast.Ref{ast.VarTerm("datadog_scoped_starts_with")}, 4},
	"data.datadog.scoped.ends_with":   {ast.Ref{ast.VarTerm("datadog_scoped_ends_with")}, 4},
}

var incompleteTypesRef = ast.MustParseRef("data.datadog.scoped._incomplete_types")

// typesVar holds the incomplete types in a body of oneTypesRead.
const typesVar = ast.Var("__datadog_scoped_types__")

// oneTypesRead returns body with its reads of the incomplete types, nested
// bodies included, made reads of typesVar, which body binds to them first. The
// types are always defined and the same in the whole body, unless an
// expression of it replaces what they read with with: such a body, and one
// that has a variable of the name of typesVar, is returned as it is.
func oneTypesRead(body ast.Body) ast.Body {
	skip, reads := false, false
	ast.WalkExprs(body, func(e *ast.Expr) bool {
		skip = skip || len(e.With) > 0
		return skip
	})
	ast.WalkVars(body, func(v ast.Var) bool {
		skip = skip || v.Equal(typesVar)
		return skip
	})
	if skip {
		return body
	}
	ast.WalkTerms(body, func(t *ast.Term) bool {
		if ref, ok := t.Value.(ast.Ref); ok && ref.Equal(incompleteTypesRef) {
			t.Value, reads = typesVar, true
		}
		return false
	})
	if !reads {
		return body
	}
	bind := ast.Equality.Expr(ast.NewTerm(typesVar), ast.NewTerm(incompleteTypesRef.Copy())).SetLocation(body[0].Location)
	return ast.NewBody(append(ast.Body{bind}, body...)...)
}

// withTypes returns terms, a call of an operator with n arguments, the output
// variable of an expression included, as a call of the builtin of the operator
// with the incomplete types after the arguments of the function. It returns
// terms itself for any other call.
func withTypes(terms []*ast.Term, n int) []*ast.Term {
	if len(terms) == 0 {
		return terms
	}
	op, ok := terms[0].Value.(ast.Ref)
	if !ok {
		return terms
	}
	b, ok := builtinOf[op.String()]
	if !ok || (n != b.arity && n != b.arity+1) {
		return terms
	}
	out := make([]*ast.Term, 0, len(terms)+1)
	out = append(out, ast.NewTerm(b.ref.Copy()).SetLocation(terms[0].Location))
	out = append(out, terms[1:b.arity+1]...)
	out = append(out, ast.NewTerm(incompleteTypesRef.Copy()).SetLocation(terms[0].Location))
	return append(out, terms[b.arity+1:]...)
}

var (
	typeTerm    = ast.StringTerm("type")
	anyTerm     = ast.StringTerm("*")
	maybeTerm   = ast.StringTerm("_maybe")
	unknownsKey = ast.StringTerm("_unknowns")
	repsTerm    = ast.StringTerm("_representatives")
	partialTerm = ast.StringTerm("_partial")
	pathTerm    = ast.StringTerm("path")
	prefixTerm  = ast.StringTerm("prefix")
	suffixTerm  = ast.StringTerm("suffix")

	unknownTerm = ast.StringTerm("unknown")
	absentTerm  = ast.StringTerm("absent")
	knownTerm   = ast.StringTerm("known")
	trueTerm    = ast.BooleanTerm(true)
	falseTerm   = ast.BooleanTerm(false)
)

// value is the value at path in space of r when it is settled, not null and
// not a list that holds a representative block, and nil otherwise.
func value(r, space, path, incompleteTypes *ast.Term) *ast.Term {
	_, v := read(r, space, path, incompleteTypes)
	return v
}

// state is "unknown" when the value at path is not settled or is of a
// representative, "absent" when it is missing or null, and "known" otherwise.
func state(r, space, path, incompleteTypes *ast.Term) *ast.Term {
	st, _ := read(r, space, path, incompleteTypes)
	return st
}

// read is the state and the value at path in space of r, the value nil where
// value is undefined. The value is nil whenever the state is not "known": a
// list that holds a representative block is at or above that block.
func read(r, space, path, incompleteTypes *ast.Term) (st, v *ast.Term) {
	if !settled(r, space, path, incompleteTypes) {
		return unknownTerm, nil
	}
	if v = node(get(r, space), path); v != nil && isNull(v) {
		v = nil
	}
	switch {
	case representativeAt(r, space, path):
		st = unknownTerm
	case v == nil:
		st = absentTerm
	default:
		st = knownTerm
	}
	if countsRepresentative(r, space, path) {
		v = nil
	}
	return st, v
}

// keys is the set of the keys of the map, or of the indexes of the list, at
// path in space of r when its keys are known, and nil otherwise. They are
// known when r has a type that is not incomplete in incompleteTypes, the value
// is present and not null, the mask of space in r._unknowns is not true at
// path or at an ancestor of it, and path is
// not at or above a representative block: a list that holds one is not the
// list Terraform plans. The mask may be anything else under path: the values
// under the keys may be unknown. As value, keys answers for a representative
// and in a representative block, as what they know holds in each thing they
// stand for. The payload leaves out a value that is unknown, which the mask
// names, so the keys of a map are those of the value and those its mask at
// path has an unknown under.
// A key whose value is null is absent, as value has it, unless the mask names
// it; the payload leaves out a null value of a map too. The indexes of a list
// are all of them: an element that is null or unknown keeps its place.
//
// A set is a list in the payload. A set with an unknown element has no known
// length in cty, as two of its elements may turn out equal and merge. But an
// element with an unknown can only merge with an element equal to it, so
// each element of the set is one of those of the payload, and every or some
// over its indexes asks what it would of the set: the indexes of a set are
// given as those of a list.
func keys(r, space, path, incompleteTypes *ast.Term) *ast.Term {
	if !typed(r, incompleteTypes) || unknownAbove(r, space, path) || countsRepresentative(r, space, path) {
		return nil
	}
	v := node(get(r, space), path)
	if v == nil {
		return nil
	}
	out := ast.NewSet()
	switch x := v.Value.(type) {
	case ast.Object:
		x.Foreach(func(k, e *ast.Term) {
			if !isNull(e) {
				out.Add(k)
			}
		})
		if m, ok := maskAt(r, space, path); ok && m != nil {
			if mo, ok := m.Value.(ast.Object); ok {
				mo.Foreach(func(k, m *ast.Term) {
					if holdsTrue(m.Value) {
						out.Add(k)
					}
				})
			}
		}
	case *ast.Array:
		for i := range x.Len() {
			out.Add(ast.InternedTerm(i))
		}
	default:
		return nil
	}
	return ast.NewTerm(out)
}

// knownBut is the value at path in space of r, as value answers it, but for
// the members of an object under it at a key of ignored, a set of lower-case
// strings compared case-insensitively, that are unknown: it leaves those out,
// and is nil, for undefined, when any other value under path is unknown.
func knownBut(r, space, path, ignored, incompleteTypes *ast.Term) *ast.Term {
	if !typed(r, incompleteTypes) || unknownAbove(r, space, path) || representativeAt(r, space, path) ||
		countsRepresentative(r, space, path) {
		return nil
	}
	ign, ok := ignored.Value.(ast.Set)
	v := node(get(r, space), path)
	if !ok || v == nil || isNull(v) {
		return nil
	}
	m, _ := maskAt(r, space, path)
	return withoutUnknown(v, m, ign)
}

// withoutUnknown is v with the unknown members its mask m names at a key of
// ign left out, and nil when m names another unknown value under v.
//
//nolint:gocyclo // a walk of an object and an array with their masks
func withoutUnknown(v, m *ast.Term, ign ast.Set) *ast.Term {
	switch {
	case m == nil:
		return v
	case isTrue(m.Value):
		return nil
	}
	switch x := v.Value.(type) {
	case ast.Object:
		out := ast.NewObject()
		mo, _ := m.Value.(ast.Object)
		ok := true
		if mo != nil {
			mo.Foreach(func(k, km *ast.Term) {
				if s, isStr := k.Value.(ast.String); isTrue(km.Value) && (!isStr || !ign.Contains(ast.StringTerm(strings.ToLower(string(s))))) {
					ok = false
				}
			})
		}
		x.Foreach(func(k, e *ast.Term) {
			var em *ast.Term
			if mo != nil {
				em = mo.Get(k)
			}
			if w := withoutUnknown(e, em, ign); w != nil {
				out.Insert(k, w)
			} else {
				ok = false
			}
		})
		if !ok {
			return nil
		}
		return ast.NewTerm(out)
	case *ast.Array:
		ma, _ := m.Value.(*ast.Array)
		elems := make([]*ast.Term, x.Len())
		for i := range x.Len() {
			var em *ast.Term
			if ma != nil && i < ma.Len() {
				em = ma.Elem(i)
			}
			if elems[i] = withoutUnknown(x.Elem(i), em, ign); elems[i] == nil {
				return nil
			}
		}
		return ast.ArrayTerm(elems...)
	}
	if holdsTrue(m.Value) {
		return nil
	}
	return v
}

// withAffix is true when the value at path is a string that has s, false when
// it is absent, not a string, or a string that does not have s, and nil, for
// undefined, when it is unknown and value is undefined, unless the known start
// or end of the string, the field known of its entry in r._partial, decides
// (partial).
func withAffix(r, space, path, s, incompleteTypes *ast.Term, has func(string, string) bool, known *ast.Term) *ast.Term {
	st, v := read(r, space, path, incompleteTypes)
	if v == nil {
		if st == unknownTerm {
			return partial(r, space, path, s, incompleteTypes, has, known)
		}
		return falseTerm
	}
	str, isString := v.Value.(ast.String)
	affix, isAffix := s.Value.(ast.String)
	if isString && isAffix && has(string(str), string(affix)) {
		return trueTerm
	}
	return falseTerm
}

// partial answers withAffix for the unknown string at path in space of r
// from the text k it is known to start or end with: true when k has s, false
// when s does not have k either, so the two differ within both, and nil
// otherwise, as when r's type is incomplete or the string has no entry in
// r._partial, which lists the strings of attrs.
func partial(r, space, path, s, incompleteTypes *ast.Term, has func(string, string) bool, known *ast.Term) *ast.Term {
	str, isString := s.Value.(ast.String)
	t := get(r, typeTerm)
	if !isString || !isAttrs(space) || !truthy(t) || valuesIncomplete(t, incompleteTypes) {
		return nil
	}
	var answer *ast.Term
	anyMember(get(r, partialTerm), func(p *ast.Term) bool {
		at, kt := get(p, pathTerm), get(p, known)
		if at == nil || kt == nil || at.Value.Compare(path.Value) != 0 {
			return false
		}
		k, ok := kt.Value.(ast.String)
		if !ok {
			return false
		}
		switch {
		case has(string(k), string(str)):
			answer = trueTerm
		case !has(string(str), string(k)):
			answer = falseTerm
		}
		return true
	})
	return answer
}

// settled is true when r has a type, the type is not incomplete in
// incompleteTypes and the value at path is not unknown. incompleteTypes is
// input._incomplete.types, whose types incomplete of scoped.rego reads the same
// way, a type being incomplete when it or "*" is true there, but for a type
// false there (valuesIncomplete).
func settled(r, space, path, incompleteTypes *ast.Term) bool {
	return typed(r, incompleteTypes) && !unknownAt(r, space, path)
}

// typed is true when r has a type, and the type is not incomplete in
// incompleteTypes.
func typed(r, incompleteTypes *ast.Term) bool {
	t := get(r, typeTerm)
	return truthy(t) && !valuesIncomplete(t, incompleteTypes)
}

// valuesIncomplete reports whether the values of the instances of type t may
// be incomplete in incompleteTypes: t is true there, or "*" is and t is not
// false, which says the unit has read its instances wholly though it may
// miss some of them (unit.Gaps.Settled).
func valuesIncomplete(t, incompleteTypes *ast.Term) bool {
	if g := get(incompleteTypes, t); g != nil {
		return truthy(g)
	}
	return truthy(get(incompleteTypes, anyTerm))
}

// unknownAt is true when path is not a collection, or the mask of space
// in r._unknowns is true at an ancestor of path, or at path or under it. The
// ancestors are the prefixes of path shorter than it, the empty one included.
func unknownAt(r, space, path *ast.Term) bool {
	at, ok := maskAt(r, space, path)
	return !ok || at != nil && holdsTrue(at.Value)
}

// unknownAbove is unknownAt but for what is under path: true when path is
// not a collection, or the mask is true at path or at an ancestor of it.
func unknownAbove(r, space, path *ast.Term) bool {
	at, ok := maskAt(r, space, path)
	return !ok || at != nil && isTrue(at.Value)
}

// maskAt is the mask of space in r._unknowns at path, nil when it has none
// there, and false when path is not a collection or the mask is true at
// an ancestor of path. A mask that is not an object has none.
func maskAt(r, space, path *ast.Term) (*ast.Term, bool) {
	if !countable(path) {
		return nil, false
	}
	mask := get(get(r, unknownsKey), space)
	if mask == nil {
		return nil, true
	}
	if _, ok := mask.Value.(ast.Object); !ok {
		return nil, true
	}
	steps, ok := path.Value.(*ast.Array)
	if !ok {
		return node(mask, path), true
	}
	at := mask
	for i := range steps.Len() {
		if isTrue(at.Value) {
			return nil, false
		}
		if at = step(at, steps.Elem(i)); at == nil {
			return nil, true
		}
	}
	return at, true
}

// representativeAt is true when r is a representative, or path is in, at or
// above a representative block of r.
func representativeAt(r, space, path *ast.Term) bool {
	if truthy(get(r, maybeTerm)) {
		return true
	}
	steps, ok := path.Value.(*ast.Array)
	if !ok || !isAttrs(space) {
		return false
	}
	return anyRepresentative(get(r, repsTerm), steps, -1)
}

// countsRepresentative is true when the value at path holds a list of blocks
// with a representative block: path is a prefix of a representative block.
func countsRepresentative(r, space, path *ast.Term) bool {
	n, ok := count(path.Value)
	if !ok || !isAttrs(space) {
		return false
	}
	steps, isArray := path.Value.(*ast.Array)
	return isArray && anyRepresentative(get(r, repsTerm), steps, n)
}

// anyRepresentative is true when a member of reps is an array of the steps of
// a representative block that has the first n steps of steps, or, for n
// negative, that shares the steps of the shorter of the two. It reads an
// array of blocks, as the payload has them, without a closure, which the
// builtins would allocate on each call.
func anyRepresentative(reps *ast.Term, steps *ast.Array, n int) bool {
	if reps == nil {
		return false
	}
	if a, ok := reps.Value.(*ast.Array); ok {
		for i := range a.Len() {
			if representativeMatches(a.Elem(i), steps, n) {
				return true
			}
		}
		return false
	}
	return anyMember(reps, func(block *ast.Term) bool { return representativeMatches(block, steps, n) })
}

// representativeMatches is what anyRepresentative asks of a member block.
func representativeMatches(block *ast.Term, steps *ast.Array, n int) bool {
	b, ok := block.Value.(*ast.Array)
	if n < 0 {
		return ok && samePrefix(b, steps, min(b.Len(), steps.Len()))
	}
	return ok && n <= b.Len() && samePrefix(b, steps, n)
}

// node is the value at path in x, as object.get(x, path, d) reads it when it
// does not return d, and nil when path is not a collection, x is not an
// object or a step of path is missing. A path that is not an array is one key.
func node(x, path *ast.Term) *ast.Term {
	if x == nil || !countable(path) {
		return nil
	}
	obj, ok := x.Value.(ast.Object)
	if !ok {
		return nil
	}
	steps, ok := path.Value.(*ast.Array)
	if !ok {
		return obj.Get(path)
	}
	for i := range steps.Len() {
		if x = step(x, steps.Elem(i)); x == nil {
			return nil
		}
	}
	return x
}

// step is the value at key in x, as one step of Value.Find takes it, which
// object.get walks a path with.
func step(x, key *ast.Term) *ast.Term {
	switch v := x.Value.(type) {
	case ast.Object:
		return v.Get(key)
	case *ast.Array:
		num, ok := key.Value.(ast.Number)
		if !ok {
			return nil
		}
		if i, ok := num.Int(); ok && i >= 0 && i < v.Len() {
			return v.Elem(i)
		}
	case ast.Set:
		if v.Contains(key) {
			return key
		}
	}
	return nil
}

// samePrefix is true when the first n elements of a and b are equal.
func samePrefix(a, b *ast.Array, n int) bool {
	for i := range n {
		if a.Elem(i).Value.Compare(b.Elem(i).Value) != 0 {
			return false
		}
	}
	return true
}

// countable is true when count(path) is defined.
func countable(path *ast.Term) bool {
	_, ok := count(path.Value)
	return ok
}

// count is count(x) of Rego, and false when count is undefined for x.
func count(x ast.Value) (int, bool) {
	switch v := x.(type) {
	case *ast.Array:
		return v.Len(), true
	case ast.Object:
		return v.Len(), true
	case ast.Set:
		return v.Len(), true
	case ast.String:
		return utf8.RuneCountInString(string(v)), true
	}
	return 0, false
}

// get is x[key] of Rego, nil when x is nil or the reference is undefined.
func get(x, key *ast.Term) *ast.Term {
	if x == nil || key == nil {
		return nil
	}
	return x.Get(key)
}

// anyMember is true when f holds for a member of x, as some m in x iterates
// it: the values of an object, the elements of an array or of a set.
func anyMember(x *ast.Term, f func(*ast.Term) bool) bool {
	if x == nil {
		return false
	}
	switch v := x.Value.(type) {
	case ast.Object:
		return v.Until(func(_, m *ast.Term) bool { return f(m) })
	case *ast.Array:
		return v.Until(f)
	case ast.Set:
		return v.Until(f)
	}
	return false
}

// holdsTrue is true when x, or a value walk visits under it, is true.
func holdsTrue(x ast.Value) bool {
	switch v := x.(type) {
	case ast.Boolean:
		return bool(v)
	case ast.Object:
		return v.Until(func(_, m *ast.Term) bool { return holdsTrue(m.Value) })
	case *ast.Array:
		return v.Until(func(m *ast.Term) bool { return holdsTrue(m.Value) })
	case ast.Set:
		return v.Until(func(m *ast.Term) bool { return holdsTrue(m.Value) })
	}
	return false
}

// truthy is true when t is defined and not false, as a term that is the whole
// of an expression of Rego is.
func truthy(t *ast.Term) bool {
	if t == nil {
		return false
	}
	b, isBool := t.Value.(ast.Boolean)
	return !isBool || bool(b)
}

// isTrue is true when v is true, as v.Compare(ast.Boolean(true)) == 0 is.
func isTrue(v ast.Value) bool {
	b, isBool := v.(ast.Boolean)
	return isBool && bool(b)
}

// isAttrs is true when space is "attrs", as a comparison of its value to
// the string's is, without boxing a string for the comparison.
func isAttrs(space *ast.Term) bool {
	s, isString := space.Value.(ast.String)
	return isString && s == "attrs"
}

func isNull(t *ast.Term) bool {
	_, null := t.Value.(ast.Null)
	return null
}
