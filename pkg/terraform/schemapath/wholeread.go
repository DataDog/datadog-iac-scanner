/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package schemapath

import (
	"fmt"
	"slices"

	"github.com/open-policy-agent/opa/v1/ast"
)

// wholeReads returns the reads of module and of its own functions, not of
// library, of a whole collection where a member may decide (codeWholeRead):
// a value or fields read other than as sizedTerms has it. The library alone
// has none.
func (c *checker) wholeReads(module, library *ast.Module) []Problem {
	if library == nil && module.Package != nil && module.Package.Path.Equal(policyRef) {
		return nil
	}
	sized := sizedTerms(module)
	seen := map[string]bool{}
	var out []Problem
	for i := range c.reads {
		r := &c.reads[i]
		if !r.wholeOfRule(library) || sized[locKey(r.src.Location)] {
			continue
		}
		for _, ts := range typeSchemas(r.typ) {
			if !collectionAt(ts.block, r.path) {
				continue
			}
			k := fmt.Sprintf("%v %s %s", r.src.Location, r.typ, format(r.path))
			if !seen[k] {
				seen[k] = true
				out = append(out, Problem{Location: r.src.Location, Type: r.typ, Path: format(r.path), Code: codeWholeRead,
					Reason: "a read of a whole collection is unknown when any member is: read its members " +
						"(some_keys, then value of each), or the fields the rule needs (fields)"})
			}
			break
		}
	}
	return out
}

// wholeOfRule reports whether r reads a whole value, resolved and located, in
// the rule rather than in library.
func (r *read) wholeOfRule(library *ast.Module) bool {
	if !r.whole || r.unresolved || r.opaque || r.src == nil || r.src.Location == nil {
		return false
	}
	return library == nil || library.Package.Location == nil || r.src.Location.File != library.Package.Location.File
}

// sizedTerms are the terms of module whose whole value is what decides: a
// collection found equal to an empty one or a scalar, counted to bound it from
// above, tested for a member under not, the domain of every, or bound to a
// variable used only so. Each asks of every member, so an unknown member
// leaves the answer unknown. Any other use of a collection, a count bounded
// from below or bound to a variable included, may be answered by known
// members: count(dd.some_keys(...)) > 1 is true with two of them.
func sizedTerms(module *ast.Module) map[string]bool {
	s := sized{}
	ast.WalkExprs(module, s.boundedCount)
	ast.WalkExprs(module, s.negatedOrEvery)
	ast.WalkBodies(module, s.boundOnlyToSize)
	ast.WalkExprs(module, s.compared)
	return s
}

// sized collects the locations (locKey) of the terms sizedTerms returns.
type sized map[string]bool

// add adds t and, for a call, its operands: a read is made at its path
// operand (read.src).
func (s sized) add(t *ast.Term) {
	if t.Location != nil {
		s[locKey(t.Location)] = true
	}
	if call, ok := t.Value.(ast.Call); ok {
		for _, a := range call[1:] {
			if a.Location != nil {
				s[locKey(a.Location)] = true
			}
		}
	}
}

// locKey is the file, row and column of loc: two terms on one line are two.
func locKey(loc *ast.Location) string {
	return fmt.Sprintf("%s:%d:%d", loc.File, loc.Row, loc.Col)
}

// addCalls adds the calls of x, but those whose result is indexed, where a
// part of it decides, and those in a comprehension, which reads each member.
// It is applied to the domain of every.
func (s sized) addCalls(x any) {
	ast.WalkTerms(x, func(t *ast.Term) bool {
		switch t.Value.(type) {
		case ast.Ref, *ast.ArrayComprehension, *ast.SetComprehension, *ast.ObjectComprehension:
			return true
		case ast.Call:
			s.add(t)
		}
		return false
	})
}

// boundedCount adds what an expression of its own counts to bound it from
// above (upperBounds): count(x) == 0 asks whether x is empty. Only what is
// counted: count(json.filter(dd.value(...), ...)) reads the members it
// filters.
func (s sized) boundedCount(e *ast.Expr) bool {
	if ops, ok := e.Terms.([]*ast.Term); ok {
		for _, c := range upperBounds(ops, e.Negated) {
			s.add(c.Value.(ast.Call)[1])
		}
	}
	return false
}

// comprehension is the head and the body of the set or array comprehension t.
func comprehension(t *ast.Term) (head *ast.Term, body ast.Body, ok bool) {
	switch c := t.Value.(type) {
	case *ast.SetComprehension:
		return c.Term, c.Body, true
	case *ast.ArrayComprehension:
		return c.Term, c.Body, true
	}
	return nil, nil, false
}

// someDomain is the collection the declaration some x in d, or some k, x in d,
// of e iterates.
func someDomain(e *ast.Expr) *ast.Term {
	sd, ok := e.Terms.(*ast.SomeDecl)
	if !ok || len(sd.Symbols) != 1 {
		return nil
	}
	call, ok := sd.Symbols[0].Value.(ast.Call)
	if !ok {
		return nil
	}
	return memberCollection(call)
}

// boundsOnly reports whether the operands of a comparison use the variable v
// only in counts it bounds from above that count all of v (countsAll), one at
// least.
func boundsOnly(operands, bounds []*ast.Term, v ast.Var) bool {
	counted := false
	for _, o := range operands {
		switch {
		case slices.Contains(bounds, o) && countsAll(o.Value.(ast.Call)[1], v):
			counted = true
		case usesVar(o, v):
			return false
		}
	}
	return counted
}

// countsAll reports whether arg, what a count bounded from above counts, is
// the variable v or a comprehension that uses v only to iterate it.
func countsAll(arg *ast.Term, v ast.Var) bool {
	vt := ast.NewTerm(v)
	if arg.Equal(vt) {
		return true
	}
	head, body, ok := comprehension(arg)
	if !ok || usesVar(head, v) {
		return false
	}
	iterates := false
	for _, e := range body {
		if d := someDomain(e); d != nil && d.Equal(vt) {
			iterates = true
		} else if usesVar(e, v) {
			return false
		}
	}
	return iterates
}

// negatedOrEvery adds the collection a negated membership tests, and the
// calls of the domain of every: each asks of every member. Another negated
// expression asks of what it selects, as not object.get(tags, "Owner", false)
// asks of one tag.
func (s sized) negatedOrEvery(e *ast.Expr) bool {
	if ops, ok := e.Terms.([]*ast.Term); ok && e.Negated {
		if c := memberCollection(ops); c != nil {
			s.add(c)
		}
	}
	if ev, ok := e.Terms.(*ast.Every); ok {
		s.addCalls(ev.Domain)
	}
	return false
}

// compared adds a term compared with an empty collection, or found equal to a
// scalar, which a collection never is.
func (s sized) compared(e *ast.Expr) bool {
	ops, ok := e.Terms.([]*ast.Term)
	if !ok || len(ops) != 3 {
		return false
	}
	if compareOp(ops) == opEqual && !e.Negated {
		if emptyTerm(ops[2]) || scalarTerm(ops[2]) {
			s.add(ops[1])
		} else if emptyTerm(ops[1]) || scalarTerm(ops[1]) {
			s.add(ops[2])
		}
	}
	return false
}

// upperBounds are the count calls of the comparison ops that it bounds from
// above, which only every member of what is counted can answer: count(x) ==
// y, < y, <= y, the same with the sides swapped, and, negated (negated),
// count(x) > y, >= y, != y. Both counts of count(x) == count(y) are bounded.
// A lower bound, count(x) > 1, is answered by known members.
func upperBounds(ops []*ast.Term, negated bool) []*ast.Term {
	if len(ops) != 3 {
		return nil
	}
	op := compareOp(ops)
	var out []*ast.Term
	if isCountCall(ops[1]) && boundOps[negated][op] {
		out = append(out, ops[1])
	}
	if isCountCall(ops[2]) && boundOps[negated][mirrored[op]] {
		out = append(out, ops[2])
	}
	return out
}

// boundOps are the comparisons of count(x), on the left, that bound it from
// above, and, negated (true), those whose negation does.
var boundOps = map[bool]map[string]bool{
	false: {opEqual: true, opLt: true, opLte: true},
	true:  {opGt: true, opGte: true, opNeq: true},
}

// compareOp is the operator of the call ops: equal for a unification x = y
// of two terms neither of which is a variable, which compares them as x == y
// does. A unification with a variable may bind it, so it is left as it is.
func compareOp(ops []*ast.Term) string {
	op := ops[0].String()
	if op == opEq && len(ops) == 3 && !isVar(ops[1]) && !isVar(ops[2]) {
		return opEqual
	}
	return op
}

// isVar reports whether t is a variable.
func isVar(t *ast.Term) bool {
	_, ok := t.Value.(ast.Var)
	return ok
}

// mirrored is the comparison with its sides swapped.
var mirrored = map[string]string{opGt: opLt, opLt: opGt, opGte: opLte, opLte: opGte, opEqual: opEqual, opNeq: opNeq}

// isCountCall reports whether t is a call of count with one argument.
func isCountCall(t *ast.Term) bool {
	c, ok := t.Value.(ast.Call)
	return ok && len(c) == 2 && c[0].String() == opCount
}

// memberCollection is the collection the membership ops tests: x of "a" in x
// or k, "a" in x.
func memberCollection(ops []*ast.Term) *ast.Term {
	switch ops[0].String() {
	case opMember:
		if len(ops) == 3 {
			return ops[2]
		}
	case opKeyedMember:
		if len(ops) == keyedMember {
			return ops[keyedMember-1]
		}
	}
	return nil
}

// boundOnlyToSize adds a call bound to a variable that the body uses only in
// a negated expression, as the domain of every, counted, or compared with an
// empty collection.
func (s sized) boundOnlyToSize(b ast.Body) bool {
	for _, e := range b {
		ops, ok := e.Terms.([]*ast.Term)
		if !ok || len(ops) != 3 || e.Negated || (ops[0].String() != opAssign && ops[0].String() != opEq) {
			continue
		}
		v, ok := ops[1].Value.(ast.Var)
		if _, call := ops[2].Value.(ast.Call); !ok || !call {
			continue
		}
		only, asked := true, false
		for _, u := range b {
			if u == e || !usesVar(u, v) {
				continue
			}
			asked = true
			only = only && sizeUse(u, v)
		}
		if only && asked {
			s.add(ops[2])
		}
	}
	return false
}

// sizeUse reports whether the expression u uses the variable v only to ask of
// every member of its value.
func sizeUse(u *ast.Expr, v ast.Var) bool {
	if ev, ok := u.Terms.(*ast.Every); ok {
		return ev.Domain.Equal(ast.NewTerm(v)) && !usesVar(ev.Body, v)
	}
	us, ok := u.Terms.([]*ast.Term)
	if !ok {
		return false
	}
	if bounds := upperBounds(us, u.Negated); len(bounds) > 0 {
		return boundsOnly(us[1:], bounds, v)
	}
	if u.Negated {
		c := memberCollection(us)
		return c != nil && c.Equal(ast.NewTerm(v)) && !usesVar(ast.NewArray(us[1:len(us)-1]...), v)
	}
	return len(us) == 3 && comparedEmpty(us, v)
}

// comparedEmpty reports whether the call us of equal, or of the unification
// of v, which is bound, finds the variable v equal to an empty collection.
func comparedEmpty(us []*ast.Term, v ast.Var) bool {
	vt := ast.NewTerm(v)
	op := us[0].String()
	return (op == opEqual || op == opEq) && ((us[1].Equal(vt) && emptyTerm(us[2])) || (us[2].Equal(vt) && emptyTerm(us[1])))
}

// emptyTerm reports whether t is an empty array, set or object.
func emptyTerm(t *ast.Term) bool {
	_, null := t.Value.(ast.Null)
	return !null && isEmpty(t)
}

// scalarTerm reports whether t is a string, a number, a boolean or null.
func scalarTerm(t *ast.Term) bool {
	switch t.Value.(type) {
	case ast.String, ast.Number, ast.Boolean, ast.Null:
		return true
	}
	return false
}

func usesVar(x any, v ast.Var) bool {
	uses := false
	ast.WalkVars(x, func(y ast.Var) bool {
		uses = uses || y == v
		return uses
	})
	return uses
}
