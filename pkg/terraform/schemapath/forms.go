/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package schemapath

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/types"
	"github.com/zclconf/go-cty/cty"

	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/schema"
)

// The forms check is the half of the checker that keeps a results rule from
// concluding from a value it does not know. A value may be unknown, and
// data.datadog.scoped leaves an unknown undefined, so a form that is true
// when its operand is undefined, empty or lacks members raises a finding on
// a value that may be set. Each term that reads resources is one of two
// kinds:
//
//   - certain: undefined unless all it reads is known, and exact when
//     defined: value, keys, instances, absent, present, starts_with,
//     ends_with, fields and the candidates of links, a resource of
//     instances, its id and type, a builtin over certain scalars;
//   - partial: it may be defined while it lacks unknown members, or hold
//     null for an unknown element of a list: a value of attrs or computed
//     read as a ref, but an attribute whose schema type is a string, a
//     number or a boolean, input.resources.<type>, the linked of links, a
//     comprehension or a partial set rule whose body reads resources itself.
//
// A positive use of either is sound: it is undefined, so false, when what it
// reads is unknown. The checked forms are those true when an operand is
// undefined or lacks members: not, a rule's else or default used as a
// value, count compared other than as one that only grows, a set difference,
// every, !=, a comparison or membership used as a value, an aggregate (a
// builtin whose parameter is not a scalar), and an equality or an order with
// a partial side, whose other side must then be a scalar. A partial operand
// of a checked form is rejected; a certain one passes, since OPA evaluates
// the operands of a call or a comparison before the form, so the form is
// undefined when they are (TestOPALiftsOperands). A function of the module or
// of the shared library is checked at each call, with its parameters what
// the caller passes, as the paths are.

// taint is what a term reads.
type taint uint8

const (
	pure    taint = iota // reads no resource
	certain              // reads resources; undefined unless known, exact when defined
	partial              // reads resources; may be defined and lack unknown members
)

// class is what the forms check knows of a term.
type class struct {
	t taint
	// handle is one resource; handles a collection of them, partial for
	// input.resources[t] and certain for instances(t).
	handle, handles bool
	// links is the answer of links; cand its candidates, linked its linked.
	links, cand, linked bool
	num, scalar         bool
	// cmpElem is set on a collection written out with a comparison over
	// resources as a member, fbElem with a fallback as one.
	cmpElem, fbElem bool
	// empty is null, [], {} or set(); lit is the ground term.
	empty bool
	lit   *ast.Term
	// unk is a term the check cannot follow.
	unk bool
	// elem is what a member of a built collection holds, fields what each
	// field of an object of known keys holds, items each item of an array
	// written out.
	elem   *class
	fields map[string]class
	items  []class
	// raw is a value of a resource's attrs or computed, read as a ref: a list
	// element may be null for an unknown one.
	raw bool
	// bare is a ref that is undefined when what it reads is unknown, which
	// OPA does not evaluate before == under not: not ref == x is true then.
	bare bool
	// fb are the constants of the else or default of a rule that stand for
	// an unknown, and fbOpen one that is not a constant.
	fb     []*ast.Term
	fbOpen bool
	// cmp are the operands of a comparison or membership used as a value;
	// count the operand of count.
	cmp   []class
	count *class
	// gated is set on the value of a call whose callee reads resources itself.
	gated bool
	// ignored are the keys, lower case, at which the value of known_but, or
	// an object under it, may lack an unknown member.
	ignored []string
}

func (a *class) bad() bool { return a.t == partial || a.unk || len(a.fb) > 0 || a.fbOpen }

// unsure is bad, or a term that may stand for what it does not show: the
// answer of links, a partial collection of resources.
func (a *class) unsure() bool {
	return a.bad() || a.links || (a.handles && a.t == partial) || len(a.ignored) > 0
}

// by is test of a, or, for an object of known fields, of any of its fields:
// such an object lacks what its fields lack, and a field that may be left
// out is bare, which a read of it tells (clsSteps).
func (a *class) by(test func(*class) bool) bool {
	if a.fields == nil || a.unk {
		return test(a)
	}
	for k := range a.fields {
		if f := a.fields[k]; f.by(test) {
			return true
		}
	}
	return false
}

// lacks is a term that may lack its unknown members: partial, or a value of
// known_but.
func (a *class) lacks() bool { return a.t == partial || len(a.ignored) > 0 }

//nolint:gocyclo,gocritic // one line per field of a class, a value the forms check builds
func join(a, b class) class {
	o := a
	o.t = max(a.t, b.t)
	o.handle, o.handles, o.links = a.handle || b.handle, a.handles || b.handles, a.links || b.links
	o.cand, o.linked = a.cand || b.cand, a.linked || b.linked
	o.num, o.empty, o.scalar = a.num && b.num, a.empty && b.empty, a.scalar && b.scalar
	if a.lit == nil || b.lit == nil || !a.lit.Equal(b.lit) {
		o.lit = nil
	}
	o.unk, o.fbOpen, o.gated, o.raw = a.unk || b.unk, a.fbOpen || b.fbOpen, a.gated || b.gated, a.raw || b.raw
	o.fb = append(slices.Clip(a.fb), b.fb...)
	o.ignored = append(slices.Clip(a.ignored), b.ignored...)
	if o.cmp == nil {
		o.cmp = b.cmp
	}
	if o.count == nil {
		o.count = b.count
	}
	o.fields = nil
	if a.fields != nil && b.fields != nil {
		o.fields = maps.Clone(a.fields)
		for k := range b.fields {
			if x, ok := o.fields[k]; ok {
				o.fields[k] = join(x, b.fields[k])
			} else {
				o.fields[k] = b.fields[k]
			}
		}
	}
	o.elem = nil
	if a.elem != nil && b.elem != nil {
		e := join(*a.elem, *b.elem)
		o.elem = &e
	}
	o.items = nil
	return o
}

// key identifies a class by all its fields, for the calls the checker has
// checked: a call whose arguments differ in any is checked again.
func (a *class) key() string {
	if a == nil {
		return "?"
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "%d%t%t%t%t%t%t%t%t%t%t%t%t%v%t%t%v%t%t%t", a.t, a.handle, a.handles, a.links, a.cand, a.linked, a.num, a.scalar,
		a.cmpElem, a.fbElem, a.empty, a.unk, a.raw, a.lit, a.bare, a.gated, a.fb, a.fbOpen, a.cmp != nil, a.fields != nil)
	fmt.Fprintf(&sb, "%v", a.ignored)
	for i := range a.cmp {
		sb.WriteString("<" + a.cmp[i].key() + ">")
	}
	if a.count != nil {
		sb.WriteString("#" + a.count.key())
	}
	if a.elem != nil {
		sb.WriteString("[" + a.elem.key() + "]")
	}
	for _, k := range slices.Sorted(maps.Keys(a.fields)) {
		f := a.fields[k]
		sb.WriteString("{" + k + ":" + f.key() + "}")
	}
	for i := range a.items {
		sb.WriteString("(" + a.items[i].key() + ")")
	}
	return sb.String()
}

// form is a checked form the check rejects, at a term of the module.
type form struct {
	loc            *ast.Location
	name, reason   string
	code, via, txt string
}

// formsState is what the forms check records while the checker walks a
// results rule and the functions it calls.
type formsState struct {
	// on is set while the checker walks what a results rule evaluates, and
	// record while it checks the expressions of a body, not while it binds
	// their variables, which it does again once they are all bound.
	on, record bool
	// gate is set when a resource is read since it was last cleared.
	gate bool
	// bare are the refs that read a field that may be left out, a bare field
	// or one at a key known_but ignores, since it was last cleared.
	bare map[string]bool
	// libSite is the call, in the module, of the function of the library
	// being checked: a form in the library is reported there.
	libSite *ast.Term
	// binds are the expressions x = y that bind a variable.
	binds map[*ast.Expr]bool
	sites map[string]*siteState
	order []string
}

type siteState struct {
	f  form
	ok bool
}

// reject records the form name at term at, rejected for reason unless ok,
// with the code of its diagnostic. A form is accepted at a place until one
// walk rejects it.
func (c *checker) reject(name string, at *ast.Location, text string, ok bool, reason string) {
	c.rejectCode(codeUnknown, name, at, text, ok, reason)
}

func (c *checker) rejectCode(code, name string, at *ast.Location, text string, ok bool, reason string) {
	if !c.fs.on || !c.fs.record || at == nil {
		return
	}
	via := ""
	if c.fs.libSite != nil && c.cur == c.lib {
		via = fmt.Sprintf(" (in %s at %s:%d)", strings.Join(c.via, " → "), at.File, at.Row)
		at = c.fs.libSite.Location
	}
	k := at.String() + " " + code + " " + name + via
	s := c.fs.sites[k]
	if s == nil {
		s = &siteState{f: form{loc: at, name: name, code: code, via: via, txt: text}, ok: true}
		c.fs.sites[k] = s
		c.fs.order = append(c.fs.order, k)
	}
	if !ok && s.ok {
		s.ok, s.f.reason = false, reason
	}
}

// forms returns the rejected forms, in the order they were first seen.
func (c *checker) forms() []Problem {
	var out []Problem
	for _, k := range c.fs.order {
		s := c.fs.sites[k]
		if s.ok {
			continue
		}
		text := strings.Join(strings.Fields(s.f.txt), " ")
		out = append(out, Problem{Location: s.f.loc, Code: s.f.code, Path: text, Reason: s.f.reason + s.f.via})
	}
	return out
}

// guard makes certain a raw variable body passes, outside a negation, to a
// builtin whose parameter there is a string, number or boolean, or to a test
// of one of these types that is the expression itself: a raw value that is
// one is not the null of an unknown element. A value of known_but asserted an
// array by is_array, the expression itself, lacks no element: only its
// members may lack theirs.
//
//nolint:gocyclo // a walk of the calls of each expression of a body
func guard(vars env, body ast.Body) {
	for _, e := range body {
		terms, ok := e.Terms.([]*ast.Term)
		if e.Negated || !ok {
			continue
		}
		var visit func(call ast.Call, top bool)
		visit = func(call ast.Call, top bool) {
			op := call[0].String()
			decl := ast.BuiltinMap[op]
			typeTest := top && (op == opIsString || op == opIsNumber || op == opIsBoolean)
			for i, a := range call[1:] {
				switch x := a.Value.(type) {
				case ast.Var:
					b, ok := vars[x]
					switch {
					case !ok || b.cl == nil:
					case b.cl.raw && b.cl.t == partial && (scalarParam(decl, i) || typeTest):
						b.cl = &class{t: certain, scalar: true}
						vars[x] = b
					case top && op == "is_array" && len(b.cl.ignored) > 0 && b.cl.t == certain && b.cl.elem == nil:
						e := *b.cl
						b.cl = &class{t: certain, elem: &e}
						vars[x] = b
					}
				case ast.Call:
					visit(x, false)
				}
			}
		}
		visit(ast.Call(terms), true)
	}
}

// groundClass is what a ground term holds: its members and fields.
func groundClass(t *ast.Term) class {
	o := class{lit: t, empty: isEmpty(t)}
	var members []*ast.Term
	switch v := t.Value.(type) {
	case ast.String, ast.Boolean:
		o.scalar = true
		return o
	case ast.Number:
		o.scalar, o.num = true, true
		return o
	case *ast.Array, ast.Set:
		members, _ = membersOf(t)
	case ast.Object:
		o.fields = map[string]class{}
		v.Foreach(func(k, x *ast.Term) {
			members = append(members, x)
			if s, ok := k.Value.(ast.String); ok {
				o.fields[string(s)] = groundClass(x)
			}
		})
	default:
		return o
	}
	if len(members) > 0 {
		e := groundClass(members[0])
		for _, m := range members[1:] {
			e = join(e, groundClass(m))
		}
		o.elem = &e
	}
	return o
}

// elemOf is what a member of d holds.
func elemOf(d *class) class {
	switch {
	case d == nil:
		return class{unk: true}
	case d.handles:
		return class{t: certain, handle: true}
	case d.links || d.handle:
		return class{t: partial}
	case d.lit != nil:
		return class{}
	case d.elem != nil:
		return *d.elem
	}
	// a member of the value of known_but lacks what it lacks
	return class{t: d.t, unk: d.unk, raw: d.raw, ignored: d.ignored}
}

// keyOf is what a key of d holds.
func keyOf(d *class) class {
	if d == nil {
		return class{unk: true, scalar: true}
	}
	if d.t == pure && !d.unk {
		return class{scalar: true}
	}
	return class{t: certain, unk: d.unk, scalar: true}
}

// formBody checks the expressions of body, whose variables vars binds.
func (c *checker) formBody(vars env, body ast.Body) {
	for _, e := range body {
		c.formExpr(vars, e)
	}
}

var compareOps = map[string]bool{opEqual: true, opNeq: true, opLt: true, opGt: true, opLte: true, opGte: true}

//nolint:gocyclo // a dispatch over the forms of an expression
func (c *checker) formExpr(vars env, e *ast.Expr) {
	if e.Negated {
		c.formNot(vars, e)
		return
	}
	switch t := e.Terms.(type) {
	case *ast.Every:
		d := c.cls(vars, t.Domain)
		ok := !d.unsure() && (!d.handle || d.t == pure)
		c.reject("every", e.Location, e.String(), ok, "every over a domain that is not certain is true when it lacks the members "+
			"that are unknown: iterate dd.value(…), dd.keys(…), dd.instances(…) or links(…).candidates")
		if d.linked {
			c.rejectCode(codeCandidates, "every-linked", t.Domain.Location, t.Domain.String(), false,
				"this asserts every target in links(…).linked, which holds when no link is known")
		}
		for _, inner := range c.bindElement(vars, t.Key, t.Value, t.Domain) {
			for _, body := range c.scope(inner, t.Body) {
				c.formBody(body, t.Body)
			}
		}
	case *ast.SomeDecl:
		for _, s := range t.Symbols {
			if call, ok := s.Value.(ast.Call); ok && len(call) >= 3 {
				domain := call[len(call)-1]
				if d := c.cls(vars, domain); d.cand {
					c.rejectCode(codeCandidates, "candidates", domain.Location, domain.String(), false, candidatesReason)
				}
			}
		}
	case []*ast.Term:
		switch {
		case len(t) == 3 && e.IsAssignment():
			c.cls(vars, t[2])
			return
		case len(t) == 3 && e.IsEquality() && c.fs.binds[e]:
			if _, isVar := t[1].Value.(ast.Var); isVar {
				c.cls(vars, t[2])
			} else {
				c.cls(vars, t[1])
			}
			return
		case len(t) == 3 && e.IsEquality():
			c.formCompare(e, opEqual, c.cls(vars, t[1]), c.cls(vars, t[2]))
			return
		case len(t) == 3 && isOperator(t[0], walkRef):
			if x := c.cls(vars, t[1]); x.links || x.cand {
				c.rejectCode(codeCandidates, "walk", t[1].Location, t[1].String(), false, candidatesReason)
			}
			return
		case len(t) == 3 && compareOps[t[0].String()]:
			c.formCompare(e, t[0].String(), c.cls(vars, t[1]), c.cls(vars, t[2]))
			return
		}
		ct := ast.CallTerm(t...)
		ct.Location = e.Location
		x := c.cls(vars, ct)
		c.formAlone(e, &x)
	case *ast.Term:
		x := c.cls(vars, t)
		c.formAlone(e, &x)
	}
}

// formAlone checks an expression that is a term alone: a rule whose else or
// default gives a truthy value when what it reads is unknown is true then.
func (c *checker) formAlone(e *ast.Expr, i *class) {
	if len(i.fb) == 0 && !i.fbOpen {
		return
	}
	ok := !i.fbOpen
	for _, f := range i.fb {
		ok = ok && f.Equal(ast.BooleanTerm(false))
	}
	c.reject("fallback", e.Location, e.String(), ok, "a rule whose else or default gives a value that is not false when what it reads is "+
		"unknown is true then: give no else or default, or make it false")
}

func isLit(t *ast.Term, v ast.Value) bool { return t != nil && t.Value.Compare(v) == 0 }

//nolint:gocyclo,gocritic // a dispatch over the forms of a comparison of two classes
func (c *checker) formCompare(e *ast.Expr, op string, a, b class) {
	at, text := e.Location, e.String()
	if a.count != nil || b.count != nil {
		cnt, o, left := a, b, true
		if a.count == nil {
			cnt, o, left = b, a, false
		}
		ok := !cnt.count.unsure()
		zero, one := isLit(o.lit, ast.Number("0")), isLit(o.lit, ast.Number("1"))
		// A count that only grows when the unknown members are known: the
		// comparison stays true.
		monotone := (op == opGt && left && zero) || (op == opLt && !left && zero) || (op == opGte && left && one) ||
			(op == opLte && !left && one) || (op == opNeq && zero)
		c.reject(opCount, at, text, ok || monotone, "a count of a collection that may lack its unknown members, compared other than "+
			"count(x) > 0: count a certain collection (dd.value(…), dd.keys(…), dd.instances(…), links(…).candidates)")
		return
	}
	if len(a.fb) > 0 || len(b.fb) > 0 || a.fbOpen || b.fbOpen {
		f, o := a, b
		if len(a.fb) == 0 && !a.fbOpen {
			f, o = b, a
		}
		ok := op == opEqual && !f.fbOpen && o.lit != nil
		for _, x := range f.fb {
			ok = ok && !x.Equal(o.lit)
		}
		c.reject("fallback", at, text, ok, "a rule whose else or default stands for an unknown value, compared to that value or by "+op+
			": compare it with == to a constant its else and default never give")
		return
	}
	if op == opEqual && (isLit(a.lit, ast.Boolean(false)) || isLit(b.lit, ast.Boolean(false))) {
		x := a
		if isLit(a.lit, ast.Boolean(false)) {
			x = b
		}
		ok := !x.unk
		for i := range x.cmp {
			ok = ok && !x.cmp[i].unsure()
		}
		c.reject("eqfalse", at, text, ok, "a comparison or membership over a term that may lack its unknown members, compared to false, "+
			"is true when it lacks them: compare certain terms")
		return
	}
	if op == opEqual && (a.empty || b.empty) {
		x := a
		if a.empty {
			x = b
		}
		ok := !x.bad() && !x.handles && !x.bare && len(x.ignored) == 0
		c.reject("eqempty", at, text, ok, "a term that may lack its unknown members compared to null or an "+
			"empty collection: ask dd.absent(…), or compare dd.value(…) or dd.keys(…)")
		return
	}
	if op == opNeq {
		// x != null is false on the null that stands for an unknown element.
		nullSide := isLit(a.lit, ast.Null{}) || isLit(b.lit, ast.Null{})
		ok := nullSide || (!a.bad() && !b.bad() && !a.handles && !b.handles && (!a.lacks() || b.scalar) && (!b.lacks() || a.scalar))
		c.reject(opNeq, at, text, ok, "!= over a term that may lack its unknown members, or hold null for one, is true then: compare "+
			"certain terms, as v := dd.value(…) then v != …")
		return
	}
	if a.lacks() || b.lacks() || a.unk || b.unk {
		x, o := a, b
		if b.lacks() || b.unk {
			x, o = b, a
		}
		// A partial collection equals no scalar, and a raw scalar is exact:
		// only a scalar on the other side is sound.
		name := "eqcoll"
		if op != opEqual {
			name = "order"
		}
		c.reject(name, at, text, !x.unk && !o.unk && o.scalar, op+" of a term that may lack its unknown members with a collection or "+
			"another such term: compare certain terms, or compare it to a scalar")
	}
}

// formNot checks a negation: each operand that reads resources must be
// certain, and a negated call of a function of the module or of the library
// must not read resources but through certain arguments.
//
//nolint:gocyclo // a dispatch over the forms of a negation
func (c *checker) formNot(vars env, e *ast.Expr) {
	at, text := e.Location, e.String()
	const why = "not is true when what it negates is undefined, as it is when what it reads is unknown"
	switch t := e.Terms.(type) {
	case *ast.Term:
		i := c.cls(vars, t)
		v, isVar := t.Value.(ast.Var)
		b, bound := vars[v]
		ok := (isVar && bound && b.cl != nil && !i.unk) || (i.t == pure && !i.unk && !i.gated)
		c.reject("not", at, text, ok, why+": negate a comparison of certain terms, ask dd.absent(…), or ask whether "+
			"v := dd.value(…) is outside a constant set with not v in {…}")
	case []*ast.Term:
		call := ast.Call(t)
		if c.function(call) != "" {
			for _, a := range t[1:] {
				c.cls(vars, a)
			}
			c.reject("not", at, text, false, why+": a function of data.datadog.scoped is undefined when it does not know")
			return
		}
		ok := true
		eq := call[0].String() == opEqual || call[0].String() == opEq
		_, _, _, isFn := c.callee(call)
		for _, a := range t[1:] {
			x := c.cls(vars, a)
			ok = ok && !x.by(func(f *class) bool {
				// a function is checked with what it is passed: one that reads
				// a field that may be left out is gated
				return f.bad() || f.links || (f.handles && f.t == partial) || !isFn && (len(f.ignored) > 0 || eq && f.bare)
			})
		}
		if isFn {
			ct := ast.CallTerm(t...)
			ct.Location = e.Location
			r := c.cls(vars, ct)
			c.reject("not", at, text, ok && !r.gated && r.t != partial && !r.unk, why+": a function that reads resources itself, or that "+
				"is passed a term that may lack its unknown members, is undefined then: negate a comparison of certain terms")
			return
		}
		c.reject("not", at, text, ok, why+": negate a comparison of certain terms, or ask whether v := dd.value(…) is outside "+
			"a constant set with not v in {…}")
	default:
		c.reject("not", at, text, false, why)
	}
}

// cls is what term holds, for the forms check. It checks the forms in term:
// the calls of builtins, collections and comprehensions.
//
//nolint:gocyclo // a dispatch over the kinds of term
func (c *checker) cls(vars env, term *ast.Term) class {
	switch v := term.Value.(type) {
	case ast.Null:
		return class{empty: true, lit: term}
	case ast.Boolean, ast.String:
		return class{lit: term, scalar: true}
	case ast.Number:
		return class{lit: term, num: true, scalar: true}
	case ast.Var:
		if v.IsWildcard() {
			return class{}
		}
		if b, ok := vars[v]; ok {
			if b.cl == nil {
				return class{unk: true}
			}
			return *b.cl
		}
		return c.clsName(vars, term, c.cur, string(v), nil, 0)
	case ast.Ref:
		return c.clsRef(vars, term, v)
	case ast.Call:
		return c.clsCall(vars, term, v)
	case *ast.Array:
		var terms []*ast.Term
		v.Foreach(func(x *ast.Term) { terms = append(terms, x) })
		return c.clsCollection(vars, term, terms, true)
	case ast.Set:
		return c.clsCollection(vars, term, v.Slice(), false)
	case ast.Object:
		var o class
		o.empty = v.Len() == 0
		o.fields = map[string]class{}
		v.Foreach(func(k, x *ast.Term) {
			xi := c.cls(vars, x)
			o = joinElem(joinElem(o, c.cls(vars, k)), xi)
			if ks, ok := k.Value.(ast.String); ok && o.fields != nil {
				o.fields[string(ks)] = xi
			} else {
				o.fields = nil
			}
		})
		if ast.IsConstant(v) {
			o = groundClass(term)
		}
		return c.noCmpMember(term, &o)
	case *ast.ArrayComprehension:
		return c.clsComp(vars, v.Body, v.Term)
	case *ast.SetComprehension:
		return c.clsComp(vars, v.Body, v.Term)
	case *ast.ObjectComprehension:
		o := c.clsComp(vars, v.Body, v.Key, v.Value)
		o.fields = c.compFields(vars, v)
		return o
	}
	return class{unk: true}
}

func (c *checker) clsCollection(vars env, term *ast.Term, terms []*ast.Term, array bool) class {
	var o class
	o.empty = len(terms) == 0
	var e *class
	for _, x := range terms {
		xi := c.cls(vars, x)
		o = joinElem(o, xi)
		if array {
			o.items = append(o.items, xi)
		}
		if e == nil {
			e = &xi
		} else {
			j := join(*e, xi)
			e = &j
		}
	}
	o.elem = e
	if ast.IsConstant(term.Value) {
		o = groundClass(term)
	}
	return c.noCmpMember(term, &o)
}

func (c *checker) noCmpMember(term *ast.Term, o *class) class {
	c.member(term, o, "collection")
	return *o
}

// member rejects a comparison over resources, or a fallback, as a member of
// a collection or a comprehension, of what: the collection holds false, or
// the fallback, when what they read is unknown.
func (c *checker) member(term *ast.Term, o *class, what string) {
	if o.cmpElem {
		c.reject("cmp", term.Location, term.String(), false, "a comparison over resources used as a member of a "+what+" is false, "+
			"not undefined, when what it reads is unknown: compare in the body")
	}
	if o.fbElem {
		c.reject("fallback", term.Location, term.String(), false, "a rule whose else or default stands for an unknown value, used as "+
			"a member of a "+what+", which holds that value then: use it alone")
	}
	o.cmpElem, o.fbElem = false, false
}

// joinElem joins an element of a collection written out: the collection is
// partial when an element is, certain when one is, and holds a comparison or
// a fallback when one is.
//
//nolint:gocritic // a class is a value the forms check builds
func joinElem(o, x class) class {
	if x.cmp != nil && x.t != pure {
		o.cmpElem = true
	}
	o.t = max(o.t, x.t)
	o.unk, o.raw = o.unk || x.unk, o.raw || x.raw
	if x.handle || x.handles {
		o.t = max(o.t, certain)
	}
	o.fbElem = o.fbElem || len(x.fb) > 0 || x.fbOpen
	o.lit = nil
	return o
}

// clsComp: a comprehension is pure when it reads no resource, certain when
// the domains it iterates and all it reads were bound outside it to certain
// values, and partial when its body reads a resource itself, which drops a
// member when what it reads is unknown, or iterates a partial domain.
//
//nolint:gocyclo // the domains, heads and bindings of a comprehension
func (c *checker) clsComp(outer env, body ast.Body, heads ...*ast.Term) class {
	gate := c.fs.gate
	c.fs.gate = false
	var o class
	var elem *class
	for _, vars := range c.scope(outer, body) {
		c.formBody(vars, body)
		for _, e := range body {
			if s, ok := e.Terms.(*ast.SomeDecl); ok {
				for _, sym := range s.Symbols {
					if call, ok := sym.Value.(ast.Call); ok && len(call) >= 3 {
						d := c.cls(vars, call[len(call)-1])
						o = joinElem(o, class{t: d.t, unk: d.unk})
						if len(d.ignored) > 0 {
							// over a domain that may lack members
							o.t = partial
						}
					}
				}
			}
		}
		for i, h := range heads {
			x := c.cls(vars, h)
			o = joinElem(o, x)
			if i == len(heads)-1 {
				e := x
				if e.t == partial || e.raw {
					e.t = partial
				}
				if elem == nil {
					elem = &e
				} else {
					j := join(*elem, e)
					elem = &j
				}
			}
		}
		for v := range vars {
			if _, was := outer[v]; !was {
				x := class{unk: true}
				if b := vars[v].cl; b != nil {
					x = *b
				}
				o = joinElem(o, class{t: x.t, unk: x.unk})
			}
		}
	}
	inner := c.fs.gate
	c.fs.gate = gate || inner
	if inner {
		o.t = partial
	}
	c.member(heads[len(heads)-1], &o, "comprehension")
	o.lit, o.empty, o.elem, o.raw = nil, false, elem, false
	return o
}

// compFields: {f: v | some f in K; …} over a constant K of strings has the
// fields of K, each what v holds. When the body reads a resource itself, a
// field, even of a constant v, is left out when what it reads is unknown: its
// read is undefined then, which not and object.get do not lift (bare).
//
//nolint:gocyclo // the constant fields of an object comprehension
func (c *checker) compFields(outer env, v *ast.ObjectComprehension) map[string]class {
	kv, ok := v.Key.Value.(ast.Var)
	if !ok {
		return nil
	}
	var names []string
	for _, e := range v.Body {
		sd, ok := e.Terms.(*ast.SomeDecl)
		if !ok {
			continue
		}
		for _, sym := range sd.Symbols {
			call, ok := sym.Value.(ast.Call)
			if !ok || len(call) != 3 || !call[1].Equal(ast.NewTerm(kv)) {
				continue
			}
			d := c.cls(outer, call[2])
			ns, ok := stringsOf(d.lit)
			if !ok {
				return nil
			}
			names = append(names, ns...)
		}
	}
	if names == nil {
		return nil
	}
	gate, rec := c.fs.gate, c.fs.record
	c.fs.gate, c.fs.record = false, false
	var val *class
	for _, vars := range c.scope(outer, v.Body) {
		c.formBody(vars, v.Body)
		x := c.cls(vars, v.Value)
		if val == nil {
			val = &x
		} else {
			j := join(*val, x)
			val = &j
		}
	}
	inner := c.fs.gate
	c.fs.gate, c.fs.record = gate, rec
	if val == nil {
		return nil
	}
	if inner {
		// a field of a constant value too is left out then
		val.t, val.bare = max(val.t, certain), true
	}
	out := map[string]class{}
	for _, n := range names {
		out[n] = *val
	}
	return out
}

// stringsOf returns the strings of a ground collection of strings.
func stringsOf(lit *ast.Term) ([]string, bool) {
	if lit == nil {
		return nil, false
	}
	ts, ok := membersOf(lit)
	if !ok {
		return nil, false
	}
	out := make([]string, 0, len(ts))
	for _, t := range ts {
		s, ok := t.Value.(ast.String)
		if !ok {
			return nil, false
		}
		out = append(out, string(s))
	}
	return out, true
}

// clsName is what the name of a rule of mod, and the steps of ref from from
// under it, hold.
func (c *checker) clsName(vars env, term *ast.Term, mod *moduleInfo, name string, ref ast.Ref, from int) class {
	var base class
	switch t, rules := mod.named(name); {
	case t != nil:
		base = groundClass(t)
	case len(rules) > 0:
		base = c.invoke(vars, term, name, mod, rules, nil).cl
	default:
		return class{unk: true}
	}
	return c.clsSteps(vars, base, ref, from)
}

func (c *checker) clsRef(vars env, term *ast.Term, ref ast.Ref) class {
	var o class
	switch n := c.policyLen(ref); {
	case ref[0].Equal(ast.InputRootDocument):
		c.fs.gate = true
		if len(ref) < 3 || !isString(ref[1], "resources") {
			return class{t: partial}
		}
		c.clsStep(vars, ref[2], &class{})
		o = c.clsSteps(vars, class{t: partial, handles: true}, ref, 3)
	case n > 0 && len(ref) > n:
		s, ok := ref[n].Value.(ast.String)
		if !ok {
			return class{unk: true}
		}
		return c.clsName(vars, term, c.lib, string(s), ref, n+1)
	default:
		o = c.clsSteps(vars, c.cls(vars, ref[0]), ref, 1)
	}
	if o.raw && o.t == partial && c.primitive(vars, term) {
		return class{t: certain, scalar: true, bare: true}
	}
	return o
}

// primitive reports whether term reads, under the attrs of a resource of a
// type the schema has, an attribute or a field whose type is a string, a
// number or a boolean, at its name: such a value is exact when it is defined,
// as the payload leaves out an unknown one and writes no attrs for a type
// whose values may be incomplete. It is bare: compared to null, it may be the
// null of a representative, which absent does not take for absent. An element
// of a list may be the null of an unknown one.
func (c *checker) primitive(vars env, term *ast.Term) bool {
	b, ok := c.resolve(vars, term)
	if !ok || b.kind != value || len(b.alts) == 0 {
		return false
	}
	for _, a := range b.alts {
		if a.opaque || len(a.types) == 0 || len(a.path) == 0 {
			return false
		}
		if _, named := a.path[len(a.path)-1].(string); !named {
			return false
		}
		for _, typ := range a.types {
			res, ok := schema.LookupType(typ)
			if !ok {
				return false
			}
			// the path ends at a value of each name a wildcard takes
			prim, leaves := true, 0
			if walkBlock(res.Block, a.path, false, func(t cty.Type) { prim, leaves = prim && t.IsPrimitiveType(), leaves+1 }) != "" ||
				leaves == 0 || !prim {
				return false
			}
		}
	}
	return true
}

func (c *checker) clsStep(vars env, step *ast.Term, base *class) {
	if v, ok := step.Value.(ast.Var); ok && !v.IsWildcard() {
		if b, bound := vars[v]; !bound || b.cl == nil {
			k := keyOf(base)
			b.cl, b.none = &k, !bound || b.none
			vars[v] = b
		}
	} else if x := c.cls(vars, step); x.cmp != nil && x.t != pure {
		c.reject("cmp", step.Location, step.String(), false, "a comparison over resources used as a key is false, not undefined, when "+
			"what it reads is unknown: compare in the body")
	}
}

// clsSteps is what the steps of ref from from under b hold. A read of a field
// that may be left out is recorded by the ref that reads it (c.fs.bare).
//
//nolint:gocyclo,gocritic // a dispatch over what a step reads; a class is a value
func (c *checker) clsSteps(vars env, b class, ref ast.Ref, from int) class {
	for i, s := range ref[from:] {
		at := ref[:from+i+1].String()
		switch {
		case b.handles:
			c.clsStep(vars, s, &class{})
			b = class{t: certain, handle: true}
		case b.handle:
			switch {
			case isString(s, "attrs") || isString(s, "computed"):
				c.fs.gate = true
				b = class{t: partial, raw: true}
			case isString(s, "id") || isString(s, "type"):
				b = class{t: certain, scalar: true}
			default:
				// a field of the payload the internal-field check reports
				b = class{t: partial}
			}
		case b.fields != nil && isStringTerm(s) && s.Value.Compare(ast.String("")) != 0:
			f, ok := b.fields[string(s.Value.(ast.String))]
			if !ok {
				f = class{t: certain}
			}
			if f.t == partial {
				c.fs.gate = true
			}
			if f.bare {
				c.fs.readBare(at)
			}
			b = f
		case b.links:
			switch {
			case isString(s, "candidates"):
				b = class{t: certain, cand: true, elem: &class{t: certain, scalar: true}}
			case isString(s, "linked"):
				// the ids certainly linked: the set may lack some, each is exact
				b = class{t: partial, linked: true, elem: &class{t: certain, scalar: true}}
			default:
				c.rejectCode(codeCandidates, linksFunction, s.Location, s.String(), false,
					"this reads the answer of links other than by .candidates or .linked, at a literal step")
				b = class{t: partial}
			}
		case b.cand:
			c.rejectCode(codeCandidates, "candidates", s.Location, s.String(), false, candidatesReason)
			c.clsStep(vars, s, &b)
			b = *b.elem
		case b.elem != nil:
			// a member of a built collection, by its key or index
			c.clsStep(vars, s, &b)
			b = *b.elem
		case len(b.ignored) > 0 && isStringTerm(s):
			// an object under the value of known_but lacks the unknown members
			// at the keys it ignores, and one of them may be left out
			ign := b.ignored
			b = class{t: certain, ignored: ign}
			if slices.Contains(ign, strings.ToLower(string(s.Value.(ast.String)))) {
				b = class{t: partial}
				c.fs.readBare(at)
			}
		default:
			c.clsStep(vars, s, &b)
			b = class{t: b.t, unk: b.unk, raw: b.raw, ignored: b.ignored}
		}
	}
	return b
}

const candidatesReason = "this iterates links(…).candidates, every target a reference may point to, so a finding about one may be " +
	"about a target that is not linked: ask whether a target is outside it with not x in …candidates, or iterate linked"

func isStringTerm(t *ast.Term) bool { _, ok := t.Value.(ast.String); return ok }

// certainScoped are the functions of data.datadog.scoped whose answer is
// certain: undefined unless what they read is known, exact when defined.
var certainScoped = map[string]bool{valueFunction: true, keysFunction: true}

//nolint:gocyclo // a dispatch over the functions and builtins a call calls
func (c *checker) clsCall(vars env, term *ast.Term, call ast.Call) class {
	if name := c.function(call); name != "" {
		for _, a := range call[1:] {
			c.cls(vars, a)
		}
		c.fs.gate = true
		switch {
		case name == instancesFunction:
			return class{t: certain, handles: true}
		case name == linksFunction:
			return class{t: certain, links: true}
		case !ruleAPI[name]:
			c.rejectCode(codePayload, "api", term.Location, term.String(), false, fmt.Sprintf("%s is not a function a rule calls: "+
				"ask value, absent, keys, known_but, fields, starts_with, ends_with, present, instances or links, each undefined "+
				"unless it knows", name))
			return class{unk: true}
		case name == fieldsFunction:
			// the fields of names at path that are present, each known; with
			// names that may lack members, it lacks their fields
			fs := map[string]class{}
			if len(call) == fieldsArity {
				// names that are not ground are a problem of Check
				ns, _ := stringsOf(c.cls(vars, call[4]).lit)
				for _, n := range ns {
					fs[n] = class{t: certain}
				}
			}
			return class{t: certain, fields: fs}
		case name == startsFunction || name == endsFunction || name == absentFunction || name == presentFunction:
			return class{t: certain, scalar: true}
		case name == knownButFunction:
			// certain but for the unknown members at the keys it ignores
			ns, ok := stringsOf(c.cls(vars, call[len(call)-1]).lit)
			if !ok || len(ns) == 0 {
				return class{t: partial}
			}
			for i := range ns {
				ns[i] = strings.ToLower(ns[i])
			}
			return class{t: certain, ignored: ns}
		case certainScoped[name]:
			return class{t: certain}
		}
		return class{unk: true}
	}
	if c.isOutput(call) {
		rec := c.fs.record
		c.fs.record = false
		for _, a := range call[1:] {
			c.cls(vars, a)
		}
		c.fs.record = rec
		return class{}
	}
	if name, mod, rules, ok := c.callee(call); ok {
		return c.invoke(vars, term, name, mod, rules, call[1:]).cl
	}
	args := make([]class, len(call)-1)
	for i, a := range call[1:] {
		args[i] = c.cls(vars, a)
	}
	op := call[0].String()
	var all class
	for i := range args {
		all = joinElem(all, args[i])
	}
	switch op {
	case opMember:
		x, set := args[0], args[1]
		if set.cand {
			// x in candidates asks whether x may be linked: a positive use.
			return class{t: all.t, unk: all.unk, cmp: args}
		}
		if len(x.fb) > 0 || x.fbOpen {
			ok := !x.fbOpen && set.lit != nil
			if ok {
				ms, _ := membersOf(set.lit)
				for _, m := range ms {
					for _, f := range x.fb {
						ok = ok && !f.Equal(m)
					}
				}
			}
			c.reject("fallback", term.Location, term.String(), ok, "a rule whose else or default stands for an unknown value, tested "+
				"for membership in a set that holds that value")
		} else if x.lacks() && !x.unk {
			// a partial collection may equal a member it lacks members of
			c.reject("member", term.Location, term.String(), set.elem != nil && set.elem.scalar, "a term that may lack its unknown "+
				"members, tested for membership in a set that may hold collections: test it in a set of scalars")
		}
		return class{t: all.t, unk: all.unk, cmp: args}
	case opEqual, opNeq, opLt, opGt, opLte, opGte, opKeyedMember:
		return class{t: all.t, unk: all.unk, cmp: args}
	case opCount:
		return class{t: all.t, unk: all.unk, num: true, scalar: true, count: &args[0]}
	case "minus":
		if args[0].num || args[1].num || args[0].count != nil || args[1].count != nil {
			c.countArith(term, args)
			return class{t: all.t, unk: all.unk, num: true, scalar: true}
		}
		b := args[1]
		c.reject("minus", term.Location, term.String(), !b.unsure() && !b.handle, "A - B holds what B lacks, so it negates B, and a "+
			"set that may lack its unknown members lacks them: subtract a certain set, a constant or dd.value(…)")
		return class{t: max(args[0].t, b.t), unk: all.unk}
	case "plus", "mul", "div", "rem", "abs", "round":
		c.countArith(term, args)
		return class{t: all.t, unk: all.unk, num: true, scalar: true}
	case "object.union":
		if args[0].fields != nil && args[1].fields != nil {
			fs := maps.Clone(args[0].fields)
			maps.Copy(fs, args[1].fields)
			return class{t: all.t, unk: all.unk, fields: fs}
		}
		// the right operand's keys win: one it lacks shows the left's value
		r := args[1]
		c.reject("agg", term.Location, term.String(), !r.unsure() && !r.handle && !r.handles, "object.union with a right operand "+
			"that may lack its unknown members shows the left's value for them")
		return class{t: all.t, unk: all.unk}
	case "or", "and", "array.concat":
		o := class{t: all.t, unk: all.unk}
		if len(args) == 2 && args[0].elem != nil && args[1].elem != nil {
			e := join(*args[0].elem, *args[1].elem)
			o.elem = &e
		}
		return o
	case "net.cidr_merge", "graph.reachable", "graph.reachable_paths":
		return class{t: all.t, unk: all.unk}
	case opObjectGet:
		o := args[0]
		if k, ok := call[2].Value.(ast.String); ok && o.fields != nil {
			f, has := o.fields[string(k)]
			if !has {
				// a key the object never has: the default is exact
				return args[2]
			}
			c.reject("objget", term.Location, term.String(), !f.bad() && !f.bare, "object.get of a field that may be left out because it is "+
				"unknown gives the default for it")
			if f.t == partial {
				c.fs.gate = true
			}
			return join(f, args[2])
		}
		if k, ok := call[2].Value.(ast.String); ok && len(o.ignored) > 0 && !o.bad() {
			// a key known_but does not ignore is not left out
			ign := slices.Contains(o.ignored, strings.ToLower(string(k)))
			c.reject("objget", term.Location, term.String(), !ign, "object.get of a key at which known_but leaves out an "+
				"unknown member gives the default for it")
			return join(class{t: certain, ignored: o.ignored}, args[2])
		}
		c.reject("objget", term.Location, term.String(), !o.unsure() && !o.handle && !o.handles, "object.get over a value that may "+
			"lack its unknown members gives the default for them: read the field with dd.value(…)")
		return class{t: max(all.t, certain), unk: all.unk}
	}
	if readsNothing[op] {
		if op == "is_null" || op == "type_name" {
			c.reject("typetest", term.Location, term.String(), all.t != partial, "a value that may lack its unknown members may hold "+
				"null for an unknown element: test the type of a certain term, or ask dd.absent(…)")
		}
		if strings.HasPrefix(op, "is_") {
			// a test, false when the value may be the null of an unknown one
			return class{t: all.t, unk: all.unk, cmp: args}
		}
		return class{t: all.t, unk: all.unk}
	}
	decl := ast.BuiltinMap[op]
	if decl == nil {
		// a function no module defines: the compiler rejects the rule
		return class{unk: true}
	}
	for i := range args {
		a := &args[i]
		switch {
		case a.cmp != nil && a.t != pure:
			c.reject("cmp", term.Location, term.String(), false, "a comparison over resources used as a value of "+op+
				" is false, not undefined, when what it reads is unknown: compare in the body")
		case len(a.fb) > 0 || a.fbOpen:
			c.reject("fallback", term.Location, term.String(), false, "the value of a rule's else or default, which stands for an "+
				"unknown, passed to "+op)
		case (a.lacks() || a.unk || a.handle || a.handles || a.links) && !scalarParam(decl, i):
			c.reject("agg", term.Location, term.String(), false, fmt.Sprintf("a term that may lack its unknown members passed to %s, "+
				"which reads it whole: pass a certain term", op))
		}
	}
	o := class{unk: all.unk}
	if all.t != pure {
		o.t = certain
	}
	if decl != nil && decl.Decl != nil && scalarType(decl.Decl.Result()) {
		o.scalar = true
	}
	return o
}

// membersOf returns the members of a ground collection.
func membersOf(t *ast.Term) ([]*ast.Term, bool) {
	switch v := t.Value.(type) {
	case ast.Set:
		return v.Slice(), true
	case *ast.Array:
		var out []*ast.Term
		v.Foreach(func(x *ast.Term) { out = append(out, x) })
		return out, true
	case ast.Object:
		var out []*ast.Term
		v.Foreach(func(_, x *ast.Term) { out = append(out, x) })
		return out, true
	}
	return nil, false
}

// countArith rejects a count of a partial collection in arithmetic.
func (c *checker) countArith(term *ast.Term, args []class) {
	for i := range args {
		a := &args[i]
		if a.count != nil && a.count.unsure() {
			c.reject(opCount, term.Location, term.String(), false, "a count of a collection that may lack its unknown members, in "+
				"arithmetic: count a certain collection")
		}
	}
}

func scalarParam(decl *ast.Builtin, i int) bool {
	if decl == nil || decl.Decl == nil {
		return false
	}
	fa := decl.Decl.FuncArgs()
	var t types.Type
	switch {
	case i < len(fa.Args):
		t = fa.Args[i]
	case fa.Variadic != nil:
		t = fa.Variadic
	default:
		return false
	}
	return scalarType(t)
}

func scalarType(t types.Type) bool {
	if nt, ok := t.(*types.NamedType); ok {
		t = nt.Type
	}
	switch x := t.(type) {
	case types.String, types.Number, types.Boolean:
		return true
	case types.Any:
		if len(x) == 0 {
			return false
		}
		for _, m := range x {
			if !scalarType(m) {
				return false
			}
		}
		return true
	}
	return false
}

func (fs *formsState) readBare(at string) {
	if fs.bare == nil {
		fs.bare = map[string]bool{}
	}
	fs.bare[at] = true
}
