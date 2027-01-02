/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package rego

import (
	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/types"
)

// datadog_scoped_link_edges(r, direction, t, path, resources, literals) is
// the _link_edges of scoped.rego: the edges of r, out to or in from resources
// of type t ("*" for any), whose referring path overlaps path, as {path, to,
// type, certain} out and {path, from, type, certain} in. Besides the edges of
// _edges, it resolves what the payload keeps unresolved, so that the links
// of a chain of instances grow with its length, not with its square
// (pkg/terraform/project/value.go, linkValues):
//
//   - an edge via its target (via true) has the candidates of the edges of
//     the target under its through path, but for depends_on, and of its
//     literals there that an expression with references writes (referring),
//     transitively, at the path of the edge;
//   - a literal of r is a candidate link to each other instance the string
//     identifies (literals[value].to);
//
// and in, the referrers they make: each literal that has a string
// identifying r, and each instance with an edge via a referrer of r whose
// through path holds the referring value, a literal's only when it is
// referring. Every resolved link is a candidate: it is in the possible links
// of the answer of links, never in the certain.
func init() { //nolint:gochecknoinits // registration must precede every compiler
	register("datadog_scoped_link_edges",
		types.NewFunction(types.Args(types.A, types.A, types.A, types.A, types.A, types.A), types.A),
		func(args []*ast.Term) *ast.Term {
			return linkEdges(args[0], args[1], args[2], args[3], args[4], args[5])
		})
}

var (
	edgesTerm     = ast.StringTerm("_edges")
	outTerm       = ast.StringTerm("out")
	inTerm        = ast.StringTerm("in")
	literalTerm   = ast.StringTerm("literal")
	idsTerm       = ast.StringTerm("ids")
	toTerm        = ast.StringTerm("to")
	fromTerm      = ast.StringTerm("from")
	certainTerm   = ast.StringTerm("certain")
	viaTerm       = ast.StringTerm("via")
	throughTerm   = ast.StringTerm("through")
	valueTerm     = ast.StringTerm("value")
	attrTerm      = ast.StringTerm("attr")
	referringTerm = ast.StringTerm("referring")
	idTerm        = ast.StringTerm("id")
	dependsOn     = ast.StringTerm("depends_on")
)

// links resolves the link edges of one call.
type links struct {
	resources, literals *ast.Term
	t, path             *ast.Term
	out                 []*ast.Term
	seen                map[string]bool
}

func linkEdges(r, direction, t, path, resources, literals *ast.Term) *ast.Term {
	if _, ok := path.Value.(*ast.Array); !ok {
		return nil
	}
	l := &links{resources: resources, literals: literals, t: t, path: path, seen: map[string]bool{}}
	switch direction.Value.Compare(outTerm.Value) {
	case 0:
		l.outOf(r)
	default:
		if direction.Value.Compare(inTerm.Value) != 0 {
			return nil
		}
		l.inOf(r)
	}
	return ast.ArrayTerm(l.out...)
}

// outOf adds the out links of r.
func (l *links) outOf(r *ast.Term) {
	self := get(r, idTerm)
	eachEdge(r, outTerm, func(e *ast.Term) {
		p := get(e, pathTerm)
		if !overlaps(p, l.path) {
			return
		}
		l.add(e)
		if truthy(get(e, viaTerm)) {
			l.via(get(e, toTerm), get(e, typeTerm), get(e, throughTerm), p)
		}
	})
	l.literalTargets(r, self, nil, func(lp *ast.Term) bool { return overlaps(lp, l.path) })
}

// via adds, at path p of the referrer, the candidates through the instance
// addr of type typ under through.
func (l *links) via(addr, typ, through, p *ast.Term) {
	// A malformed edge may lack its target or its through path, whose String
	// would panic: it has no candidate.
	if addr == nil || through == nil {
		return
	}
	key := "via\x00" + addr.String() + "\x00" + through.String() + "\x00" + p.String()
	if l.seen[key] {
		return
	}
	l.seen[key] = true
	doc := l.doc(typ, addr)
	if doc == nil {
		return
	}
	at := func(q *ast.Term) bool { return under(q, through) && !dependsOnPath(q) }
	eachEdge(doc, outTerm, func(e *ast.Term) {
		if !at(get(e, pathTerm)) {
			return
		}
		l.candidate(toTerm, get(e, toTerm), get(e, typeTerm), p, nil)
		if truthy(get(e, viaTerm)) {
			l.via(get(e, toTerm), get(e, typeTerm), get(e, throughTerm), p)
		}
	})
	l.literalTargets(doc, addr, p, at)
}

// literalTargets adds the targets of the literals of doc, the instance self,
// whose path holds: at the literal's own path when p is nil, else at p, the
// path of a value via doc, from the literals an expression with references
// writes (referring) only.
func (l *links) literalTargets(doc, self, p *ast.Term, holds func(*ast.Term) bool) {
	eachEdge(doc, literalTerm, func(lit *ast.Term) {
		lp := get(lit, pathTerm)
		if !holds(lp) || p != nil && !truthy(get(lit, referringTerm)) {
			return
		}
		at := p
		if at == nil {
			at = lp
		}
		entry := get(l.literals, get(lit, valueTerm))
		eachIn(get(entry, toTerm), func(t *ast.Term) {
			if to := get(t, toTerm); to != nil && (self == nil || to.Value.Compare(self.Value) != 0) {
				l.candidate(toTerm, to, get(t, typeTerm), at, get(t, attrTerm))
			}
		})
	})
}

// inOf adds the in links of r: its referrers, those of its literals, and
// the instances via them.
func (l *links) inOf(r *ast.Term) {
	self := get(r, idTerm)
	eachEdge(r, inTerm, func(e *ast.Term) {
		if overlaps(get(e, pathTerm), l.path) {
			l.add(e)
		}
		l.viaReferrers(get(e, fromTerm), get(e, typeTerm), get(e, pathTerm))
	})
	eachEdge(r, idsTerm, func(v *ast.Term) {
		eachIn(get(get(l.literals, v), fromTerm), func(f *ast.Term) {
			from := get(f, fromTerm)
			if from == nil || self != nil && from.Value.Compare(self.Value) == 0 {
				return
			}
			p := get(f, pathTerm)
			if overlaps(p, l.path) {
				l.candidate(fromTerm, from, get(f, typeTerm), p, nil)
			}
			// As via has them, an edge via the literal's instance has its
			// candidates only when an expression with references writes it.
			if truthy(get(f, referringTerm)) {
				l.viaReferrers(from, get(f, typeTerm), p)
			}
		})
	})
}

// viaReferrers adds the instances with an edge via ref, a referrer of type
// typ whose value at p refers, under its through path, and theirs in turn.
func (l *links) viaReferrers(ref, typ, p *ast.Term) {
	if ref == nil || dependsOnPath(p) {
		return
	}
	key := "in\x00" + ref.String() + "\x00" + p.String()
	if l.seen[key] {
		return
	}
	l.seen[key] = true
	doc := l.doc(typ, ref)
	if doc == nil {
		return
	}
	eachEdge(doc, inTerm, func(e *ast.Term) {
		if !truthy(get(e, viaTerm)) || !under(p, get(e, throughTerm)) {
			return
		}
		ep := get(e, pathTerm)
		if overlaps(ep, l.path) {
			l.candidate(fromTerm, get(e, fromTerm), get(e, typeTerm), ep, nil)
		}
		l.viaReferrers(get(e, fromTerm), get(e, typeTerm), ep)
	})
}

// add adds e, an edge of _edges, when its type is t.
func (l *links) add(e *ast.Term) {
	if l.ofType(get(e, typeTerm)) {
		l.out = append(l.out, e)
	}
}

// candidate adds a candidate link to or from peer of type typ at path p, and
// the attribute of peer a literal equals, when attr is not nil.
func (l *links) candidate(key, peer, typ, p, attr *ast.Term) {
	if peer == nil || !l.ofType(typ) {
		return
	}
	items := [][2]*ast.Term{
		ast.Item(pathTerm, p),
		ast.Item(key, peer),
		ast.Item(typeTerm, typ),
		ast.Item(certainTerm, falseTerm),
	}
	if attr != nil {
		items = append(items, ast.Item(attrTerm, attr))
	}
	l.out = append(l.out, ast.ObjectTerm(items...))
}

func (l *links) ofType(typ *ast.Term) bool {
	return l.t.Value.Compare(anyTerm.Value) == 0 || typ != nil && typ.Value.Compare(l.t.Value) == 0
}

// doc is the document of the instance addr of type typ.
func (l *links) doc(typ, addr *ast.Term) *ast.Term {
	return get(get(l.resources, typ), addr)
}

// eachEdge calls f with each element of _edges[kind] of r.
func eachEdge(r, kind *ast.Term, f func(*ast.Term)) {
	eachIn(get(get(r, edgesTerm), kind), f)
}

// eachIn calls f with each element of the array x.
func eachIn(x *ast.Term, f func(*ast.Term)) {
	if x == nil {
		return
	}
	if a, ok := x.Value.(*ast.Array); ok {
		for i := range a.Len() {
			f(a.Elem(i))
		}
	}
}

// overlaps is the overlaps of scoped.rego: one of the paths p and q is a
// prefix of the other.
func overlaps(p, q *ast.Term) bool {
	a, ok1 := termArray(p)
	b, ok2 := termArray(q)
	return ok1 && ok2 && samePrefix(a, b, min(a.Len(), b.Len()))
}

// under is true when the path p is at or under the path prefix.
func under(p, prefix *ast.Term) bool {
	a, ok1 := termArray(p)
	b, ok2 := termArray(prefix)
	return ok1 && ok2 && a.Len() >= b.Len() && samePrefix(a, b, b.Len())
}

// dependsOnPath is true when the path p is under depends_on, which orders
// what an instance reads and sets none of its values.
func dependsOnPath(p *ast.Term) bool {
	a, ok := termArray(p)
	return ok && a.Len() > 0 && a.Elem(0).Value.Compare(dependsOn.Value) == 0
}

func termArray(x *ast.Term) (*ast.Array, bool) {
	if x == nil {
		return nil, false
	}
	a, ok := x.Value.(*ast.Array)
	return a, ok
}
