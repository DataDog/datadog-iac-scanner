/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

// Prototype: the engine tracks unknown values during evaluation.
//
// Rules are plain Rego and are not rewritten. Unknown values arrive in the
// input as the marker {"$unknown": true}. The engine evaluates each rule with
// an OPA query tracer and keeps a finding only if the steps that produced it
// never read a marker:
//
//   - the expressions of the rule body that led to the finding (failed loop
//     alternatives are discarded, so an unknown neighbour never hides a known
//     finding);
//   - everything evaluated underneath those expressions under a `not`, a
//     comprehension, `every` or a total: all of it counts, because the answer
//     depends on every member;
//   - for a function or rule called positively (library code included): the
//     steps of the body that returned the value, plus earlier bodies that failed
//     when an `else` branch was used. A rule without arguments that read a
//     marker anywhere counts as read (covers `default` and cached values).
//
// "Read a marker" means: a reference that lands on or passes through a marker,
// or a variable bound to a marker. Under a `not`, a comprehension, `every` or a
// total (`count`, `sum`, ...), a collection that has a marker member also
// counts, because "may hold more members" changes the answer there.
//
// A rule value that OPA caches (a rule without arguments) remembers whether its
// evaluation read a marker, so later cached uses count too.
//
// Usage: track -rule r.rego -lib lib.rego -input in.json [-plain]
package unknowns

import (
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/topdown"
)

var markerKey = ast.StringTerm("$unknown")

func isMarker(v ast.Value) bool {
	o, ok := v.(ast.Object)
	return ok && o.Get(markerKey) != nil
}

// notNull: the scanner knows the value is set (a reference to a resource
// attribute, a partly known string, ...); only its content is unknown.
func notNull(v ast.Value) bool {
	o, ok := v.(ast.Object)
	if !ok {
		return false
	}
	t := o.Get(ast.StringTerm("not_null"))
	return t != nil && t.Value.Compare(ast.Boolean(true)) == 0
}

// exemptUse: reading a marker here cannot change the answer.
//   - moving it into a variable (checked where the variable is used);
//   - for a value known to be set: testing that it is set (truthiness, == null,
//     != null, is_null).
func exemptUse(expr *ast.Expr, operand *ast.Term, m ast.Value, lookup func(ast.Var) ast.Value) bool {
	set := notNull(m)
	switch terms := expr.Terms.(type) {
	case *ast.Term:
		return set && terms.Equal(operand)
	case []*ast.Term:
		op, args := opName(terms[0]), terms[1:]
		if (op == "eq" || op == "assign") && len(args) == 2 {
			for i, a := range args {
				if a.Equal(operand) {
					if v, ok := args[1-i].Value.(ast.Var); ok && lookup(v) == nil {
						return true
					}
				}
			}
		}
		if set && (op == "equal" || op == "neq") && len(args) == 2 {
			for i, a := range args {
				if a.Equal(operand) {
					if _, ok := args[1-i].Value.(ast.Null); ok {
						return true
					}
				}
			}
		}
		if set && op == "is_null" && len(args) >= 1 && args[0].Equal(operand) {
			return true
		}
	}
	return false
}

// hasMarkerMember, memoized per collection: a loop over input.document asks
// it once per member, so without the memo a scan is quadratic in documents.
// Collections are immutable during evaluation, so the pointer is the key.
func (t *tracker) hasMarkerMember(v ast.Value) bool {
	switch v.(type) {
	case *ast.Array, ast.Object, ast.Set:
	default:
		return hasMarkerMember(v)
	}
	if b, ok := t.memberMemo[v]; ok {
		return b
	}
	b := hasMarkerMember(v)
	t.memberMemo[v] = b
	return b
}

func hasMarkerMember(v ast.Value) bool {
	if isMarker(v) {
		return true
	}
	found := false
	switch x := v.(type) {
	case *ast.Array:
		x.Foreach(func(t *ast.Term) {
			if isMarker(t.Value) {
				found = true
			}
		})
	case ast.Set:
		x.Foreach(func(t *ast.Term) {
			if isMarker(t.Value) {
				found = true
			}
		})
	case ast.Object:
		x.Foreach(func(_, t *ast.Term) {
			if isMarker(t.Value) {
				found = true
			}
		})
	}
	return found
}

// Builtins whose answer depends on every member of a collection argument.
var collectionOps = map[string]bool{
	"internal.member_2": true, "internal.member_3": true, "count": true, "sum": true, "product": true,
	"max": true, "min": true, "sort": true, "object.keys": true,
}

// Builtins that read only the shape of a list or object (its length, its
// keys), not its member values. An unknown member value does not change them;
// only an unknown collection does (seen when the argument itself is a marker).
// Sets are excluded: two unknown members may turn out equal and merge.
var shapeOps = map[string]bool{"count": true, "object.keys": true}

func isWildcard(t *ast.Term) bool {
	v, ok := t.Value.(ast.Var)
	return ok && v.IsWildcard()
}

func isSet(v ast.Value) bool {
	_, ok := v.(ast.Set)
	return ok
}

type segment struct {
	q       uint64
	expr    *ast.Expr
	touched bool
	pending bool // a positive call made from here failed after reading a marker
}

type tracker struct {
	debug     bool
	input     ast.Value
	frames    map[uint64][]*segment
	owner     map[uint64]*segment
	seen      map[uint64]bool
	universal map[uint64]bool
	lastExpr  map[uint64]*ast.Expr
	ruleOf    map[uint64]string    // query evaluating a rule value (no arguments, not the finding rule)
	ruleNode  map[uint64]*ast.Rule // the rule of such a query
	ruleTaint map[string]bool      // rule values that read a marker as a whole
	uncertain map[string]map[string]bool // set rules: elements whose presence read a marker
	varSource map[uint64]map[ast.Var]string // variable bound to a rule value, per query
	isElse    map[string]bool
	clean     map[string]interface{}
	cleanBy   map[string]map[string]bool // per DatadogPolicy rule path: findings that read no marker
	all       map[string]interface{}
	events    int
	// Per-expression facts that do not depend on bindings, computed once.
	univCache map[*ast.Expr]bool
	dataRefs  map[*ast.Expr][]string
	termCache map[*ast.Expr][]*ast.Term
	memberMemo map[ast.Value]bool
	// Cross-document reasoning, for tracing on a reduced input (only the
	// documents a rule's findings are in). crossDoc: some negation,
	// comprehension, every or total ranged over the documents, directly or
	// through a rule value or cached function that did; then the reduced input
	// can change the answer and the caller traces on the full input instead.
	docsVal   ast.Value
	docTouched map[uint64]bool
	docRule   map[string]bool
	funcDocs  map[string]bool
	crossDoc  bool
	crossWhy  string // the first expression that set crossDoc

	// Per-event state, kept on the tracker so an event allocates nothing for it.
	ev       topdown.Event
	stale    []ast.Var // on a redo: variables unbound when the expression started
	lookupFn func(ast.Var) ast.Value
	varTerms map[ast.Var]*ast.Term
	// Per-rule facts computed once.
	rulePaths  map[*ast.Rule]string
	policyRule map[*ast.Rule]bool
	elseRule   map[*ast.Rule]bool
	unboundAt map[exprAt][]ast.Var // variables unbound when an expression was entered
	anyTouched map[uint64]bool           // queries under which a marker was read
	funcDirty  map[string]bool           // function call (path + argument hashes) whose result read a marker
	funcAny    map[string]bool           // function call whose evaluation read a marker anywhere
	funcArity  map[string]int
}

func funcKey(path string, vals []ast.Value) (string, bool) {
	b := make([]byte, 0, len(path)+12*len(vals))
	b = append(b, path...)
	for _, v := range vals {
		if v == nil {
			return "", false
		}
		// Hash is kept up to date by OPA's collections (no walk); a collision
		// can only silence a finding, never report one.
		b = append(b, '|')
		b = strconv.AppendInt(b, int64(v.Hash()), 10)
	}
	return string(b), true
}

// markAny records that a query, and every query it was called from, read a marker.
func (t *tracker) markAny(q uint64) {
	for i := 0; i < 10000; i++ {
		if t.anyTouched[q] {
			return
		}
		t.anyTouched[q] = true
		s, ok := t.owner[q]
		if !ok || s.q == q {
			return
		}
		q = s.q
	}
}

// cachedCallTainted: the expression calls a function with arguments seen
// before, whose evaluation read a marker. OPA may answer it from its cache
// without evaluating the body (no events), so the earlier reads are charged
// again here. Charging them when the body does run again is harmless: it
// reads the same markers.
func (t *tracker) cachedCallTainted(expr *ast.Expr, lookup func(ast.Var) ast.Value, universal bool) bool {
	if len(t.funcDirty) == 0 && len(t.funcAny) == 0 {
		return false
	}
	terms, ok := expr.Terms.([]*ast.Term)
	if !ok || len(terms) < 2 {
		return false
	}
	r, ok := terms[0].Value.(ast.Ref)
	if !ok {
		return false
	}
	if h, ok := r[0].Value.(ast.Var); !ok || !h.Equal(ast.DefaultRootDocument.Value) {
		return false
	}
	path := r.String()
	n, ok := t.funcArity[path]
	if !ok || len(terms)-1 < n {
		return false
	}
	vals := make([]ast.Value, n)
	for i := 0; i < n; i++ {
		vals[i] = t.value(terms[1+i], lookup)
	}
	k, ok := funcKey(path, vals)
	if !ok {
		return false
	}
	return t.funcDirty[k] || (universal && t.funcAny[k])
}

// iteratesDocuments: the expression loops over input.document (or uses the
// whole list), with the index not bound yet.
func (t *tracker) iteratesDocuments(expr *ast.Expr, lookup func(ast.Var) ast.Value) bool {
	if t.docsVal == nil {
		return false
	}
	for _, term := range t.termsOf(expr) {
		switch v := term.Value.(type) {
		case ast.Var:
			if val := lookup(v); val != nil && val == t.docsVal {
				return true
			}
		case ast.Ref:
			if cur, stopped := t.prefix(v, lookup); cur != nil && cur == t.docsVal && stopped {
				return true
			}
			if h, ok := v[0].Value.(ast.Var); ok && h.Equal(ast.InputRootDocument.Value) && len(v) == 2 &&
				v[1].Equal(ast.StringTerm("document")) {
				return true
			}
		}
	}
	return false
}

func (t *tracker) markDocs(q uint64) {
	for i := 0; i < 10000; i++ {
		if t.docTouched[q] {
			return
		}
		t.docTouched[q] = true
		s, ok := t.owner[q]
		if !ok || s.q == q {
			return
		}
		q = s.q
	}
}

func pathIn(m map[string]bool, s string) bool {
	for p := range m {
		if s == p || strings.HasPrefix(s, p+".") || strings.HasPrefix(s, p+"[") {
			return true
		}
	}
	return false
}

// docRuleUse: the expression uses a rule value computed by looping over the
// documents in a way that may depend on documents a reduced input leaves out.
// Allowed: in a positive context, looping over its members or looking one up.
// Anything else (the value as a whole: count, not in, every, passing it to a
// function, any use under a negation or comprehension) counts.
func (t *tracker) docRuleUse(q uint64, expr *ast.Expr, lookup func(ast.Var) ast.Value, universal bool) bool {
	if len(t.docRule) == 0 {
		return false
	}
	terms, _ := expr.Terms.([]*ast.Term)
	op := ""
	if len(terms) > 0 {
		op = opName(terms[0])
	}
	// The collection argument of a positive member loop: some x in coll.
	loopColl := func(term *ast.Term) bool {
		if universal || len(terms) < 3 {
			return false
		}
		switch op {
		case "internal.member_2":
			return terms[2] == term && t.value(terms[1], lookup) == nil
		case "internal.member_3":
			return terms[3] == term && t.value(terms[2], lookup) == nil
		}
		return false
	}
	// A rule value built from one that loops over documents loops over them too.
	used := false
	defer func() {
		if used {
			t.markDocs(q)
		}
	}()
	for _, term := range t.termsOf(expr) {
		switch v := term.Value.(type) {
		case ast.Var:
			// Only a variable holding the rule value itself; one bound to a
			// member of it holds data from the documents that produced that
			// member, which a reduced input keeps.
			path := t.varSource[q][v]
			if path == "" || !t.docRule[path] {
				continue
			}
			used = true
			if !loopColl(term) {
				return true
			}
		case ast.Ref:
			h, ok := v[0].Value.(ast.Var)
			if !ok || !h.Equal(ast.DefaultRootDocument.Value) || !pathIn(t.docRule, v.String()) {
				continue
			}
			used = true
			if universal {
				return true
			}
			// Longer than the rule's path: a member loop or a lookup, fine
			// in a positive context. Exactly the rule's path: the whole value.
			whole := false
			for p := range t.docRule {
				if v.String() == p {
					whole = true
				}
			}
			if whole && !loopColl(term) {
				return true
			}
		}
	}
	return false
}

// callKey: the cache key of the function the expression calls, when known.
func (t *tracker) callKey(expr *ast.Expr, lookup func(ast.Var) ast.Value) (string, bool) {
	terms, ok := expr.Terms.([]*ast.Term)
	if !ok || len(terms) < 2 {
		return "", false
	}
	r, ok := terms[0].Value.(ast.Ref)
	if !ok {
		return "", false
	}
	if h, ok := r[0].Value.(ast.Var); !ok || !h.Equal(ast.DefaultRootDocument.Value) {
		return "", false
	}
	path := r.String()
	n, ok := t.funcArity[path]
	if !ok || len(terms)-1 < n {
		return "", false
	}
	vals := make([]ast.Value, n)
	for i := 0; i < n; i++ {
		vals[i] = t.value(terms[1+i], lookup)
	}
	return funcKey(path, vals)
}

// lookupVar returns the value bound to v in the current event, nil if unbound.
func (t *tracker) lookupVar(v ast.Var) (out ast.Value) {
	for _, s := range t.stale {
		if s.Equal(v) {
			return nil
		}
	}
	defer func() {
		if recover() != nil {
			out = nil
		}
	}()
	term, ok := t.varTerms[v]
	if !ok {
		term = ast.NewTerm(v)
		t.varTerms[v] = term
	}
	p := t.ev.Plug(term)
	if p == nil {
		return nil
	}
	if _, unbound := p.Value.(ast.Var); unbound {
		return nil
	}
	return p.Value
}

func (t *tracker) pathOf(r *ast.Rule) string {
	p, ok := t.rulePaths[r]
	if !ok {
		p = r.Path().String()
		t.rulePaths[r] = p
	}
	return p
}

func (t *tracker) isPolicyRule(r *ast.Rule) bool {
	b, ok := t.policyRule[r]
	if !ok {
		b = strings.HasSuffix(r.Head.Ref().String(), "DatadogPolicy")
		t.policyRule[r] = b
	}
	return b
}

func (t *tracker) isElseRule(r *ast.Rule) bool {
	b, ok := t.elseRule[r]
	if !ok {
		b = r.Location != nil && t.isElse[r.Location.String()]
		if b || r.Location == nil {
			t.elseRule[r] = b // a negative answer may change once the parent is entered
		}
	}
	return b
}

type exprAt struct {
	q    uint64
	expr *ast.Expr
}

// termsOf lists the references and variables of an expression, in walk order.
func (t *tracker) termsOf(x *ast.Expr) []*ast.Term {
	ts, ok := t.termCache[x]
	if !ok {
		ast.WalkTerms(x, func(term *ast.Term) bool {
			switch term.Value.(type) {
			case ast.Ref, ast.Var:
				ts = append(ts, term)
			}
			return false
		})
		t.termCache[x] = ts
	}
	return ts
}

func (t *tracker) universalOf(x *ast.Expr) bool {
	if x == nil {
		return false
	}
	u, ok := t.univCache[x]
	if !ok {
		u = universalExpr(x)
		t.univCache[x] = u
	}
	return u
}

func newTracker(input ast.Value) *tracker {
	t := newTrackerFields(input)
	t.varTerms = map[ast.Var]*ast.Term{}
	t.rulePaths = map[*ast.Rule]string{}
	t.policyRule = map[*ast.Rule]bool{}
	t.elseRule = map[*ast.Rule]bool{}
	t.lookupFn = t.lookupVar
	if obj, ok := input.(ast.Object); ok {
		if d := obj.Get(ast.StringTerm("document")); d != nil {
			t.docsVal = d.Value
		}
	}
	return t
}

func newTrackerFields(input ast.Value) *tracker {
	return &tracker{
		input: input, frames: map[uint64][]*segment{}, owner: map[uint64]*segment{},
		seen: map[uint64]bool{}, universal: map[uint64]bool{}, lastExpr: map[uint64]*ast.Expr{},
		ruleOf: map[uint64]string{}, ruleNode: map[uint64]*ast.Rule{}, ruleTaint: map[string]bool{},
		uncertain: map[string]map[string]bool{}, varSource: map[uint64]map[ast.Var]string{},
		clean: map[string]interface{}{}, all: map[string]interface{}{}, cleanBy: map[string]map[string]bool{},
		univCache: map[*ast.Expr]bool{}, dataRefs: map[*ast.Expr][]string{}, termCache: map[*ast.Expr][]*ast.Term{}, memberMemo: map[ast.Value]bool{},
		docTouched: map[uint64]bool{}, docRule: map[string]bool{}, funcDocs: map[string]bool{}, unboundAt: map[exprAt][]ast.Var{},
		anyTouched: map[uint64]bool{}, funcDirty: map[string]bool{}, funcAny: map[string]bool{}, funcArity: map[string]int{},
	}
}

func (t *tracker) Enabled() bool { return true }

func (t *tracker) Config() topdown.TraceConfig { return topdown.TraceConfig{PlugLocalVars: false} }

func (t *tracker) current(q uint64) *segment {
	fs := t.frames[q]
	if len(fs) == 0 {
		s := &segment{q: q}
		t.frames[q] = []*segment{s}
		return s
	}
	return fs[len(fs)-1]
}

func opName(term *ast.Term) string {
	if r, ok := term.Value.(ast.Ref); ok {
		return r.String()
	}
	return ""
}

// universalExpr: an expression whose answer depends on all members of what it reads.
func universalExpr(x *ast.Expr) bool {
	if x == nil {
		return false
	}
	if x.Negated || x.IsEvery() {
		return true
	}
	found := false
	ast.WalkTerms(x, func(term *ast.Term) bool {
		switch v := term.Value.(type) {
		case *ast.SetComprehension, *ast.ArrayComprehension, *ast.ObjectComprehension:
			found = true
		case ast.Call:
			if n := opName(v[0]); collectionOps[n] && n != "internal.member_2" && n != "internal.member_3" {
				found = true
			}
		}
		return found
	})
	if terms, ok := x.Terms.([]*ast.Term); ok && len(terms) > 0 {
		if n := opName(terms[0]); collectionOps[n] && n != "internal.member_2" && n != "internal.member_3" {
			found = true
		}
	}
	return found
}

func (t *tracker) register(e topdown.Event) {
	if t.seen[e.QueryID] {
		return
	}
	t.seen[e.QueryID] = true
	if e.ParentID != e.QueryID && t.seen[e.ParentID] {
		t.owner[e.QueryID] = t.current(e.ParentID)
		t.universal[e.QueryID] = t.universal[e.ParentID] || t.universalOf(t.lastExpr[e.ParentID])
	}
}

func (t *tracker) touch(q uint64) { t.touchSeg(t.current(q)) }

// touchSeg marks a step as having read a marker. Under a `not`, a comprehension,
// `every` or a total it marks the calling step at once; in a positive call it
// waits for the call to return (see ExitOp).
func (t *tracker) touchSeg(s *segment) {
	s.touched = true
	if r, ok := t.ruleOf[s.q]; ok {
		// A rule value (a set, a `default`) is computed once and cached; the
		// taint is recorded on the value and charged to whoever uses it.
		t.ruleTaint[r] = true
		return
	}
	o, ok := t.owner[s.q]
	if !ok {
		return
	}
	if t.universal[s.q] {
		t.touchSeg(o)
	} else {
		o.pending = true
	}
}

func jsonKey(v ast.Value) (string, bool) {
	if v == nil || !ast.IsConstant(v) {
		return "", false
	}
	js, err := ast.JSON(v)
	if err != nil {
		return "", false
	}
	b, _ := json.Marshal(js)
	return string(b), true
}

func (t *tracker) taintedPath(s string) bool {
	for p := range t.ruleTaint {
		if s == p || strings.HasPrefix(s, p+".") || strings.HasPrefix(s, p+"[") {
			return true
		}
	}
	return false
}

// refsTainted: the expression uses a rule value that read a marker as a whole.
func (t *tracker) refsTainted(x *ast.Expr) bool {
	if x == nil || len(t.ruleTaint) == 0 {
		return false
	}
	refs, ok := t.dataRefs[x]
	if !ok {
		ast.WalkRefs(x, func(r ast.Ref) bool {
			if h, ok := r[0].Value.(ast.Var); ok && h.Equal(ast.DefaultRootDocument.Value) {
				refs = append(refs, r.String())
			}
			return false
		})
		t.dataRefs[x] = refs
	}
	for _, s := range refs {
		if t.taintedPath(s) {
			return true
		}
	}
	return false
}

// recordRuleTaint charges a marker read inside a rule-value query: to one
// element when the rule is a set and its element is already known, else to
// the whole value.
func (t *tracker) recordRuleTaint(q uint64, plug func(*ast.Term) *ast.Term) {
	r, ok := t.ruleNode[q]
	path := t.ruleOf[q]
	if ok && r.Head.Key != nil && r.Head.Value == nil {
		if pk := plug(r.Head.Key); pk != nil {
			if k, ok := jsonKey(pk.Value); ok {
				if t.uncertain[path] == nil {
					t.uncertain[path] = map[string]bool{}
				}
				t.uncertain[path][k] = true
				return
			}
		}
	}
	t.ruleTaint[path] = true
}

func stepInto(v ast.Value, k ast.Value) ast.Value {
	switch x := v.(type) {
	case ast.Object:
		if term := x.Get(ast.NewTerm(k)); term != nil {
			return term.Value
		}
	case *ast.Array:
		if n, ok := k.(ast.Number); ok {
			if i, ok := n.Int(); ok && i >= 0 && i < x.Len() {
				return x.Elem(i).Value
			}
		}
	case ast.Set:
		if x.Contains(ast.NewTerm(k)) {
			return k
		}
	}
	return nil
}

// resolve follows a reference through the input or a bound variable. It
// reports whether it passed through a marker (read inside an unknown value,
// or used a tainted rule value), and the value it landed on.
func (t *tracker) resolve(r ast.Ref, lookup func(ast.Var) ast.Value) (bool, ast.Value) {
	var cur ast.Value
	h, ok := r[0].Value.(ast.Var)
	if !ok {
		return false, nil
	}
	switch {
	case h.Equal(ast.InputRootDocument.Value):
		cur = t.input
	case h.Equal(ast.DefaultRootDocument.Value):
		return t.taintedPath(r.String()), nil
	default:
		cur = lookup(h)
	}
	if cur == nil {
		return false, nil
	}
	for _, step := range r[1:] {
		if isMarker(cur) {
			return true, cur
		}
		k := step.Value
		if v, ok := k.(ast.Var); ok {
			if k = lookup(v); k == nil {
				return false, nil
			}
		}
		if cur = stepInto(cur, k); cur == nil {
			return false, nil
		}
	}
	return false, cur
}

func (t *tracker) value(term *ast.Term, lookup func(ast.Var) ast.Value) ast.Value {
	switch v := term.Value.(type) {
	case ast.Var:
		return lookup(v)
	case ast.Ref:
		_, val := t.resolve(v, lookup)
		return val
	}
	return term.Value
}

// prefix follows a reference until a variable that is not bound yet.
func (t *tracker) prefix(r ast.Ref, lookup func(ast.Var) ast.Value) (ast.Value, bool) {
	h, ok := r[0].Value.(ast.Var)
	if !ok {
		return nil, false
	}
	var cur ast.Value
	if h.Equal(ast.InputRootDocument.Value) {
		cur = t.input
	} else if h.Equal(ast.DefaultRootDocument.Value) {
		return nil, false
	} else {
		cur = lookup(h)
	}
	for _, step := range r[1:] {
		if cur == nil {
			return nil, false
		}
		k := step.Value
		if v, ok := k.(ast.Var); ok {
			if k = lookup(v); k == nil {
				return cur, true
			}
		}
		cur = stepInto(cur, k)
	}
	return cur, false
}

func (t *tracker) touches(q uint64, expr *ast.Expr, lookup func(ast.Var) ast.Value, universal bool) bool {
	hit := false
	for _, term := range t.termsOf(expr) {
		switch v := term.Value.(type) {
		case ast.Ref:
			passed, val := t.resolve(v, lookup)
			if passed || (val != nil && isMarker(val) && !exemptUse(expr, term, val, lookup)) {
				return true
			}
		case ast.Var:
			if val := lookup(v); val != nil && isMarker(val) && !exemptUse(expr, term, val, lookup) {
				return true
			}
		}
	}
	// Membership in a set rule value whose element read a marker.
	member := func(op string, args []*ast.Term) {
		if (op != "internal.member_2" && op != "internal.member_3") || len(args) < 2 {
			return
		}
		coll := args[len(args)-1]
		path := ""
		switch c := coll.Value.(type) {
		case ast.Var:
			path = t.varSource[q][c]
		case ast.Ref:
			if h, ok := c[0].Value.(ast.Var); ok && h.Equal(ast.DefaultRootDocument.Value) {
				path = c.String()
			}
		}
		if path == "" {
			return
		}
		if t.taintedPath(path) {
			hit = true
			return
		}
		if k, ok := jsonKey(t.value(args[len(args)-2], lookup)); ok && t.uncertain[path][k] {
			hit = true
		}
	}
	if terms, ok := expr.Terms.([]*ast.Term); ok && len(terms) > 0 {
		member(opName(terms[0]), terms[1:])
	}
	if hit || !universal {
		return hit
	}
	// Looping over a collection with a marker member, where every member counts.
	// A loop that discards the member (`xs[k] = _`) reads only keys or indexes,
	// which are known even when member values are not.
	// The same holds for `xs[k] = v` with v not bound yet: the member value only
	// moves into v, and every later use of v is checked where it happens. (OPA
	// compiles `some k, _ in xs` this way, with `_` renamed to a local.)
	discards := func(other *ast.Term) bool {
		if isWildcard(other) {
			return true
		}
		v, ok := other.Value.(ast.Var)
		return ok && lookup(v) == nil
	}
	keysOnly := map[*ast.Term]bool{}
	if terms, ok := expr.Terms.([]*ast.Term); ok && len(terms) == 3 && (opName(terms[0]) == "eq" || opName(terms[0]) == "assign") {
		if discards(terms[1]) {
			keysOnly[terms[2]] = true
		}
		if discards(terms[2]) {
			keysOnly[terms[1]] = true
		}
	}
	ast.WalkTerms(expr, func(term *ast.Term) bool {
		r, ok := term.Value.(ast.Ref)
		if !ok {
			return false
		}
		if v, stopped := t.prefix(r, lookup); stopped && v != nil && t.hasMarkerMember(v) && (!keysOnly[term] || isSet(v)) {
			hit = true
		}
		return hit
	})
	if hit {
		return true
	}
	check := func(op string, args []*ast.Term) {
		if !collectionOps[op] {
			return
		}
		for i, a := range args {
			val := t.value(a, lookup)
			if val == nil || !t.hasMarkerMember(val) || isMarker(val) {
				continue // a marker as the whole argument is caught above
			}
			if isSet(val) {
				hit = true
				continue
			}
			if shapeOps[op] {
				continue
			}
			// some k, _ in xs: the value argument is discarded, keys are known.
			if op == "internal.member_3" && i == 2 && discards(args[1]) {
				continue
			}
			hit = true
		}
	}
	if terms, ok := expr.Terms.([]*ast.Term); ok && len(terms) > 0 {
		check(opName(terms[0]), terms[1:])
	}
	ast.WalkTerms(expr, func(term *ast.Term) bool {
		if c, ok := term.Value.(ast.Call); ok && len(c) > 0 {
			check(opName(c[0]), c[1:])
		}
		return hit
	})
	return hit
}

func (t *tracker) TraceEvent(e topdown.Event) {
	t.events++
	if t.debug {
		node := fmt.Sprintf("%T %v", e.Node, e.Node)
		if len(node) > 160 {
			node = node[:160]
		}
		locals := ""
		if e.Locals != nil {
			locals = e.Locals.String()
			if len(locals) > 200 {
				locals = locals[:200]
			}
		}
		fmt.Fprintf(os.Stderr, "%-6s q=%d p=%d %s | %s\n", e.Op, e.QueryID, e.ParentID, node, locals)
	}
	t.register(e)
	switch e.Op {
	case topdown.EnterOp:
		// A rule is entered before its else branches, so their locations are
		// known by the time one of them is used.
		if r, ok := e.Node.(*ast.Rule); ok && r.Else != nil && !t.elseRule[r.Else] {
			if t.isElse == nil {
				t.isElse = map[string]bool{}
			}
			for el := r.Else; el != nil; el = el.Else {
				t.elseRule[el] = true
				if el.Location != nil {
					t.isElse[el.Location.String()] = true
				}
			}
		}
		if r, ok := e.Node.(*ast.Rule); ok && len(r.Head.Args) == 0 && !t.isPolicyRule(r) {
			t.ruleOf[e.QueryID] = t.pathOf(r)
			t.ruleNode[e.QueryID] = r
		}
	case topdown.EvalOp, topdown.RedoOp:
		expr, ok := e.Node.(*ast.Expr)
		if !ok {
			return
		}
		fs := t.frames[e.QueryID]
		if expr.Index >= 0 && expr.Index < len(fs) {
			fs = fs[:expr.Index]
		}
		t.frames[e.QueryID] = append(fs, &segment{q: e.QueryID, expr: expr})
		t.lastExpr[e.QueryID] = expr
		if terms, ok := expr.Terms.([]*ast.Term); ok && len(terms) == 3 && (opName(terms[0]) == "eq" || opName(terms[0]) == "assign") {
			for _, j := range [][2]int{{1, 2}, {2, 1}} {
				v, isVar := terms[j[0]].Value.(ast.Var)
				r, isRef := terms[j[1]].Value.(ast.Ref)
				if isVar && isRef {
					if h, ok := r[0].Value.(ast.Var); ok && h.Equal(ast.DefaultRootDocument.Value) {
						if t.varSource[e.QueryID] == nil {
							t.varSource[e.QueryID] = map[ast.Var]string{}
						}
						t.varSource[e.QueryID][v] = r.String()
					}
				}
			}
		}
		// Look variables up on demand instead of asking OPA to copy every
		// binding into each event (PlugLocalVars), which is the costly part.
		t.ev = e
		// On a redo, the variables this expression binds still hold the value
		// of the previous attempt; they were unbound when it started, so they
		// are looked up as unbound (recorded at the Eval).
		key := exprAt{e.QueryID, expr}
		t.stale = nil
		if e.Op == topdown.RedoOp {
			t.stale = t.unboundAt[key]
		}
		lookup := t.lookupFn
		universal := t.universal[e.QueryID] || t.universalOf(expr)
		if e.Op == topdown.EvalOp && t.docsVal != nil {
			if t.iteratesDocuments(expr, lookup) {
				t.markDocs(e.QueryID)
				if universal && !t.crossDoc {
					t.crossDoc, t.crossWhy = true, "loops over documents under not/comprehension/total: "+expr.String()
				}
			}
			if !t.crossDoc && t.docRuleUse(e.QueryID, expr, lookup, universal) {
				t.crossDoc, t.crossWhy = true, fmt.Sprintf("uses a value built from all documents (universal=%v): %v", universal, expr)
			}
			if universal && !t.crossDoc {
				if len(t.funcDocs) > 0 {
					if k, ok := t.callKey(expr, lookup); ok && t.funcDocs[k] {
						t.crossDoc, t.crossWhy = true, "cached call that looped over documents: "+expr.String()
					}
				}
			}
		}
		if e.Op == topdown.EvalOp && universal {
			var unbound []ast.Var
			for _, term := range t.termsOf(expr) {
				ast.WalkVars(term, func(v ast.Var) bool {
					if lookup(v) == nil {
						unbound = append(unbound, v)
					}
					return false
				})
			}
			if unbound != nil {
				t.unboundAt[key] = unbound
			} else {
				delete(t.unboundAt, key)
			}
		}
		// On a redo the bindings are still those of the attempt that just
		// failed; in a positive context that attempt no longer counts.
		if e.Op == topdown.RedoOp && !universal {
			return
		}
		if t.touches(e.QueryID, expr, lookup, universal) || t.cachedCallTainted(expr, lookup, universal) {
			t.markAny(e.QueryID)
			if t.debug {
				fmt.Fprintf(os.Stderr, "TOUCH q=%d universal=%v %v\n", e.QueryID, t.universal[e.QueryID], expr)
			}
			if _, isRuleValue := t.ruleOf[e.QueryID]; isRuleValue {
				t.current(e.QueryID).touched = true
				t.recordRuleTaint(e.QueryID, func(term *ast.Term) *ast.Term { return t.ev.Plug(term) })
			} else {
				t.touch(e.QueryID)
			}
		}
	case topdown.ExitOp:
		r, ok := e.Node.(*ast.Rule)
		if !ok {
			return
		}
		dirty := false
		for _, s := range t.frames[e.QueryID] {
			if s.touched || t.refsTainted(s.expr) {
				dirty = true
			}
		}
		o, hasOwner := t.owner[e.QueryID]
		if !dirty && hasOwner && o.pending && t.isElseRule(r) {
			dirty = true
		}
		if t.debug {
			fmt.Fprintf(os.Stderr, "EXIT q=%d rule=%v dirty=%v owner=%v\n", e.QueryID, r.Head.Ref(), dirty, hasOwner)
		}
		if len(r.Head.Args) > 0 {
			// OPA caches a function's result by its arguments and replays it
			// without evaluating the body again; remember what this call read
			// (nothing to remember for a call that read no marker and no document).
			path := t.pathOf(r)
			t.funcArity[path] = len(r.Head.Args)
			vals := []ast.Value(nil)
			if dirty || t.anyTouched[e.QueryID] || t.docTouched[e.QueryID] {
				vals = make([]ast.Value, len(r.Head.Args))
				for i, a := range r.Head.Args {
					if p := (&e).Plug(a); p != nil {
						vals[i] = p.Value
					}
				}
			}
			if k, ok := funcKey(path, vals); ok && vals != nil {
				if dirty {
					t.funcDirty[k] = true
				}
				if t.anyTouched[e.QueryID] {
					t.funcAny[k] = true
				}
				if t.docTouched[e.QueryID] {
					t.funcDocs[k] = true
				}
			}
		}
		if path, isRuleValue := t.ruleOf[e.QueryID]; isRuleValue {
			if t.docTouched[e.QueryID] {
				t.docRule[path] = true
			}
			if dirty {
				t.recordRuleTaint(e.QueryID, func(term *ast.Term) *ast.Term { return (&e).Plug(term) })
			}
			return
		}
		if dirty && hasOwner && !t.universal[e.QueryID] {
			t.touchSeg(o)
		}
		if r.Head.Key == nil {
			return
		}
		if !t.isPolicyRule(r) {
			return
		}
		rulePath := t.pathOf(r)
		if pk := (&e).Plug(r.Head.Key); pk != nil && ast.IsConstant(pk.Value) {
			t.record(rulePath, pk.Value, dirty)
			return
		}
		plugged, err := ast.TransformVars(r.Head.Key.Copy(), func(v ast.Var) (ast.Value, error) {
			if e.Locals != nil {
				if x := e.Locals.Get(v); x != nil {
					return x, nil
				}
			}
			return v, nil
		})
		if err != nil {
			return
		}
		term, ok := plugged.(*ast.Term)
		if !ok || !ast.IsConstant(term.Value) {
			if t.debug {
				fmt.Fprintf(os.Stderr, "CAPTURE-FAILED key=%v plugged=%v\n", r.Head.Key, plugged)
			}
			return
		}
		t.record(rulePath, term.Value, dirty)
	}
}

func containsMarker(v ast.Value) bool {
	found := false
	ast.WalkTerms(ast.NewTerm(v), func(term *ast.Term) bool {
		if isMarker(term.Value) {
			found = true
		}
		return found
	})
	return found
}

func (t *tracker) record(rulePath string, v ast.Value, dirty bool) {
	if containsMarker(v) {
		dirty = true
	}
	js, err := ast.JSON(v)
	if err != nil {
		return
	}
	b, _ := json.Marshal(js)
	key := string(b)
	t.all[key] = js
	if !dirty {
		t.clean[key] = js
		if t.cleanBy[rulePath] == nil {
			t.cleanBy[rulePath] = map[string]bool{}
		}
		t.cleanBy[rulePath][key] = true
	}
	if t.debug {
		fmt.Fprintf(os.Stderr, "CAPTURED dirty=%v %s\n", dirty, key)
	}
}

