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
// Metadata (_dd_meta): a resource object carries the markers of its metadata
// (see metaKeyName). A collection holding a marker only inside _dd_meta is not
// "deep" for the deep-collection uses (walk, count, object.keys, equality,
// membership, sets): those are charged only for markers outside _dd_meta, and
// the equality, set and count uses that the metadata could still change are
// decided per operator (metaExempt). A rule that addresses _dd_meta by name, or
// uses the metadata value whole, reads its markers as before. HasMarker and the
// single-document shortcut see every marker, _dd_meta included.
//
// Usage: track -rule r.rego -lib lib.rego -input in.json [-plain]
package unknowns

import (
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/topdown"
)

var (
	markerKey  = ast.StringTerm("$unknown")
	documentKey = ast.StringTerm("document")
	notNullKey = ast.StringTerm("not_null")
	typeKey    = ast.StringTerm("type")
)

// UnknownRune stands for the unknown parts of a partly known string:
// "serviceAccount:${google_service_account.ci.email}" reaches rules as
// "serviceAccount:\uE000". U+E000 is a private-use character, so it never
// occurs in configuration text. Rules compare such a string as usual; the
// tracker knows which answers the unknown part could change.
const UnknownRune = '\uE000'

const unknownText = string(UnknownRune)

// metaKeyName is the object member the scanner gives every Terraform resource
// and data object: _dd_meta (address, module, provider, exists, references).
// Markers inside it are metadata, read only when a rule addresses the key by
// name, or uses the metadata value itself (see containsDataMarker). The scanner
// escapes user keys with this name at parse time, so a _dd_meta member is always
// the scanner's own, at any depth.
const metaKeyName = "_dd_meta"

var metaKey = ast.StringTerm(metaKeyName)

// partial: a partly known string.
func partial(v ast.Value) (string, bool) {
	s, ok := v.(ast.String)
	if !ok || !strings.ContainsRune(string(s), UnknownRune) {
		return "", false
	}
	return string(s), true
}

func isMarker(v ast.Value) bool {
	if o, ok := v.(ast.Object); ok {
		return isMarkerObject(o)
	}
	_, ok := partial(v)
	return ok
}

// isMarkerObject: exactly the marker's shape, {"$unknown": true} plus
// optional "not_null" and "type", so a user's own object with a "$unknown"
// key (a tag, a map) is not taken for one.
func isMarkerObject(o ast.Object) bool {
	m := o.Get(markerKey)
	if m == nil || m.Value.Compare(ast.Boolean(true)) != 0 || o.Len() > 3 {
		return false
	}
	ok := true
	o.Foreach(func(k, _ *ast.Term) {
		if !k.Equal(markerKey) && !k.Equal(notNullKey) && !k.Equal(typeKey) {
			ok = false
		}
	})
	return ok
}

// notNull: the scanner knows the value is set (a reference to a resource
// attribute, a partly known string, ...); only its content is unknown.
func notNull(v ast.Value) bool {
	if _, ok := partial(v); ok {
		return true
	}
	o, ok := v.(ast.Object)
	if !ok {
		return false
	}
	t := o.Get(ast.StringTerm("not_null"))
	return t != nil && t.Value.Compare(ast.Boolean(true)) == 0
}

// truthyType: a marker whose type cannot be false (anything but bool).
func truthyType(m ast.Value) bool {
	o, ok := m.(ast.Object)
	if !ok {
		return false
	}
	t := o.Get(ast.StringTerm("type"))
	if t == nil {
		return false
	}
	s, ok := t.Value.(ast.String)
	return ok && s != "" && s != "bool" && s != "dynamic"
}

// knownEnds is the text before the first unknown part and after the last.
func knownEnds(s string) (prefix, suffix string) {
	i := strings.IndexRune(s, UnknownRune)
	j := strings.LastIndex(s, unknownText)
	return s[:i], s[j+len(unknownText):]
}

// knownParts is the text between unknown parts.
func knownParts(s string) []string {
	return strings.Split(s, unknownText)
}

// partialDetermined: the answer of op(s, other) is the same whatever the
// unknown parts of s turn out to be. s is the first argument of startswith,
// endswith and contains, or either side of == and !=.
func partialDetermined(op, s, other string, first bool) bool {
	prefix, suffix := knownEnds(s)
	switch op {
	case "startswith":
		if !first {
			return false
		}
		// Decided within the known prefix: other fits in it, or differs from it.
		return len(other) <= len(prefix) || !strings.HasPrefix(other, prefix)
	case "endswith":
		if !first {
			return false
		}
		return len(other) <= len(suffix) || !strings.HasSuffix(other, suffix)
	case "contains":
		if !first {
			return false
		}
		// Only "yes" is decided: other inside one known part.
		for _, part := range knownParts(s) {
			if strings.Contains(part, other) {
				return true
			}
		}
		return false
	case "equal", "neq":
		// Only "different" is decided: a known end that other does not share.
		if strings.ContainsRune(other, UnknownRune) {
			return false
		}
		return !strings.HasPrefix(other, prefix) || !strings.HasSuffix(other, suffix) ||
			len(other) < len(prefix)+len(suffix)
	}
	return false
}

// Type checks on a partly known string: it is a string, whatever it holds.
var typeChecks = map[string]bool{
	"is_string": true, "is_number": true, "is_boolean": true, "is_array": true,
	"is_object": true, "is_set": true, "is_null": true, "type_name": true,
}

// exemptUse: reading a marker here cannot change the answer.
//   - moving it into a variable (checked where the variable is used);
//   - for a value known to be set: testing that it is set (truthiness, == null,
//     != null, is_null).
func exemptUse(expr *ast.Expr, operand *ast.Term, m ast.Value, lookup func(ast.Var) ast.Value) bool {
	set := notNull(m)
	switch terms := expr.Terms.(type) {
	case *ast.Term:
		// A bare value is a truthiness test: a partly known string is a
		// string, so it passes; a marker may be false, so it does not.
		// The scanner gives the type when Terraform's evaluator knows it (cty
		// unknowns are typed): a value set and not a bool is always true.
		_, isPartial := partial(m)
		return terms.Equal(operand) && (isPartial || (set && truthyType(m)))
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
		if ps, ok := partial(m); ok {
			if typeChecks[op] && len(args) >= 1 && args[0].Equal(operand) {
				return true
			}
			// Case changes keep the unknown parts in place, so the result is a
			// partly known string again, checked where it is used. Decoding JSON
			// whose unknown parts sit inside string literals (the only place
			// U+E000 parses) puts them in decoded strings, checked where used;
			// the scanner decodes policies on the same assumption.
			if (op == "lower" || op == "upper" || op == "json.unmarshal") && len(args) == 2 && args[0].Equal(operand) {
				if v, ok := args[1].Value.(ast.Var); ok && lookup(v) == nil {
					return true
				}
			}
			if (op == "startswith" || op == "endswith" || op == "contains" || op == "equal" || op == "neq") && len(args) >= 2 {
				for i := 0; i < 2; i++ {
					if !args[i].Equal(operand) {
						continue
					}
					other := args[1-i].Value
					if v, ok := other.(ast.Var); ok {
						other = lookup(v)
					}
					if os, ok := other.(ast.String); ok && partialDetermined(op, ps, string(os), i == 0) {
						return true
					}
				}
			}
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
	// childTouched / childDocs: something evaluated under this step (any body of
	// a call made from here, succeeded or not) read a marker / looped over the
	// documents. A default or else value chosen for that call depends on it.
	childTouched bool
	childDocs    bool
	// presentation: the step only computes values for the reported fields
	// (searchKey, resourceName, ...); its reads are not part of the proof.
	presentation bool
	// unbound: the variables of expr not bound when it was entered (Eval);
	// a redo and the Exit re-check look them up as unbound.
	unbound []ast.Var
}

type tracker struct {
	debug     bool
	input     ast.Value
	frames    map[uint64][]*segment
	owner     map[uint64]*segment
	seen      map[uint64]bool
	universal map[uint64]bool
	// ruleKeysUnsure: rule values (objects) with a key that holds a marker.
	ruleKeysUnsure map[string]bool
	markedMembers  map[ast.Value][]ast.Value // per collection: its members that hold a marker
	lastExpr  map[uint64]*ast.Expr
	ruleOf    map[uint64]string    // query evaluating a rule value (no arguments, not the finding rule)
	ruleNode  map[uint64]*ast.Rule // the rule of such a query
	ruleTaint map[string]bool      // rule values that read a marker as a whole
	// Single-value rules (x := v, x if {...}): the value is certain once one
	// body succeeded with a clean proof (ruleClean); until then, any marker
	// read while evaluating it (ruleTried) makes the value, or its absence,
	// uncertain (ruleUnsure = tried and not clean).
	ruleTried  map[string]bool
	ruleClean  map[string]bool
	ruleUnsure map[string]bool
	inRecheck  bool // the Exit re-check of a proof step is running
	failRead   bool // touches applied a failOnly exemption (see failOnly)
	// recheckUnbound: during the Exit re-check, the variables the step bound.
	recheckUnbound []ast.Var
	keysMemo   map[ast.Value]bool
	infos      map[*ast.Expr]*exprInfo
	uncertain map[string]map[string]bool // set rules: elements whose presence read a marker
	varSource map[uint64]map[ast.Var]string // variable bound to a rule value, per query
	isElse    map[string]bool
	clean     map[string]interface{}
	cleanBy   map[string]map[string]bool // per DatadogPolicy rule path: findings that read no marker
	all       map[string]interface{}
	events    int
	// Per-value memo (expression facts are shared: see exprInfo).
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
	// docIter: per query, the variables bound by iterating the documents
	// (input.document[i] with i unbound). Reading input.document[i] again
	// with such an i is the same document, not a read by position.
	docIter   map[uint64]map[ast.Var]bool
	ruleBody  map[uint64]bool // queries that start a rule or function body (a new variable scope)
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
	anyTouched map[uint64]bool           // queries under which a marker was read
	funcDirty  map[string]bool           // function call (path + argument hashes) whose result read a marker
	funcAny    map[string]bool           // function call whose evaluation read a marker anywhere
	funcArity  map[string]int
	// Soundness additions (adversarial review).
	deepMemo     map[ast.Value]bool       // collection holds a marker outside _dd_meta (containsDataMarker)
	strictMemo   map[ast.Value]bool       // collection holds a marker anywhere, _dd_meta included (containsMarker)
	distinctMemo map[ast.Value]bool       // set whose members differ outside _dd_meta (dataKeysDistinct)
	pathMemo     map[pathKey]bool         // loop over a collection reaches a marker along a path
	presentation map[*ast.Expr]bool       // expressions that only feed the reported fields
	presDone     map[*ast.Rule]bool
	callArgs     map[uint64][]ast.Value   // argument values of the last call made from a query
	termArg      map[*ast.Expr]map[*ast.Term]int
	refHeads     map[*ast.Expr]map[*ast.Term]bool
}

type pathKey struct {
	coll ast.Value
	rest string
	bare bool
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
		if path, isRule := t.ruleOf[q]; isRule {
			// A marker read while computing a rule value. The value is cached, so
			// later uses are charged through ruleUnsure / ruleTaint; the use that
			// triggered this evaluation is charged here when it sits under a
			// not, comprehension, every or total (a positive use is re-checked
			// at the Exit of its own proof).
			if t.singleValue(q) {
				t.markTried(path)
			}
			if ok && s.q != q && t.universal[q] {
				t.touchSeg(s)
			}
		}
		if !ok || s.q == q {
			return
		}
		s.childTouched = true
		q = s.q
	}
}

// singleValue: q evaluates a rule with one value for its whole path
// (x := v, x if {...}), not a set or an object built key by key.
func (t *tracker) singleValue(q uint64) bool {
	r, ok := t.ruleNode[q]
	if !ok {
		return false
	}
	ref := r.Head.Ref()
	return r.Head.RuleKind() == ast.SingleValue && len(ref) > 0 && ast.Ref(ref[1:]).IsGround()
}

func (t *tracker) markTried(path string) {
	t.ruleTried[path] = true
	if !t.ruleClean[path] {
		t.ruleUnsure[path] = true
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
		if p, ok := t.ruleOf[q]; ok {
			// Recorded now, not when the rule value succeeds: a default or an
			// else chosen after a failed loop over documents depends on them too.
			t.docRule[p] = true
		}
		s, ok := t.owner[q]
		if !ok || s.q == q {
			return
		}
		s.childDocs = true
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
		// Moving the value into a variable: the variable's uses are checked
		// (varSource below), so the assignment itself reasons about nothing.
		if (op == "eq" || op == "assign") && len(terms) == 3 {
			for i := 1; i <= 2; i++ {
				if terms[i] == term && unboundVar(terms[3-i], lookup) {
					return true
				}
			}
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
			if path == "" || !t.docRule[path] || lookup(v) == nil {
				continue // not a rule value, or the variable this step binds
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

type srcBind struct {
	v    ast.Var
	path string
}

// exprInfo: facts about an expression that do not depend on bindings. The
// expressions belong to the compiled rules, so they are computed once per
// scan and shared by every traced evaluation (ResetExprInfo clears them).
type exprInfo struct {
	terms    []*ast.Term // references and variables, in walk order
	vars     []ast.Var   // the variables of terms, each once
	calls    []ast.Call  // nested calls
	refs     []ast.Ref   // every reference, in walk order
	dataRefs []string    // references to data.*, as strings
	univ     bool        // universalExpr
	src      srcBind     // x = data.path binds x to a rule value
}

// ResetExprInfo is kept for the scanner's reset hook; the facts live on each
// tracker (sharing them across traces saved no CPU on kics and cost 7% peak memory).
func ResetExprInfo() {}

func (t *tracker) infoOf(x *ast.Expr) *exprInfo {
	if in, ok := t.infos[x]; ok {
		return in
	}
	in := &exprInfo{univ: universalExpr(x)}
	ast.WalkTerms(x, func(term *ast.Term) bool {
		switch v := term.Value.(type) {
		case ast.Ref:
			in.terms = append(in.terms, term)
			in.refs = append(in.refs, v)
			if h, ok := v[0].Value.(ast.Var); ok && h.Equal(ast.DefaultRootDocument.Value) {
				in.dataRefs = append(in.dataRefs, v.String())
			}
		case ast.Var:
			in.terms = append(in.terms, term)
		case ast.Call:
			if len(v) > 0 {
				in.calls = append(in.calls, v)
			}
		}
		return false
	})
	seen := ast.NewVarSet()
	for _, term := range in.terms {
		ast.WalkVars(term, func(v ast.Var) bool {
			if !seen.Contains(v) {
				seen.Add(v)
				in.vars = append(in.vars, v)
			}
			return false
		})
	}
	if terms, ok := x.Terms.([]*ast.Term); ok && len(terms) == 3 && (opName(terms[0]) == "eq" || opName(terms[0]) == "assign") {
		for _, j := range [][2]int{{1, 2}, {2, 1}} {
			v, isVar := terms[j[0]].Value.(ast.Var)
			r, isRef := terms[j[1]].Value.(ast.Ref)
			if isVar && isRef {
				if h, ok := r[0].Value.(ast.Var); ok && h.Equal(ast.DefaultRootDocument.Value) {
					in.src = srcBind{v, r.String()} // the last match wins
				}
			}
		}
	}
	t.infos[x] = in
	return in
}

func (t *tracker) termsOf(x *ast.Expr) []*ast.Term { return t.infoOf(x).terms }
func (t *tracker) varsOf(x *ast.Expr) []ast.Var    { return t.infoOf(x).vars }
func (t *tracker) callsOf(x *ast.Expr) []ast.Call  { return t.infoOf(x).calls }
func (t *tracker) sourceOf(x *ast.Expr) srcBind    { return t.infoOf(x).src }

func (t *tracker) universalOf(x *ast.Expr) bool {
	if x == nil {
		return false
	}
	return t.infoOf(x).univ
}

func newTracker(input ast.Value) *tracker {
	t := newTrackerFields(input)
	t.varTerms = map[ast.Var]*ast.Term{}
	t.rulePaths = map[*ast.Rule]string{}
	t.policyRule = map[*ast.Rule]bool{}
	t.elseRule = map[*ast.Rule]bool{}
	t.lookupFn = t.lookupVar
	t.deepMemo = map[ast.Value]bool{}
	t.strictMemo = map[ast.Value]bool{}
	t.distinctMemo = map[ast.Value]bool{}
	t.pathMemo = map[pathKey]bool{}
	t.presentation = map[*ast.Expr]bool{}
	t.presDone = map[*ast.Rule]bool{}
	t.callArgs = map[uint64][]ast.Value{}
	t.termArg = map[*ast.Expr]map[*ast.Term]int{}
	t.refHeads = map[*ast.Expr]map[*ast.Term]bool{}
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
		seen: map[uint64]bool{}, universal: map[uint64]bool{}, ruleKeysUnsure: map[string]bool{}, markedMembers: map[ast.Value][]ast.Value{}, lastExpr: map[uint64]*ast.Expr{},
		ruleOf: map[uint64]string{}, ruleNode: map[uint64]*ast.Rule{}, ruleTaint: map[string]bool{}, ruleTried: map[string]bool{}, ruleClean: map[string]bool{}, ruleUnsure: map[string]bool{}, keysMemo: map[ast.Value]bool{}, infos: map[*ast.Expr]*exprInfo{},
		uncertain: map[string]map[string]bool{}, varSource: map[uint64]map[ast.Var]string{},
		clean: map[string]interface{}{}, all: map[string]interface{}{}, cleanBy: map[string]map[string]bool{},
		memberMemo: map[ast.Value]bool{},
		docTouched: map[uint64]bool{}, docIter: map[uint64]map[ast.Var]bool{}, ruleBody: map[uint64]bool{}, docRule: map[string]bool{}, funcDocs: map[string]bool{},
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

// opNames caches the operator name of a call term (Ref.String allocates,
// and it is asked for on most events). Terms belong to the compiled rules.
var opNames sync.Map // *ast.Term -> string

func opName(term *ast.Term) string {
	r, ok := term.Value.(ast.Ref)
	if !ok {
		return ""
	}
	if s, ok := opNames.Load(term); ok {
		return s.(string)
	}
	s := r.String()
	opNames.Store(term, s)
	return s
}

// ResetOpNames drops the operator-name cache (between scans).
func ResetOpNames() { opNames.Clear() }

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
		if t.singleValue(s.q) {
			t.markTried(r) // the step is touched, so this body's Exit is dirty
		} else {
			t.ruleTaint[r] = true
		}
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
	for p := range t.ruleUnsure {
		if s == p || strings.HasPrefix(s, p+".") || strings.HasPrefix(s, p+"[") {
			return true
		}
	}
	for p := range t.ruleTaint {
		if s == p || strings.HasPrefix(s, p+".") || strings.HasPrefix(s, p+"[") {
			return true
		}
	}
	return false
}

// lookupInUnsureKeys: s looks a key up in a rule value whose keys hold a marker.
func (t *tracker) lookupInUnsureKeys(s string) bool {
	for p := range t.ruleKeysUnsure {
		if strings.HasPrefix(s, p+".") || strings.HasPrefix(s, p+"[") {
			return true
		}
	}
	return false
}

// refsTainted: the expression uses a rule value that read a marker as a whole.
func (t *tracker) refsTainted(x *ast.Expr) bool {
	if x == nil || (len(t.ruleTaint) == 0 && len(t.ruleUnsure) == 0) {
		return false
	}
	for _, s := range t.infoOf(x).dataRefs {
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
	if t.singleValue(q) {
		t.markTried(path)
		return
	}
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
		s := r.String()
		return t.taintedPath(s) || t.lookupInUnsureKeys(s), nil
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
		if t.unsureKeys(cur) {
			return true, cur // a key not yet known may be the one looked up
		}
		if cur = stepInto(cur, k); cur == nil {
			return false, nil
		}
	}
	return false, cur
}

// unsureKeys: an object with a key that holds an unknown part ("\uE000",
// e.g. a map key interpolated from a variable, or JSON decoded from a partly
// known string): looking any key up in it, or finding it absent, reads that.
func (t *tracker) unsureKeys(v ast.Value) bool {
	o, ok := v.(ast.Object)
	if !ok {
		return false
	}
	if b, ok := t.keysMemo[v]; ok {
		return b
	}
	found := false
	o.Foreach(func(k, _ *ast.Term) {
		if !found && containsMarker(k.Value) {
			found = true
		}
	})
	t.keysMemo[v] = found
	return found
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
	t.failRead = false
	hit := false
	if len(expr.With) > 0 {
		// `with` replaces input or data for this expression; the tracker
		// follows the real input, so it cannot tell what was read.
		return true
	}
	terms, isCall := expr.Terms.([]*ast.Term)
	op := ""
	var args []*ast.Term
	if isCall && len(terms) > 0 {
		op, args = opName(terms[0]), terms[1:]
	}
	heads := t.refHeadsOf(expr)
	for _, term := range t.termsOf(expr) {
		if heads[term] {
			continue // the head of a reference: the reference itself is checked
		}
		if isWildcard(term) {
			continue // a wildcard is never read: what it is bound to is not used
		}
		var val ast.Value
		switch v := term.Value.(type) {
		case ast.Ref:
			passed, landed := t.resolve(v, lookup)
			if passed {
				return true
			}
			if t.uncertainSetUse(q, term, v, expr, op, args, lookup, universal) {
				return true
			}
			val = landed
		case ast.Var:
			val = lookup(v)
			if path := t.varSource[q][v]; path != "" && val != nil && len(t.uncertain[path]) > 0 &&
				!t.memberColl(expr, term, op, args) && !t.bindsOrLoops(term, expr, op, args, lookup, universal) {
				return true
			}
		}
		if val == nil {
			continue
		}
		if isMarker(val) {
			// A marker nested in a literal that is only moved (x := [m]) is
			// checked where x is used, as a collection holding one would be.
			if !exemptUse(expr, term, val, lookup) && !(t.argOf(expr, term) < 0 && t.movedInto(expr, term, lookup)) {
				return true
			}
			continue
		}
		// Deep-collection uses: only markers outside _dd_meta make the value deep
		// (deep is data-only); see deepExempt for the uses that cannot change.
		if t.deep(val) && !t.deepExempt(expr, term, val, op, args, lookup, universal) {
			return true
		}
		// A value holding a marker only inside _dd_meta: charged per operator.
		if u := (use{expr: expr, term: term, op: op, args: args, lookup: lookup, universal: universal}); t.metaOnly(val) && !t.metaExempt(u, val) {
			return true
		}
	}
	// Membership in a set rule value whose element read a marker.
	if t.memberUncertain(q, expr, lookup) {
		hit = true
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
	// (No closures or maps here: this runs on most events under a not.)
	var keys1, keys2 *ast.Term
	if terms, ok := expr.Terms.([]*ast.Term); ok && len(terms) == 3 && (opName(terms[0]) == "eq" || opName(terms[0]) == "assign") {
		if discardsVal(terms[1], lookup) {
			keys1 = terms[2]
		}
		if discardsVal(terms[2], lookup) {
			keys2 = terms[1]
		}
	}
	_, bare := expr.Terms.(*ast.Term)
	for _, term := range t.termsOf(expr) {
		r, ok := term.Value.(ast.Ref)
		if !ok {
			continue
		}
		v, at := t.prefixAt(r, lookup)
		if at < 0 || v == nil {
			continue
		}
		if (term == keys1 || term == keys2) && !isSet(v) {
			continue // only keys or indexes are read, and they are known
		}
		// Every member counts here: does any member reach a marker along the
		// rest of the path (or hold one where the value is used whole)? Data
		// markers first; then the members that hold markers only in _dd_meta,
		// charged per operator (metaExempt).
		if t.pathMarked(v, r[at+1:], lookup, bare) {
			return true
		}
		u := use{expr: expr, term: term, op: op, args: args, lookup: lookup, universal: universal}
		if t.metaPathMarked(v, r[at+1:], u) {
			return true
		}
	}
	if terms, ok := expr.Terms.([]*ast.Term); ok && len(terms) > 0 {
		if t.collectionHit(opName(terms[0]), terms[1:], lookup) {
			return true
		}
	}
	for _, c := range t.callsOf(expr) {
		if t.collectionHit(opName(c[0]), c[1:], lookup) {
			return true
		}
	}
	return false
}

// discardsVal: other is `_` or a variable not bound yet (the member value
// moves into it and is checked where it is used).
func discardsVal(other *ast.Term, lookup func(ast.Var) ast.Value) bool {
	if isWildcard(other) {
		return true
	}
	v, ok := other.Value.(ast.Var)
	return ok && lookup(v) == nil
}

// collectionHit: a builtin whose answer depends on every member of a
// collection argument that holds a marker member.
func (t *tracker) collectionHit(op string, args []*ast.Term, lookup func(ast.Var) ast.Value) bool {
	if !collectionOps[op] {
		return false
	}
	for i, a := range args {
		val := t.value(a, lookup)
		if val == nil || !t.hasMarkerMember(val) || isMarker(val) {
			continue // a marker as the whole argument is caught above
		}
		if isSet(val) {
			return true
		}
		if shapeOps[op] {
			continue
		}
		// some k, _ in xs: the value argument is discarded, keys are known.
		if op == "internal.member_3" && i == 2 && discardsVal(args[1], lookup) {
			continue
		}
		return true
	}
	return false
}

// plugEv plugs a term with the bindings of the current event.
func (t *tracker) plugEv(term *ast.Term) *ast.Term { return t.ev.Plug(term) }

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
		if _, ok := e.Node.(*ast.Rule); ok {
			t.ruleBody[e.QueryID] = true
		}
		if r, ok := e.Node.(*ast.Rule); ok && len(r.Head.Args) == 0 && !t.isPolicyRule(r) {
			t.ruleOf[e.QueryID] = t.pathOf(r)
			t.ruleNode[e.QueryID] = r
		}
		if r, ok := e.Node.(*ast.Rule); ok && t.isPolicyRule(r) {
			t.presentationOf(r)
		}
		// A function whose head matches a pattern (f(x, "cpu"), f({"a": x})):
		// matching an unknown argument against it reads the unknown, and a
		// failed match emits no event of its own.
		if r, ok := e.Node.(*ast.Rule); ok && len(r.Head.Args) > 0 {
			if vals := t.callArgs[e.ParentID]; vals != nil {
				for i, a := range r.Head.Args {
					if _, isVar := a.Value.(ast.Var); isVar || i >= len(vals) {
						continue
					}
					// Strict: the pattern may name _dd_meta (a head like {"_dd_meta": ...}).
					if t.holdsMarker(vals[i]) {
						if o, ok := t.owner[e.QueryID]; ok {
							t.markAny(o.q)
							t.touchSeg(o)
						}
						break
					}
				}
			}
		}
	case topdown.EvalOp, topdown.RedoOp:
		expr, ok := e.Node.(*ast.Expr)
		if !ok {
			return
		}
		// The step at expr.Index replaces the previous attempt there. Segments
		// are reused in place: a replaced step's calls have all returned, so
		// nothing writes to it any more (this keeps the traced pass from
		// allocating one segment per event).
		fs := t.frames[e.QueryID]
		i := len(fs)
		if expr.Index >= 0 && expr.Index < len(fs) {
			i = expr.Index
		}
		var prevUnbound []ast.Var
		if i < len(fs) && fs[i].expr == expr {
			prevUnbound = fs[i].unbound // a redo keeps what was unbound at the Eval
		}
		var seg *segment
		if i < cap(fs) {
			seg = fs[:i+1][i]
		}
		if seg == nil {
			seg = &segment{}
			fs = append(fs[:i], seg)
		} else {
			fs = fs[:i+1]
		}
		ub := seg.unbound[:0] // reuse the slice
		if e.Op == topdown.RedoOp && prevUnbound != nil {
			ub = prevUnbound // the same segment (fs[i]): keep its list
		}
		*seg = segment{q: e.QueryID, expr: expr, presentation: t.presentation[expr], unbound: ub}
		t.frames[e.QueryID] = fs
		t.lastExpr[e.QueryID] = expr
		if b := t.sourceOf(expr); b.path != "" {
			if t.varSource[e.QueryID] == nil {
				t.varSource[e.QueryID] = map[ast.Var]string{}
			}
			t.varSource[e.QueryID][b.v] = b.path
		}
		// Look variables up on demand instead of asking OPA to copy every
		// binding into each event (PlugLocalVars), which is the costly part.
		t.ev = e
		// On a redo, the variables this expression binds still hold the value
		// of the previous attempt; they were unbound when it started, so they
		// are looked up as unbound (recorded at the Eval).
		t.stale = nil
		if e.Op == topdown.RedoOp {
			t.stale = seg.unbound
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
		if e.Op == topdown.EvalOp && t.docsVal != nil && !t.crossDoc && t.positionalDocs(e.QueryID, expr, lookup) {
			t.crossDoc, t.crossWhy = true, "reads a document by position: "+expr.String()
		}
		if e.Op == topdown.EvalOp {
			if terms, ok := expr.Terms.([]*ast.Term); ok && len(terms) > 1 && strings.HasPrefix(opName(terms[0]), "data.") {
				vals := make([]ast.Value, len(terms)-1)
				for i, a := range terms[1:] {
					vals[i] = t.argValue(a, lookup)
				}
				t.callArgs[e.QueryID] = vals
			}
		}
		if t.presentation[expr] {
			// Only computes reported fields: its reads are not part of the
			// proof. A helper it calls can still fail, and then there is no
			// finding: a call whose proof read a marker counts (here when OPA
			// replays it from its cache, at the call's Exit otherwise).
			if e.Op == topdown.EvalOp && t.cachedCallTainted(expr, lookup, false) {
				t.touch(e.QueryID)
			}
			return
		}
		if e.Op == topdown.EvalOp {
			for _, v := range t.varsOf(expr) {
				if lookup(v) == nil {
					seg.unbound = append(seg.unbound, v)
				}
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
				t.recordRuleTaint(e.QueryID, t.plugEv)
			} else {
				t.touch(e.QueryID)
			}
		} else if t.failRead {
			t.markAny(e.QueryID) // see failOnly
			if _, isRuleValue := t.ruleOf[e.QueryID]; isRuleValue {
				// A set or object rule: the failure leaves an element out, which
				// a later lookup (`not x in s`) observes.
				t.recordRuleTaint(e.QueryID, t.plugEv)
			}
		}
	case topdown.ExitOp:
		r, ok := e.Node.(*ast.Rule)
		if !ok {
			return
		}
		dirty := false
		// Re-check every step of the proof with the final bindings: a step that
		// loops and tests in one expression (input.objs[k].public, a = b joins)
		// was evaluated before its variables were bound.
		t.ev = e
		for _, s := range t.frames[e.QueryID] {
			if s.presentation {
				if s.touched {
					dirty = true // a helper computing a reported field failed to be certain
				}
				continue
			}
			if ub := s.unbound; !s.touched && s.expr != nil && len(ub) > 0 {
				// Only steps that had unbound variables when evaluated need it.
				// Variables this step bound as a whole (x := ..., the output of a
				// call, the element of a loop) are looked up as unbound, so the
				// step reads as a binding again; loop indexes inside references
				// keep their final values.
				t.stale = outputVars(s.expr, ub)
				t.inRecheck, t.recheckUnbound = true, ub
				hit := t.touches(e.QueryID, s.expr, t.lookupFn, false) || t.cachedCallTainted(s.expr, t.lookupFn, false)
				t.inRecheck, t.recheckUnbound = false, nil
				t.stale = nil
				if hit || t.memberUncertain(e.QueryID, s.expr, t.lookupFn) {
					s.touched = true
					t.markAny(e.QueryID)
				}
			}
			if t.docsVal != nil && !t.crossDoc && s.expr != nil && t.isPolicyRule(r) {
				t.stale = outputVars(s.expr, s.unbound)
				if t.docRuleUse(e.QueryID, s.expr, t.lookupFn, false) {
					t.crossDoc, t.crossWhy = true, "uses a value built from all documents: "+s.expr.String()
				}
				t.stale = nil
			}
			if s.touched || t.refsTainted(s.expr) {
				dirty = true
			}
		}
		o, hasOwner := t.owner[e.QueryID]
		if !dirty && hasOwner && o.pending && t.isElseRule(r) {
			dirty = true
		}
		// A default, or an else at any depth, is chosen because the bodies
		// before it failed; if anything under that call read a marker, the
		// choice may be wrong.
		fallback := r.Default || t.isElseRule(r)
		if !dirty && hasOwner && fallback && o.childTouched {
			dirty = true
		}
		if hasOwner && fallback && o.childDocs {
			t.markDocs(e.QueryID)
			// A default or else chosen because no document matched: an answer
			// about the absence of a match across documents, like a negation.
			if t.docsVal != nil && !t.crossDoc {
				t.crossDoc, t.crossWhy = true, "default/else chosen after a loop over documents: "+r.Head.Ref().String()
			}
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
					if p := t.ev.Plug(a); p != nil {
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
			if t.singleValue(e.QueryID) && r.Head.Value != nil {
				// An object value with a key that holds a marker: a lookup into it
				// may hit (or miss) that key, see resolve.
				if v := t.ev.Plug(r.Head.Value); v != nil && t.unsureKeys(v.Value) {
					t.ruleKeysUnsure[path] = true
				}
			}
			if !dirty && t.singleValue(e.QueryID) {
				t.ruleClean[path] = true // one clean proof of the value
				delete(t.ruleUnsure, path)
			}
			if dirty {
				t.recordRuleTaint(e.QueryID, t.plugEv)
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
		if pk := t.ev.Plug(r.Head.Key); pk != nil && ast.IsConstant(pk.Value) {
			t.record(rulePath, pk.Value, dirty)
			return
		}
		locals := e.Locals // not e itself: a closure over e would move every event to the heap
		plugged, err := ast.TransformVars(r.Head.Key.Copy(), func(v ast.Var) (ast.Value, error) {
			if locals != nil {
				if x := locals.Get(v); x != nil {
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

// memberUncertain: x in S (or a loop over S, once x is bound) where S is a set
// rule value whose element x read a marker, or S read one as a whole.
func (t *tracker) memberUncertain(q uint64, expr *ast.Expr, lookup func(ast.Var) ast.Value) bool {
	terms, ok := expr.Terms.([]*ast.Term)
	if !ok || len(terms) < 3 {
		return false
	}
	op, args := opName(terms[0]), terms[1:]
	if op != "internal.member_2" && op != "internal.member_3" {
		return false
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
		return false
	}
	if t.taintedPath(path) {
		return true
	}
	k, ok := jsonKey(t.value(args[len(args)-2], lookup))
	return ok && t.uncertain[path][k]
}

// outputVars: the variables of unbound that expr binds as a whole: a side of
// = or :=, an argument of a call (its output), a loop element.
func outputVars(expr *ast.Expr, unbound []ast.Var) []ast.Var {
	if len(unbound) == 0 {
		return nil
	}
	terms, ok := expr.Terms.([]*ast.Term)
	if !ok {
		return nil
	}
	var out []ast.Var
	for _, a := range terms[1:] {
		v, ok := a.Value.(ast.Var)
		if !ok {
			continue
		}
		for _, u := range unbound {
			if u.Equal(v) {
				out = append(out, v)
			}
		}
	}
	return out
}

// refHeadsOf: the variables that head a reference in expr (r in r.x).
func (t *tracker) refHeadsOf(expr *ast.Expr) map[*ast.Term]bool {
	m, ok := t.refHeads[expr]
	if !ok {
		m = map[*ast.Term]bool{}
		ast.WalkTerms(expr, func(term *ast.Term) bool {
			if r, ok := term.Value.(ast.Ref); ok && len(r) > 0 {
				m[r[0]] = true
			}
			return false
		})
		t.refHeads[expr] = m
	}
	return m
}

// argOf: which argument of a call (or side of =) is term itself; -1 if none.
// A term nested in an argument (`[r]`, `{"k": r}`, a reference's key) is not
// compared as a whole with the other side, so no exemption applies to it. A
// comprehension is the exception: its value is the argument (its body is
// checked by its own query), so its terms keep the argument's exemptions.
func (t *tracker) argOf(expr *ast.Expr, term *ast.Term) int {
	m, ok := t.termArg[expr]
	if !ok {
		m = map[*ast.Term]int{}
		if terms, ok := expr.Terms.([]*ast.Term); ok && len(terms) > 1 {
			for i, a := range terms[1:] {
				m[a] = i
				switch a.Value.(type) {
				case *ast.SetComprehension, *ast.ArrayComprehension, *ast.ObjectComprehension:
					idx := i
					ast.WalkTerms(a, func(x *ast.Term) bool {
						m[x] = idx
						return false
					})
				}
			}
		}
		t.termArg[expr] = m
	}
	if i, ok := m[term]; ok {
		return i
	}
	return -1
}

// deep: a collection that holds a marker outside _dd_meta (not a marker itself).
// Data-only, so a metadata-only holder is not deep (see metaOnly).
func (t *tracker) deep(v ast.Value) bool {
	switch v.(type) {
	case *ast.Array, ast.Object, ast.Set:
	default:
		return false
	}
	if isMarker(v) {
		return false
	}
	b, ok := t.deepMemo[v]
	if !ok {
		b = containsDataMarker(v)
		t.deepMemo[v] = b
	}
	return b
}

// holdsMarker: v holds a marker anywhere, _dd_meta included (strict; memoized
// per collection). Used where the answer may depend on metadata: a positive
// equality or membership may then match a marker, and a function head may name
// _dd_meta.
func (t *tracker) holdsMarker(v ast.Value) bool {
	switch v.(type) {
	case *ast.Array, ast.Object, ast.Set:
	default:
		return v != nil && isMarker(v)
	}
	if b, ok := t.strictMemo[v]; ok {
		return b
	}
	b := containsMarker(v)
	t.strictMemo[v] = b
	return b
}

// metaOnly: v holds a marker, and only inside _dd_meta (not deep, not itself a marker).
func (t *tracker) metaOnly(v ast.Value) bool {
	return v != nil && !isMarker(v) && t.holdsMarker(v) && !t.deep(v)
}

func (t *tracker) argValue(a *ast.Term, lookup func(ast.Var) ast.Value) ast.Value {
	switch v := a.Value.(type) {
	case ast.Var, ast.Ref:
		return t.value(a, lookup)
	default:
		_ = v
		if p := t.ev.Plug(a); p != nil {
			return p.Value
		}
		return a.Value
	}
}

// unboundPattern: a variable not bound yet, or an array of them (`[a, b] := ...`).
func unboundPattern(a *ast.Term, lookup func(ast.Var) ast.Value) bool {
	if arr, ok := a.Value.(*ast.Array); ok {
		for i := 0; i < arr.Len(); i++ {
			if !unboundPattern(arr.Elem(i), lookup) {
				return false
			}
		}
		return arr.Len() > 0
	}
	return unboundVar(a, lookup)
}

func unboundVar(a *ast.Term, lookup func(ast.Var) ast.Value) bool {
	if isWildcard(a) {
		return true
	}
	v, ok := a.Value.(ast.Var)
	return ok && lookup(v) == nil
}

// Builtins that only copy or rearrange their arguments into a new value; the
// unknown parts end up in the result, which is checked where it is used.
var structuralOps = map[string]bool{
	"object.union": true, "object.union_n": true, "object.remove": true, "object.filter": true,
	"array.concat": true, "array.slice": true, "array.reverse": true,
}

// movedInto: term sits inside argument j of expr (nested in a literal, say) and
// that argument is only moved: the value of `x = arg` with x unbound, an
// argument of a user function (read in its traced body), or an argument of a
// structural builtin whose output is unbound. Nothing reads it
// here; the variable's later uses are checked where they happen.
func (t *tracker) movedInto(expr *ast.Expr, term *ast.Term, lookup func(ast.Var) ast.Value) bool {
	terms, ok := expr.Terms.([]*ast.Term)
	if !ok || len(terms) < 2 {
		return false
	}
	op, args := opName(terms[0]), terms[1:]
	j := -1
	inRef := false
	for k, a := range args {
		ast.WalkTerms(a, func(x *ast.Term) bool {
			if x == term {
				j = k
			}
			if r, isRef := x.Value.(ast.Ref); isRef && j < 0 {
				for _, st := range r[1:] {
					ast.WalkTerms(st, func(y *ast.Term) bool {
						inRef = inRef || y == term
						return inRef
					})
				}
				if inRef {
					j = k
				}
				return true
			}
			return j >= 0
		})
		if j >= 0 {
			break
		}
	}
	if j < 0 {
		return false
	}
	if v, ok := term.Value.(ast.Var); ok && t.inRecheck && t.loopVar(v) && !inRef {
		return true // a variable of a pattern this step bound (`[a, b] = xs[_]`): an output
	}
	if inRef {
		// A key of a reference: the lookup reads it, unless it is a loop index
		// this step bound itself (the Exit re-check sees its final value).
		v, ok := term.Value.(ast.Var)
		return ok && t.inRecheck && t.loopVar(v)
	}
	if strings.HasPrefix(op, "data.") {
		return true // an argument of a user function: its body is traced
	}
	if (op == "eq" || op == "assign") && len(args) == 2 {
		return unboundPattern(args[1-j], lookup) || (t.inRecheck && t.boundHere(args[1-j]))
	}
	if structuralOps[op] && unboundVar(args[len(args)-1], lookup) {
		// object.remove and object.filter read their second argument's keys.
		return !((op == "object.remove" || op == "object.filter") && j != 0)
	}
	return false
}

// failOnly records an exemption that holds only because the expression can
// only fail through the marker (a positive equality with a known side). The
// failure is not a read here, but a fallback that observes it (an else, a
// default, a negated rule value, a cached call replayed under a negation) must
// count it: touches' callers charge it with markAny.
func (t *tracker) failOnly(exempt bool) bool {
	if exempt {
		t.failRead = true
	}
	return exempt
}

// boundHere: during the Exit re-check, a is a variable, or an array of them,
// that the step being re-checked bound itself.
func (t *tracker) boundHere(a *ast.Term) bool {
	switch v := a.Value.(type) {
	case ast.Var:
		return t.loopVar(v)
	case *ast.Array:
		for i := 0; i < v.Len(); i++ {
			if !t.boundHere(v.Elem(i)) {
				return false
			}
		}
		return v.Len() > 0
	}
	return false
}

// loopVar: v was not bound when the step being re-checked was evaluated.
func (t *tracker) loopVar(v ast.Var) bool {
	for _, u := range t.recheckUnbound {
		if u.Equal(v) {
			return true
		}
	}
	return false
}

// deepExempt: using a collection that holds a marker somewhere cannot change
// the answer here. Everything not listed counts as a read.
func (t *tracker) deepExempt(expr *ast.Expr, term *ast.Term, val ast.Value, op string, args []*ast.Term,
	lookup func(ast.Var) ast.Value, universal bool) bool {
	if bare, ok := expr.Terms.(*ast.Term); ok && bare == term {
		return true // a collection is always true
	}
	i := t.argOf(expr, term)
	if i < 0 {
		return t.movedInto(expr, term, lookup)
	}
	other := func(j int) ast.Value {
		if j < 0 || j >= len(args) {
			return nil
		}
		return t.argValue(args[j], lookup)
	}
	switch op {
	case "eq", "assign":
		if len(args) != 2 {
			return false
		}
		if unboundVar(args[1-i], lookup) {
			return true // the value moves into a variable, checked where it is used
		}
		if !t.unsureKeys(val) && !t.unsureKeys(other(1-i)) && shapeDiffers(val, other(1-i)) {
			return true
		}
		// Unification of two bound values: a success in a positive context
		// is sound only if one side is fully known (no marker matched a marker).
		return t.failOnly(!universal && !t.holdsMarker(other(1-i)))
	case "equal", "neq":
		if len(args) != 2 {
			return false
		}
		if !t.unsureKeys(val) && !t.unsureKeys(other(1-i)) && shapeDiffers(val, other(1-i)) {
			return true // a collection never equals null, a scalar, or a collection of another shape
		}
		return t.failOnly(op == "equal" && !universal && !t.holdsMarker(other(1-i)))
	case "internal.member_2":
		if len(args) < 2 {
			return false
		}
		if i == 1 && unboundVar(args[0], lookup) {
			return true // a loop: each member is checked where it is used
		}
		if i == 0 {
			return false // the element: its content decides the membership
		}
		if t.membersDiffer(val, other(0)) {
			return true
		}
		return t.failOnly(!universal && !t.holdsMarker(other(0)))
	case "internal.member_3":
		if len(args) < 3 {
			return false
		}
		if i == 2 && unboundVar(args[1], lookup) {
			return true
		}
		if i < 2 {
			return false // the key or the value looked up: its content decides it
		}
		return t.failOnly(!universal && !t.holdsMarker(other(0)) && !t.holdsMarker(other(1)))
	case "count", "object.keys":
		return i == 0 && !isSet(val) && !t.unsureKeys(val) // the shape is known unless a key holds a marker; members of a set may merge
	case "print":
		return true
	case "object.get":
		if i == 1 {
			return false // the key: a marker in it decides which member is found
		}
		if i != 0 {
			return true // the default is returned as it is; its uses are checked
		}
		return !t.getPassesMarker(val, other(1))
	}
	if typeChecks[op] {
		return true
	}
	if structuralOps[op] && len(args) > 0 && unboundVar(args[len(args)-1], lookup) {
		// object.remove / object.filter: an unknown in the keys to drop or keep
		// changes which keys the result has; only the object argument may hold one.
		if (op == "object.remove" || op == "object.filter") && i != 0 {
			return false
		}
		return true
	}
	if op == "walk" && !universal && len(args) == 2 {
		// Each [path, value] pair is checked where it is used. A pair found
		// inside a marker (a path through it) is not a real value: the Exit
		// re-check, with the path bound, counts it.
		if i != 0 {
			return true
		}
		pair, ok := args[1].Value.(*ast.Array)
		if !ok || pair.Len() != 2 {
			return false
		}
		path := t.argValue(pair.Elem(0), lookup)
		if path == nil {
			return !t.inRecheck
		}
		return !t.getPassesMarker(val, path)
	}
	if strings.HasPrefix(op, "data.") {
		return true // a user function: its body is traced
	}
	return false
}

// use is the expression that reads a value: the reference term holding it, the
// operator and arguments of that expression, and whether the expression sits
// under a not, comprehension, every or total.
type use struct {
	expr      *ast.Expr
	term      *ast.Term
	op        string
	args      []*ast.Term
	lookup    func(ast.Var) ast.Value
	universal bool
}

// metaExempt: a value that holds a marker only inside _dd_meta, read by this use,
// cannot change the answer. Listed per operator; anything else counts.
//   - a truthiness test: a collection is always true;
//   - equality (==, !=, =): the other side is known (no marker) and the two
//     provably differ outside _dd_meta (the answer is fixed whatever the
//     metadata is); the other side moves into a variable (=); a positive
//     equality with a known other side (no marker of the value can match it,
//     so the proof cannot succeed through the value);
//   - membership, positive only, with a marker-free other side (a negative use
//     could be made true by a metadata marker matching);
//   - count and object.keys: the shape (a set: only when its members provably
//     differ outside _dd_meta, so none of them merge);
//   - object.get and walk along a path that does not step into a marker; walk
//     also under a not, since the pairs it binds are checked where they are used;
//   - type checks, print, and the builtins that only move the value into a
//     variable; a user function (its body is traced).
// Anything else (json.marshal, sort, max, regex, sprintf, ...) counts.
func (t *tracker) metaExempt(u use, val ast.Value) bool {
	if bare, ok := u.expr.Terms.(*ast.Term); ok && bare == u.term {
		return true
	}
	i := t.argOf(u.expr, u.term)
	if i < 0 {
		return t.movedInto(u.expr, u.term, u.lookup)
	}
	args := u.args
	other := func(j int) ast.Value {
		if j < 0 || j >= len(args) {
			return nil
		}
		return t.argValue(args[j], u.lookup)
	}
	switch u.op {
	case "eq", "assign", "equal", "neq":
		if len(args) != 2 {
			return false
		}
		if (u.op == "eq" || u.op == "assign") && unboundVar(args[1-i], u.lookup) {
			return true
		}
		o := other(1 - i)
		if o == nil {
			return false
		}
		if !t.unsureKeys(val) && !t.unsureKeys(o) && shapeDiffers(val, o) {
			return true
		}
		if t.holdsMarker(o) {
			return false // both sides may hold a marker that matches
		}
		if o.IsGround() && provablyUnequal(val, o) {
			return true
		}
		return t.failOnly(!u.universal && u.op != "neq")
	case "internal.member_2":
		if len(args) < 2 {
			return false
		}
		if i == 1 && unboundVar(args[0], u.lookup) {
			return true // a loop: each member is checked where it is used
		}
		if i == 0 {
			return false // the element: its metadata decides the membership
		}
		if t.membersDiffer(val, other(0)) {
			return true
		}
		return t.failOnly(!u.universal && !t.holdsMarker(other(0)))
	case "internal.member_3":
		if len(args) < 3 {
			return false
		}
		if i == 2 && unboundVar(args[1], u.lookup) {
			return true
		}
		if i < 2 {
			return false // the key or the value looked up: its metadata decides it
		}
		return t.failOnly(!u.universal && !t.holdsMarker(other(0)) && !t.holdsMarker(other(1)))
	case "count", "object.keys":
		return i == 0 && (!isSet(val) || t.dataKeysDistinct(val)) && !t.unsureKeys(val)
	case "print":
		return true
	case "object.get":
		if i == 1 {
			return false // the key: a marker in it decides which member is found
		}
		if i != 0 {
			return true // the default is returned as it is; its uses are checked
		}
		return !t.getPassesMarker(val, other(1))
	case "walk":
		if len(args) != 2 || u.universal {
			return false // under a not/comprehension, the paths a marker's children would add are seen
		}
		if i != 0 {
			return true
		}
		pair, ok := args[1].Value.(*ast.Array)
		if !ok || pair.Len() != 2 {
			return false
		}
		path := t.argValue(pair.Elem(0), u.lookup)
		if path == nil {
			return !t.inRecheck
		}
		return !t.getPassesMarker(val, path)
	}
	if typeChecks[u.op] {
		return true
	}
	if structuralOps[u.op] && len(args) > 0 && unboundVar(args[len(args)-1], u.lookup) {
		// object.remove / object.filter: an unknown in the keys to drop or keep
		// changes which keys the result has; only the object argument may hold one.
		if (u.op == "object.remove" || u.op == "object.filter") && i != 0 {
			return false
		}
		return true
	}
	return strings.HasPrefix(u.op, "data.") // a user function: its body is traced
}

// metaPathMarked is the metadata counterpart of pathMarked: the members that the
// universal loop reaches hold a marker only inside _dd_meta, and the use of the
// member (metaExempt) counts it or not. A set holding metadata markers may merge
// its members, so it counts whole.
func (t *tracker) metaPathMarked(coll ast.Value, rest []*ast.Term, u use) bool {
	if !t.holdsMarker(coll) {
		return false
	}
	if isSet(coll) {
		return true
	}
	return members(coll, func(m ast.Value) bool { return t.metaAlong(m, rest, u) })
}

// metaAlong: follows rest into v, like markedAlong, and charges the value it
// lands on when it holds a marker only inside _dd_meta and the use does not
// exempt it. A marker along the way is the data check's (pathMarked).
func (t *tracker) metaAlong(v ast.Value, steps []*ast.Term, u use) bool {
	for i, st := range steps {
		if v == nil || isMarker(v) {
			return false
		}
		k := st.Value
		if vv, ok := k.(ast.Var); ok {
			if k = u.lookup(vv); k == nil {
				return t.metaPathMarked(v, steps[i+1:], u)
			}
		}
		if v = stepInto(v, k); v == nil {
			return false
		}
	}
	return t.metaOnly(v) && !t.metaExempt(u, v)
}

// provablyUnequal: a and b differ whatever the markers in a's _dd_meta members
// turn out to be. b holds no marker, and a holds none outside _dd_meta. Sets are
// never provably unequal here (false).
func provablyUnequal(a, b ast.Value) bool {
	switch x := a.(type) {
	case ast.Object:
		y, ok := b.(ast.Object)
		if !ok {
			return true
		}
		differ, n := false, 0
		x.Foreach(func(k, v *ast.Term) {
			if differ || k.Equal(metaKey) {
				return
			}
			n++
			if w := y.Get(k); w == nil || provablyUnequal(v.Value, w.Value) {
				differ = true
			}
		})
		if differ {
			return true
		}
		m := 0
		y.Foreach(func(k, _ *ast.Term) {
			if !k.Equal(metaKey) {
				m++
			}
		})
		return n != m // a member of b that a lacks
	case *ast.Array:
		y, ok := b.(*ast.Array)
		if !ok || x.Len() != y.Len() {
			return true
		}
		for i := 0; i < x.Len(); i++ {
			if provablyUnequal(x.Elem(i).Value, y.Elem(i).Value) {
				return true
			}
		}
		return false
	case ast.Set:
		return false
	}
	return ast.Compare(a, b) != 0
}

// membersDiffer: elem holds no marker and every member of coll that holds one
// differs from it at a known position, so no substitution of the markers can
// make elem a member it is not (or stop it being one it is). Used for `elem in
// coll` with a known element, under a negation as well.
func (t *tracker) membersDiffer(coll, elem ast.Value) bool {
	if elem == nil || t.holdsMarker(elem) {
		return false
	}
	marked, ok := t.markedMembers[coll]
	if !ok {
		add := func(v *ast.Term) {
			if t.holdsMarker(v.Value) {
				marked = append(marked, v.Value)
			}
		}
		switch c := coll.(type) {
		case ast.Set:
			c.Foreach(add)
		case *ast.Array:
			c.Foreach(add)
		case ast.Object:
			c.Foreach(func(_, v *ast.Term) { add(v) })
		default:
			return false
		}
		t.markedMembers[coll] = marked
	}
	for _, m := range marked {
		if !knownDiffer(m, elem) {
			return false
		}
	}
	return true
}

// knownDiffer: a (which may hold markers) differs from b (which holds none) at
// a position known in a, so they differ under every substitution of a's markers.
func knownDiffer(a, b ast.Value) bool {
	if isMarker(a) {
		return false
	}
	switch x := a.(type) {
	case ast.String:
		if strings.ContainsRune(string(x), UnknownRune) {
			return false // a partly known string may become b
		}
	case ast.Object:
		y, ok := b.(ast.Object)
		if !ok {
			return true
		}
		markedKey := false
		x.Foreach(func(k, _ *ast.Term) { markedKey = markedKey || containsMarker(k.Value) })
		if x.Len() != y.Len() && !markedKey {
			return true // keys holding markers may merge, so the length proves nothing then
		}
		differ := false
		x.Foreach(func(k, v *ast.Term) {
			if differ || containsMarker(k.Value) {
				return
			}
			if w := y.Get(k); w == nil || knownDiffer(v.Value, w.Value) {
				differ = true
			}
		})
		return differ
	case *ast.Array:
		y, ok := b.(*ast.Array)
		if !ok || x.Len() != y.Len() {
			return true
		}
		for i := 0; i < x.Len(); i++ {
			if knownDiffer(x.Elem(i).Value, y.Elem(i).Value) {
				return true
			}
		}
		return false
	case ast.Set:
		return false
	}
	return ast.Compare(a, b) != 0
}

// dataKeysDistinct: the members of a set differ outside _dd_meta pairwise, so the
// set has one member per element and no metadata marker can merge two of them.
// Memoized per set.
func (t *tracker) dataKeysDistinct(v ast.Value) bool {
	s, ok := v.(ast.Set)
	if !ok {
		return false
	}
	if b, ok := t.distinctMemo[v]; ok {
		return b
	}
	seen := map[string]bool{}
	distinct := true
	s.Foreach(func(e *ast.Term) {
		if !distinct {
			return
		}
		js, err := ast.JSON(e.Value)
		if err != nil {
			distinct = false
			return
		}
		b, _ := json.Marshal(stripMeta(js))
		if seen[string(b)] {
			distinct = false
			return
		}
		seen[string(b)] = true
	})
	t.distinctMemo[v] = distinct
	return distinct
}

// stripMeta removes every _dd_meta member from a JSON value (in place).
func stripMeta(js interface{}) interface{} {
	switch x := js.(type) {
	case map[string]interface{}:
		for k := range x {
			if k == metaKeyName {
				delete(x, k)
			} else {
				x[k] = stripMeta(x[k])
			}
		}
		return x
	case []interface{}:
		for i := range x {
			x[i] = stripMeta(x[i])
		}
		return x
	}
	return js
}

// memberColl: term is the collection of x in S.
func (t *tracker) memberColl(expr *ast.Expr, term *ast.Term, op string, args []*ast.Term) bool {
	return (op == "internal.member_2" || op == "internal.member_3") && len(args) > 0 && t.argOf(expr, term) == len(args)-1
}

// shapeDiffers: a collection holding unknowns cannot be equal to other,
// whatever the unknowns are: other is not a collection of the same kind, or a
// list of another length, or an object with other keys. other must be known.
func shapeDiffers(v, other ast.Value) bool {
	if other == nil || isMarker(other) {
		return false
	}
	switch x := v.(type) {
	case *ast.Array:
		o, ok := other.(*ast.Array)
		return !ok || o.Len() != x.Len()
	case ast.Object:
		o, ok := other.(ast.Object)
		if !ok {
			return true
		}
		if o.Len() != x.Len() {
			return true
		}
		differ := false
		x.Foreach(func(k, _ *ast.Term) {
			if o.Get(k) == nil {
				differ = true
			}
		})
		return differ
	case ast.Set:
		_, ok := other.(ast.Set)
		return !ok
	}
	return false
}

// getPassesMarker: object.get(obj, key, default) would step into a marker on
// the way to key, and so return the default whatever the unknown is.
func (t *tracker) getPassesMarker(obj, key ast.Value) bool {
	var steps []ast.Value
	if arr, ok := key.(*ast.Array); ok {
		arr.Foreach(func(x *ast.Term) { steps = append(steps, x.Value) })
	} else if key != nil {
		steps = []ast.Value{key}
	} else {
		return true
	}
	cur := obj
	for _, k := range steps {
		if isMarker(cur) {
			return true
		}
		if cur = stepInto(cur, k); cur == nil {
			return false
		}
	}
	return false
}

// bindsOrLoops: term (a whole collection) only moves into a variable or is
// looped over in a positive context.
func (t *tracker) bindsOrLoops(term *ast.Term, expr *ast.Expr, op string, args []*ast.Term,
	lookup func(ast.Var) ast.Value, universal bool) bool {
	i := t.argOf(expr, term)
	switch op {
	case "eq", "assign":
		return len(args) == 2 && i >= 0 && unboundVar(args[1-i], lookup)
	case "internal.member_2":
		return !universal && i == 1 && unboundVar(args[0], lookup)
	case "internal.member_3":
		return !universal && i == 2 && unboundVar(args[1], lookup)
	}
	return false
}

// uncertainSetUse: a reference to a set rule value some of whose elements
// are uncertain (their membership read a marker): looking such an element up,
// looping over the set under a negation, or using the set whole.
func (t *tracker) uncertainSetUse(q uint64, term *ast.Term, r ast.Ref, expr *ast.Expr, op string, args []*ast.Term,
	lookup func(ast.Var) ast.Value, universal bool) bool {
	if len(t.uncertain) == 0 {
		return false
	}
	h, ok := r[0].Value.(ast.Var)
	if !ok || !h.Equal(ast.DefaultRootDocument.Value) {
		return false
	}
	for i := 1; i <= len(r); i++ {
		base := r[:i].String()
		u := t.uncertain[base]
		if len(u) == 0 {
			continue
		}
		if i == len(r) {
			if t.memberColl(expr, term, op, args) {
				return false // x in S: decided per element by memberUncertain
			}
			return !t.bindsOrLoops(term, expr, op, args, lookup, universal) // the whole set
		}
		k := r[i].Value
		if v, ok := k.(ast.Var); ok {
			if k = lookup(v); k == nil {
				return universal // a loop under a negation: every element counts
			}
		}
		if jk, ok := jsonKey(k); ok && u[jk] {
			return true
		}
		return false
	}
	return false
}

// prefixAt follows a reference until a variable that is not bound yet and
// returns the collection there and the index of that step (-1 if none).
func (t *tracker) prefixAt(r ast.Ref, lookup func(ast.Var) ast.Value) (ast.Value, int) {
	h, ok := r[0].Value.(ast.Var)
	if !ok {
		return nil, -1
	}
	var cur ast.Value
	if h.Equal(ast.InputRootDocument.Value) {
		cur = t.input
	} else if h.Equal(ast.DefaultRootDocument.Value) {
		return nil, -1
	} else {
		cur = lookup(h)
	}
	for i := 1; i < len(r); i++ {
		if cur == nil || isMarker(cur) {
			return nil, -1
		}
		k := r[i].Value
		if v, ok := k.(ast.Var); ok {
			if k = lookup(v); k == nil {
				return cur, i
			}
		}
		cur = stepInto(cur, k)
	}
	return nil, -1
}

func members(v ast.Value, f func(ast.Value) bool) bool {
	stop := false
	switch x := v.(type) {
	case *ast.Array:
		x.Foreach(func(m *ast.Term) {
			if !stop && f(m.Value) {
				stop = true
			}
		})
	case ast.Object:
		x.Foreach(func(_, m *ast.Term) {
			if !stop && f(m.Value) {
				stop = true
			}
		})
	case ast.Set:
		x.Foreach(func(m *ast.Term) {
			if !stop && f(m.Value) {
				stop = true
			}
		})
	}
	return stop
}

// pathMarked: some member of coll reaches a marker along rest, or holds an
// unknown where the expression uses the value whole (bare: a truthiness test,
// for which a collection or a partly known string is always true). Data markers
// only: members holding markers only inside _dd_meta are metaPathMarked's.
func (t *tracker) pathMarked(coll ast.Value, rest []*ast.Term, lookup func(ast.Var) ast.Value, bare bool) bool {
	cacheable := true
	for _, st := range rest {
		if _, ok := st.Value.(ast.Var); ok {
			cacheable = false
		}
	}
	restKey := ""
	for _, st := range rest {
		restKey += "/" + st.String()
	}
	key := pathKey{coll: coll, rest: restKey, bare: bare}
	if cacheable {
		if b, ok := t.pathMemo[key]; ok {
			return b
		}
	}
	b := members(coll, func(m ast.Value) bool { return t.markedAlong(m, rest, lookup, bare) })
	if isSet(coll) && t.deep(coll) {
		b = true // members may merge
	}
	if cacheable {
		t.pathMemo[key] = b
	}
	return b
}

func (t *tracker) markedAlong(v ast.Value, steps []*ast.Term, lookup func(ast.Var) ast.Value, bare bool) bool {
	for i, st := range steps {
		if isMarker(v) {
			return true
		}
		k := st.Value
		if vv, ok := k.(ast.Var); ok {
			if k = lookup(vv); k == nil {
				return t.pathMarked(v, steps[i+1:], lookup, bare)
			}
		}
		if v = stepInto(v, k); v == nil {
			return false
		}
	}
	if isMarker(v) {
		_, isPartial := partial(v)
		return !(bare && isPartial)
	}
	return t.deep(v) && !bare
}

// positionalDocs: the expression reads a document by its position, which the
// reduced input changes: a constant index, or a variable bound to a number by
// anything other than iterating the documents in this query.
func (t *tracker) positionalDocs(q uint64, expr *ast.Expr, lookup func(ast.Var) ast.Value) bool {
	found := false
	for _, r := range t.infoOf(expr).refs {
		if found {
			break
		}
		// input.document[k], or v[k] where v holds the document list.
		idx := -1
		if h, ok := r[0].Value.(ast.Var); ok {
			if len(r) >= 3 && h.Equal(ast.InputRootDocument.Value) && r[1].Equal(documentKey) {
				idx = 2
			} else if len(r) >= 2 && !h.Equal(ast.InputRootDocument.Value) && !h.Equal(ast.DefaultRootDocument.Value) {
				if v := lookup(h); v != nil && v == t.docsVal {
					idx = 1
				}
			}
		}
		if idx > 0 {
			{
				switch k := r[idx].Value.(type) {
				case ast.Number:
					found = true
				case ast.Var:
					v := lookup(k)
					if v == nil {
						if t.docIter[q] == nil {
							t.docIter[q] = map[ast.Var]bool{}
						}
						t.docIter[q][k] = true
					} else if _, isNum := v.(ast.Number); isNum && !t.iterVar(q, k) {
						found = true
					}
				}
			}
		}
	}
	return found
}

// iterVar: k was bound by iterating the documents in q or in an enclosing
// query of the same body (a not, comprehension or every inherits the scope;
// a rule or function body starts a new one).
func (t *tracker) iterVar(q uint64, k ast.Var) bool {
	for i := 0; i < 64; i++ {
		if t.docIter[q][k] {
			return true
		}
		if t.ruleBody[q] {
			return false
		}
		o, ok := t.owner[q]
		if !ok || o.q == q {
			return false
		}
		q = o.q
	}
	return false
}

var presentationBuiltins = map[string]bool{
	"sprintf": true, "concat": true, "format_int": true, "json.marshal": true, "lower": true, "upper": true,
	"trim": true, "trim_space": true, "trim_prefix": true, "trim_suffix": true, "replace": true,
	"object.get": true, "split": true, "array.concat": true,
}

// presentationOf: the expressions of a finding rule that only compute values
// for the reported fields. An expression qualifies when it binds new
// variables (an assignment, a formatting builtin, a function call) and every
// variable it binds is used only by the rule head or by such expressions.
func (t *tracker) presentationOf(r *ast.Rule) {
	if t.presDone[r] {
		return
	}
	t.presDone[r] = true
	body := r.Body
	n := len(body)
	seen := ast.NewVarSet()
	defs := make([]ast.VarSet, n)
	uses := make([]ast.VarSet, n)
	for i, e := range body {
		vs := e.Vars(ast.VarVisitorParams{SkipRefCallHead: true})
		d := ast.NewVarSet()
		for v := range vs {
			if !seen.Contains(v) && !v.IsWildcard() {
				d.Add(v)
			}
		}
		for v := range d {
			seen.Add(v)
		}
		defs[i], uses[i] = d, vs.Diff(d)
	}
	head := r.Head.Vars()
	kind := func(e *ast.Expr) bool {
		if e.Negated || len(e.With) > 0 {
			return false
		}
		terms, ok := e.Terms.([]*ast.Term)
		if !ok || len(terms) == 0 {
			return false
		}
		op := opName(terms[0])
		return op == "eq" || op == "assign" || presentationBuiltins[op] || strings.HasPrefix(op, "data.")
	}
	pres := make([]bool, n)
	for changed := true; changed; {
		changed = false
		for i := n - 1; i >= 0; i-- {
			if pres[i] || len(defs[i]) == 0 || !kind(body[i]) {
				continue
			}
			ok := true
			for v := range defs[i] {
				used := head.Contains(v)
				for j := 0; j < n && ok; j++ {
					if j == i || !uses[j].Contains(v) {
						continue
					}
					if !pres[j] {
						ok = false
					}
					used = true
				}
				if !used {
					ok = false // bound but never used: it only tests that the value exists
				}
			}
			if ok {
				pres[i] = true
				changed = true
			}
		}
	}
	for i, e := range body {
		if pres[i] {
			t.presentation[e] = true
		}
	}
}

// containsMarker: a marker occurs anywhere in v, _dd_meta included. Strict: used
// by HasMarker (the single-document shortcut and the decision to trace at all)
// and by the uses that may read metadata (holdsMarker).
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

// containsDataMarker: a marker occurs in v outside every object member named
// _dd_meta (at any depth). Used by deep only.
//
// Audit of the marker family (decision per use; "strict" = containsMarker/holdsMarker):
//   - HasMarker (api.go): strict. A document whose only marker is in _dd_meta must
//     still be traced.
//   - deep: data-only. Its uses are touches (deepExempt), markedAlong's leaf and
//     pathMarked's set merge. Deep-collection uses see metadata only through
//     metaOnly/metaExempt, per operator.
//   - deepExempt's "may the other side hold a marker" (eq, equal, member_2/3):
//     strict. A positive match can succeed through a metadata marker of the other
//     side, which the plain run cannot see.
//   - TraceEvent's function head check: strict. A head may name _dd_meta.
//   - hasMarkerMember / collectionHit: shallow (direct members only). A _dd_meta
//     object is not a marker, so metadata is never read there; unchanged.
//   - pathMarked / markedAlong (data mode): leaves use deep (data-only); a marker
//     reached along a path that names _dd_meta counts (the path reads it).
//   - metaPathMarked: enumerated members that hold metadata markers only: charged
//     per use (metaExempt). This is where `some k; r[k]` reaches _dd_meta: the
//     value counts when the expression uses it (a comparison with a metadata
//     marker can match).
//   - unsureKeys, prefix, prefixAt, getPassesMarker, stepInto: markers on the path
//     only (isMarker); unchanged. _dd_meta is an ordinary key to them.
//   - exemptUse (a marker read directly): unchanged.
func containsDataMarker(v ast.Value) bool {
	if isMarker(v) {
		return true
	}
	found := false
	switch x := v.(type) {
	case *ast.Array:
		x.Foreach(func(e *ast.Term) {
			if !found && containsDataMarker(e.Value) {
				found = true
			}
		})
	case ast.Set:
		x.Foreach(func(e *ast.Term) {
			if !found && containsDataMarker(e.Value) {
				found = true
			}
		})
	case ast.Object:
		x.Foreach(func(k, e *ast.Term) {
			if found || k.Equal(metaKey) {
				return
			}
			// Keys are identity: a marker anywhere in a key (even one holding _dd_meta)
			// makes the object data-deep.
			if containsMarker(k.Value) || containsDataMarker(e.Value) {
				found = true
			}
		})
	}
	return found
}

// record keeps one finding. Unknown values in the reported fields (a name, a
// search key) do not make it uncertain: only the proof does.
func (t *tracker) record(rulePath string, v ast.Value, dirty bool) {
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

