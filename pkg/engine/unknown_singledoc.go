/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package engine

import (
	"strings"
	"sync"

	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/open-policy-agent/opa/v1/ast"
)

// Single-document rules, for the unknown-value prototype.
//
// A rule is single-document when, statically:
//   - every DatadogPolicy body reads input only as input.document[v]... for
//     one variable v (singleDocIndexVar, the prefilter's prover), with no
//     comprehension, no `with`, no `import input`;
//   - no helper rule of the module reads input, and no library rule it can
//     reach (through calls or data references, transitively) reads input;
//   - every reported documentId is input.document[v].id.
//
// Then each finding's proof reads only the document named by its documentId,
// plus rule arguments and static data, neither of which holds markers. A
// finding in a document without a marker therefore read no marker, and needs
// no traced pass. Only findings in documents with a marker are traced.

var (
	singleDocMemo sync.Map // string (rule key) -> bool
	libInputMemo  sync.Map // *ast.Module -> map[string]bool (rule paths that read input, transitively, within the module set)
)

// ruleSingleDoc reports whether the rule module mod (with libraries libs) is
// single-document as defined above. key identifies the rule for the memo.
func ruleSingleDoc(key string, mod *ast.Module, libs []*ast.Module) bool {
	if key != "" {
		if b, ok := singleDocMemo.Load(key); ok {
			return b.(bool)
		}
	}
	b := computeSingleDoc(mod, libs)
	if key != "" {
		singleDocMemo.Store(key, b)
	}
	return b
}

func computeSingleDoc(mod *ast.Module, libs []*ast.Module) bool {
	if mod == nil || moduleUsesUnsafeBuiltin(mod) || moduleHasWith(mod) || moduleHasInputImport(mod) {
		return false
	}
	policyRules, helperReadsInput, ok := collectPolicyRules(mod)
	if !ok || helperReadsInput {
		return false
	}
	for _, r := range policyRules {
		v, ok := singleDocIndexVar(r)
		if !ok || !documentIDFromDoc(r, v) {
			return false
		}
	}
	tainted := libInputRules(libs)
	if tainted == nil {
		return false
	}
	for _, r := range mod.Rules {
		ds, dynamic := dataDeps(r, mod)
		if dynamic {
			return false
		}
		for _, d := range ds {
			if refersToTainted(d, tainted) {
				return false // a library rule that reads input
			}
		}
	}
	return true
}

// dataDeps: the data paths r reads: references (through import aliases and
// rules of the same package) and bare names of rules of the same package
// (`x in sibling_rule` parses sibling_rule as a variable until compiled).
// dynamic: a data reference whose path is not static.
func dataDeps(r *ast.Rule, m *ast.Module) (deps []string, dynamic bool) {
	heads := map[*ast.Term]bool{}
	ast.WalkTerms(r, func(t *ast.Term) bool {
		switch v := t.Value.(type) {
		case ast.Ref:
			if len(v) > 0 {
				heads[v[0]] = true
			}
			if p, resolved := resolveDataRef(v, m); resolved {
				if p == "" {
					dynamic = true
				} else {
					deps = append(deps, p)
				}
			}
		case ast.Var:
			if heads[t] {
				return false
			}
			for _, sib := range m.Rules {
				if ruleName(sib) == string(v) {
					deps = append(deps, m.Package.Path.String()+"."+string(v))
					break
				}
			}
		}
		return false
	})
	return deps, dynamic
}

// documentIDFromDoc: r reports at least one documentId and every one is
// input.document[v].id.
func documentIDFromDoc(r *ast.Rule, v ast.Var) bool {
	found, ok := 0, true
	key := ast.StringTerm("documentId")
	ast.WalkTerms(r, func(t *ast.Term) bool {
		obj, isObj := t.Value.(ast.Object)
		if !isObj || !ok {
			return !ok
		}
		if val := obj.Get(key); val != nil {
			found++
			ref, isRef := val.Value.(ast.Ref)
			if !isRef || len(ref) != 4 || !ref[0].Equal(ast.InputRootDocument) ||
				!ref[1].Equal(ast.StringTerm("document")) || !ref[3].Equal(ast.StringTerm("id")) {
				ok = false
				return true
			}
			if dv, isVar := ref[2].Value.(ast.Var); !isVar || dv != v {
				ok = false
				return true
			}
		}
		return false
	})
	return ok && found > 0
}

// libInputRules: the paths of the library rules that read input, directly or
// through other library rules. nil if a library cannot be analysed.
func libInputRules(libs []*ast.Module) map[string]bool {
	key := ""
	for _, m := range libs {
		if m == nil {
			return nil
		}
		key += m.Package.Path.String() + ";"
	}
	if v, ok := libInputMemo.Load(key); ok {
		return v.(map[string]bool)
	}
	reads := map[string]bool{}
	deps := map[string][]string{}
	for _, m := range libs {
		pkg := m.Package.Path.String()
		whole := moduleHasInputImport(m) || moduleHasWith(m)
		for _, r := range m.Rules {
			p := pkg + "." + ruleName(r)
			if whole || ruleReadsInputDocument(r) {
				reads[p] = true
			}
			ds, dynamic := dataDeps(r, m)
			if dynamic {
				reads[p] = true // dynamic data reference: assume the worst
			}
			deps[p] = append(deps[p], ds...)
		}
	}
	for changed := true; changed; {
		changed = false
		for p, ds := range deps {
			if reads[p] {
				continue
			}
			for _, d := range ds {
				if refersToTainted(d, reads) {
					reads[p] = true
					changed = true
					break
				}
			}
		}
	}
	libInputMemo.Store(key, reads)
	return reads
}

// resolveDataRef turns a reference into the data path it reads, resolving
// import aliases and rules of the same package. resolved is false for refs to
// local variables or builtins; p is "" for a dynamic data reference.
func resolveDataRef(ref ast.Ref, m *ast.Module) (p string, resolved bool) {
	if len(ref) == 0 {
		return "", false
	}
	head, ok := ref[0].Value.(ast.Var)
	if !ok {
		return "", false
	}
	var base ast.Ref
	rest := ref[1:]
	switch {
	case head.Equal(ast.DefaultRootDocument.Value):
		base = ast.Ref{ast.DefaultRootDocument}
	default:
		for _, imp := range m.Imports {
			ip, ok := imp.Path.Value.(ast.Ref)
			if !ok || len(ip) == 0 || !ip[0].Equal(ast.DefaultRootDocument) {
				continue
			}
			alias := imp.Alias
			if alias == "" {
				if s, ok := ip[len(ip)-1].Value.(ast.String); ok {
					alias = ast.Var(s)
				}
			}
			if alias == head {
				base = ip
				break
			}
		}
		if base == nil {
			for _, r := range m.Rules {
				if ruleName(r) == string(head) {
					base = append(m.Package.Path.Copy(), ast.StringTerm(string(head)))
					break
				}
			}
		}
		if base == nil {
			return "", false
		}
	}
	out := base.Copy()
	for _, t := range rest {
		if _, isStr := t.Value.(ast.String); !isStr {
			break // the path up to the first dynamic step
		}
		out = append(out, t)
	}
	if len(out) <= 1 {
		return "", true // data itself, or data[x]
	}
	return out.String(), true
}

// ruleName: the first segment of a rule's head (a.b.c := ... is under a).
func ruleName(r *ast.Rule) string {
	if ref := r.Head.Ref(); len(ref) > 0 {
		if v, ok := ref[0].Value.(ast.Var); ok {
			return string(v)
		}
	}
	return string(r.Head.Name)
}

// refersToTainted: p is a tainted path, inside one, or contains one (a whole
// package or rule set read at once).
func refersToTainted(p string, tainted map[string]bool) bool {
	for t := range tainted {
		if p == t || strings.HasPrefix(p, t+".") || strings.HasPrefix(p, t+"[") || strings.HasPrefix(t, p+".") {
			return true
		}
	}
	return false
}

// singleDocForQuery parses the query (once per query) and checks it against
// the platform's libraries.
func (q *QueryLoader) singleDocForQuery(md *model.QueryMetadata, mod *ast.Module) bool {
	if q == nil || md == nil {
		return false
	}
	libs := []*ast.Module{q.parsedCommon, q.parsedGeneric[md.Platform]}
	key := md.Query + "\x00" + md.Platform
	if v, ok := singleDocMemo.Load(key); ok {
		return v.(bool)
	}
	if mod == nil {
		var err error
		mod, err = ast.ParseModuleWithOpts(md.Query, md.Content, ast.ParserOptions{RegoVersion: ast.RegoV1})
		if err != nil {
			singleDocMemo.Store(key, false)
			return false
		}
	}
	return ruleSingleDoc(key, mod, libs)
}

// Rule kinds for the traced pass.
const (
	ruleOther  = iota // trace on the findings' documents, fall back to the full input
	ruleSingle        // single-document: skip findings in documents without a marker
	ruleJoin          // reads other documents (a helper or a library rule that reads input): trace the full input directly
)

var joinMemo sync.Map // string -> bool

// computeJoin: the module reads input outside its policy rules, or reaches a
// library rule that does. Tracing such a rule on the findings' documents only
// would just discover that and start again on the full input.
func computeJoin(mod *ast.Module, libs []*ast.Module) bool {
	if mod == nil {
		return false
	}
	if moduleHasInputImport(mod) {
		return true
	}
	_, helperReadsInput, _ := collectPolicyRules(mod)
	if helperReadsInput {
		return true
	}
	tainted := libInputRules(libs)
	if tainted == nil {
		return false
	}
	for _, r := range mod.Rules {
		ds, _ := dataDeps(r, mod)
		for _, d := range ds {
			if refersToTainted(d, tainted) {
				return true
			}
		}
	}
	return false
}

// ruleKindForQuery: ruleSingle, ruleJoin or ruleOther for this query.
func (q *QueryLoader) ruleKindForQuery(md *model.QueryMetadata, mod *ast.Module) int {
	if q == nil || md == nil {
		return ruleOther
	}
	if q.singleDocForQuery(md, mod) {
		return ruleSingle
	}
	key := md.Query + "\x00" + md.Platform
	if v, ok := joinMemo.Load(key); ok {
		if v.(bool) {
			return ruleJoin
		}
		return ruleOther
	}
	if mod == nil {
		var err error
		mod, err = ast.ParseModuleWithOpts(md.Query, md.Content, ast.ParserOptions{RegoVersion: ast.RegoV1})
		if err != nil {
			joinMemo.Store(key, false)
			return ruleOther
		}
	}
	// Measured on kics: sending join rules straight to the full input cost more
	// (23 of 55 would have been decided on the reduced input) than the wasted
	// reduced attempts it saves. Kept for the record, not used.
	j := false
	_ = computeJoin
	joinMemo.Store(key, j)
	if j {
		return ruleJoin
	}
	return ruleOther
}

