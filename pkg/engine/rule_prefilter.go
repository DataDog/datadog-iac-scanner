/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package engine

import (
	"strings"

	"github.com/open-policy-agent/opa/v1/ast"
)

// moduleHasInputImport reports whether mod imports `input` or any subpath of
// `input` (e.g. `import input.document as docs`).
func moduleHasInputImport(mod *ast.Module) bool {
	if mod == nil {
		return false
	}
	for _, imp := range mod.Imports {
		if ref, ok := imp.Path.Value.(ast.Ref); ok && len(ref) > 0 && ref[0].Equal(ast.InputRootDocument) {
			return true
		}
	}
	return false
}

// moduleHasWith reports whether mod contains any `with` replacement modifier.
func moduleHasWith(mod *ast.Module) bool {
	if mod == nil {
		return false
	}
	found := false
	ast.WalkWiths(mod, func(*ast.With) bool {
		found = true
		return true
	})
	return found
}

// moduleReadsInput reports whether any rule in mod references the `input`
// global variable (directly or via an `import input...`). Used once per loaded
// library to prove libraries do not perform hidden cross-document reads.
func moduleReadsInput(mod *ast.Module) bool {
	if mod == nil {
		return false
	}
	if moduleHasInputImport(mod) {
		return true
	}
	found := false
	ast.WalkRefs(mod, func(r ast.Ref) bool {
		if len(r) > 0 && r[0].Equal(ast.InputRootDocument) {
			found = true
			return true
		}
		return false
	})
	if found {
		return true
	}
	ast.WalkVars(mod, func(v ast.Var) bool {
		if v == ast.InputRootDocument.Value {
			found = true
			return true
		}
		return false
	})
	return found
}

// moduleUsesUnsafeBuiltin reports whether mod references any blocked builtin
// anywhere in its expressions (including nested calls inside assignments).
func moduleUsesUnsafeBuiltin(mod *ast.Module) bool {
	if mod == nil {
		return false
	}
	found := false
	ast.WalkExprs(mod, func(e *ast.Expr) bool {
		if e.IsCall() {
			if _, unsafe := unsafeRegoFunctions[e.Operator().String()]; unsafe {
				found = true
				return true
			}
		}
		return false
	})
	if found {
		return true
	}
	ast.WalkTerms(mod, func(t *ast.Term) bool {
		if call, ok := t.Value.(ast.Call); ok && len(call) > 0 {
			if _, unsafe := unsafeRegoFunctions[call[0].String()]; unsafe {
				found = true
				return true
			}
		}
		return false
	})
	return found
}

// extractLibSubtreeFuncs inspects a parsed platform library AST and returns
// single-parameter helper functions whose return value (or named object fields
// of the return value) is provably a subtree of the input argument in every
// rule branch (e.g., k8s `spec_info(document)` returns `{"spec": document...}`).
func extractLibSubtreeFuncs(mod *ast.Module) map[string]map[string]bool {
	if mod == nil || moduleHasWith(mod) {
		return nil
	}
	byName := make(map[string][]*ast.Rule)
	for _, r := range mod.Rules {
		if r.Head == nil || len(r.Head.Args) != 1 {
			continue
		}
		name := string(r.Head.Name)
		for cur := r; cur != nil; cur = cur.Else {
			byName[name] = append(byName[name], cur)
		}
	}

	out := make(map[string]map[string]bool)
	for name, branches := range byName {
		if fields := intersectBranchSubtreeFields(branches); len(fields) > 0 {
			out[name] = fields
		}
	}
	return out
}

func intersectBranchSubtreeFields(branches []*ast.Rule) map[string]bool {
	var common map[string]bool
	for bi, r := range branches {
		if r.Head == nil || len(r.Head.Args) != 1 {
			return nil
		}
		argVar, ok := r.Head.Args[0].Value.(ast.Var)
		if !ok || argVar.IsWildcard() {
			return nil
		}
		bf := branchSubtreeFields(r, argVar)
		if len(bf) == 0 {
			return nil
		}
		if bi == 0 {
			common = bf
			continue
		}
		for k := range common {
			if !bf[k] {
				delete(common, k)
			}
		}
		if len(common) == 0 {
			return nil
		}
	}
	return common
}

func resolveHeadReturnTerm(r *ast.Rule) *ast.Term {
	val := r.Head.Value
	if val == nil {
		return nil
	}
	v, isVar := val.Value.(ast.Var)
	if !isVar {
		return val
	}
	for _, expr := range r.Body {
		lhs, rhs, ok := topLevelAssignOperands(expr)
		if !ok {
			continue
		}
		if lv, ok := lhs.Value.(ast.Var); ok && lv == v {
			return rhs
		}
		if rv, ok := rhs.Value.(ast.Var); ok && rv == v {
			return lhs
		}
	}
	return val
}

func branchSubtreeFields(r *ast.Rule, argVar ast.Var) map[string]bool {
	val := resolveHeadReturnTerm(r)
	if val == nil {
		return nil
	}
	fields := make(map[string]bool)
	switch tv := val.Value.(type) {
	case ast.Ref:
		if len(tv) >= 1 {
			if rv, ok := tv[0].Value.(ast.Var); ok && rv == argVar {
				fields[""] = true
			}
		}
	case ast.Object:
		_ = tv.Iter(func(k, v *ast.Term) error {
			ks, ok := k.Value.(ast.String)
			if !ok {
				return nil
			}
			if ref, ok := v.Value.(ast.Ref); ok && len(ref) >= 1 {
				if rv, ok := ref[0].Value.(ast.Var); ok && rv == argVar {
					fields[string(ks)] = true
				}
			}
			return nil
		})
	}
	return fields
}

func topLevelAssignOperands(expr *ast.Expr) (lhs, rhs *ast.Term, ok bool) {
	if expr.Negated || !expr.IsCall() {
		return nil, nil, false
	}
	op := expr.Operator().String()
	if op != ast.Assign.Name && op != ast.Equal.Name && op != ast.Equality.Name {
		return nil, nil, false
	}
	ops := expr.Operands()
	if len(ops) != 2 {
		return nil, nil, false
	}
	return ops[0], ops[1], true
}

// analyzeRuleFilter inspects a parsed rule module and returns a sound
// ruleDocFilter for supported platforms (terraform, kubernetes, cloudformation).
// Any unrecognized pattern conservatively returns an unconstrained filter.
func analyzeRuleFilter(
	mod *ast.Module,
	platform string,
	libReadsInput bool,
	libSubtreeFuncs map[string]map[string]bool,
) ruleDocFilter {
	canonPlat := canonicalPlatformKey(platform)
	if mod == nil || (canonPlat != platformTerraform && canonPlat != platformKubernetes && canonPlat != platformCloudFormation) {
		return ruleDocFilter{}
	}
	if moduleUsesUnsafeBuiltin(mod) || moduleHasWith(mod) {
		return ruleDocFilter{}
	}

	policyRules, helperReadsInput, ok := collectPolicyRules(mod)
	if !ok {
		return ruleDocFilter{}
	}

	constSets := extractConstStringSets(mod)
	allSingleDoc := !libReadsInput && !helperReadsInput && !moduleHasInputImport(mod) && allRulesSingleDoc(policyRules)

	switch canonPlat {
	case platformTerraform:
		return analyzeTerraformRule(policyRules, constSets, allSingleDoc)
	case platformKubernetes:
		return analyzeKubernetesRule(mod, policyRules, constSets, libSubtreeFuncs, allSingleDoc)
	case platformCloudFormation:
		return analyzeCloudFormationRule(policyRules, constSets, allSingleDoc)
	default:
		return ruleDocFilter{}
	}
}

func collectPolicyRules(mod *ast.Module) (policyRules []*ast.Rule, helperReadsInput, ok bool) {
	for _, r := range mod.Rules {
		if r.Head != nil && r.Head.Name == policyRuleName {
			if r.Else != nil {
				return nil, false, false
			}
			policyRules = append(policyRules, r)
			continue
		}
		if ruleReadsInputDocument(r) {
			helperReadsInput = true
		}
	}
	return policyRules, helperReadsInput, len(policyRules) > 0
}

func allRulesSingleDoc(rules []*ast.Rule) bool {
	for _, r := range rules {
		if _, ok := singleDocIndexVar(r); !ok {
			return false
		}
	}
	return true
}

func ruleReadsInputDocument(r *ast.Rule) bool {
	found := false
	ast.WalkRefs(r, func(ref ast.Ref) bool {
		if len(ref) > 0 && ref[0].Equal(ast.InputRootDocument) {
			if len(ref) >= 2 {
				if s, ok := ref[1].Value.(ast.String); ok && s == regoInputArgumentsKey {
					return false
				}
			}
			found = true
			return true
		}
		return false
	})
	if found {
		return true
	}
	ast.WalkTerms(r, func(t *ast.Term) bool {
		if v, ok := t.Value.(ast.Var); ok && v == ast.InputRootDocument.Value {
			found = true
			return true
		}
		return false
	})
	return found
}

// singleDocIndexVar verifies that every reference to `input` in r (other than
// `input.arguments...`) has the form `input.document[v]...` for the exact same
// non-wildcard variable `v`, AND that `v` is never used outside `input.document[v]`
// and `some` declarations.
func singleDocIndexVar(r *ast.Rule) (ast.Var, bool) {
	hasClosure := false
	ast.WalkClosures(r, func(interface{}) bool {
		hasClosure = true
		return true
	})
	if hasClosure {
		return "", false
	}
	allowed := collectSomeDeclTerms(r)
	docVar, ok := findSingleInputDocVar(r, allowed)
	if !ok {
		return "", false
	}
	if hasDisallowedInputOrDocVar(r, docVar, allowed) {
		return "", false
	}
	return docVar, true
}

func collectSomeDeclTerms(r *ast.Rule) map[*ast.Term]struct{} {
	allowed := make(map[*ast.Term]struct{})
	ast.WalkExprs(r, func(e *ast.Expr) bool {
		if decl, isSome := e.Terms.(*ast.SomeDecl); isSome {
			for _, t := range decl.Symbols {
				allowed[t] = struct{}{}
			}
		}
		return false
	})
	return allowed
}

func findSingleInputDocVar(r *ast.Rule, allowed map[*ast.Term]struct{}) (ast.Var, bool) {
	var docVar ast.Var
	hasDocVar := false
	ok := true

	ast.WalkTerms(r, func(t *ast.Term) bool {
		if !ok {
			return true
		}
		val, isRef := t.Value.(ast.Ref)
		if !isRef || len(val) == 0 || !val[0].Equal(ast.InputRootDocument) {
			return false
		}
		if len(val) >= 2 {
			if s, isStr := val[1].Value.(ast.String); isStr && s == regoInputArgumentsKey {
				allowed[val[0]] = struct{}{}
				return false
			}
		}
		v, valid := extractSingleDocSubscript(val)
		if !valid || (hasDocVar && docVar != v) {
			ok = false
			return true
		}
		docVar = v
		hasDocVar = true
		allowed[val[0]] = struct{}{}
		allowed[val[2]] = struct{}{}
		return false
	})
	return docVar, ok && hasDocVar
}

func extractSingleDocSubscript(ref ast.Ref) (ast.Var, bool) {
	if len(ref) < 3 {
		return "", false
	}
	if s, isStr := ref[1].Value.(ast.String); !isStr || s != regoInputDocumentKey {
		return "", false
	}
	v, isVar := ref[2].Value.(ast.Var)
	if !isVar || v.IsWildcard() {
		return "", false
	}
	return v, true
}

func hasDisallowedInputOrDocVar(r *ast.Rule, docVar ast.Var, allowed map[*ast.Term]struct{}) bool {
	disallowed := false
	ast.WalkTerms(r, func(t *ast.Term) bool {
		if disallowed {
			return true
		}
		v, isVar := t.Value.(ast.Var)
		if !isVar {
			return false
		}
		if v == ast.InputRootDocument.Value || v == docVar {
			if _, ok := allowed[t]; !ok {
				disallowed = true
				return true
			}
		}
		return false
	})
	return disallowed
}

func isTrivialRuleBody(body ast.Body) bool {
	if len(body) == 0 {
		return true
	}
	return len(body) == 1 && body[0].Equal(trivialTrueExpr)
}

// extractConstStringSets collects module-level constant string sets/arrays
// (e.g. `kinds := {"Deployment", "DaemonSet"}`). Only complete, single-name
// rules defined once unconditionally are recorded so partial objects, partial
// sets, and multi-branch definitions are never misread.
func extractConstStringSets(mod *ast.Module) map[string][]string {
	counts := make(map[ast.Var]int, len(mod.Rules))
	for _, r := range mod.Rules {
		if r.Head != nil {
			counts[r.Head.Name]++
		}
	}
	out := make(map[string][]string)
	for _, r := range mod.Rules {
		if !isCompleteConstRule(r, counts) {
			continue
		}
		if strs, ok := extractStringLiterals(r.Head.Value.Value); ok && len(strs) > 0 {
			out[string(r.Head.Name)] = strs
		}
	}
	return out
}

func isCompleteConstRule(r *ast.Rule, counts map[ast.Var]int) bool {
	if r.Head == nil || r.Default || r.Else != nil || len(r.Head.Args) > 0 || r.Head.Value == nil {
		return false
	}
	if counts[r.Head.Name] != 1 || !isTrivialRuleBody(r.Body) {
		return false
	}
	return r.Head.DocKind() == ast.CompleteDoc && r.Head.Key == nil && len(r.Head.Ref()) == 1
}

// bodyConstSets removes any module-level constant name that body locally
// shadows via `:=`, `some`, or `every` bindings so local definitions are never
// resolved to module-level constants.
func bodyConstSets(body ast.Body, moduleConstSets map[string][]string) map[string][]string {
	if len(moduleConstSets) == 0 {
		return nil
	}
	var shadowed map[string]struct{}
	mark := func(v ast.Var) {
		name := string(v)
		if _, exists := moduleConstSets[name]; !exists {
			return
		}
		if shadowed == nil {
			shadowed = make(map[string]struct{}, 2)
		}
		shadowed[name] = struct{}{}
	}
	for _, expr := range body {
		collectExprLocalBindings(expr, mark)
	}
	if len(shadowed) == 0 {
		return moduleConstSets
	}
	filtered := make(map[string][]string, len(moduleConstSets)-len(shadowed))
	for k, v := range moduleConstSets {
		if _, isShadowed := shadowed[k]; !isShadowed {
			filtered[k] = v
		}
	}
	return filtered
}

func collectExprLocalBindings(expr *ast.Expr, mark func(ast.Var)) {
	switch terms := expr.Terms.(type) {
	case *ast.SomeDecl:
		for _, t := range terms.Symbols {
			ast.WalkVars(t, func(v ast.Var) bool {
				mark(v)
				return false
			})
		}
	case *ast.Every:
		if terms.Key != nil {
			if v, ok := terms.Key.Value.(ast.Var); ok {
				mark(v)
			}
		}
		if terms.Value != nil {
			if v, ok := terms.Value.Value.(ast.Var); ok {
				mark(v)
			}
		}
	default:
		if expr.IsCall() && expr.Operator().String() == ast.Assign.Name {
			if ops := expr.Operands(); len(ops) == 2 {
				ast.WalkVars(ops[0], func(v ast.Var) bool {
					mark(v)
					return false
				})
			}
		}
	}
}

func allNonEmptyStrings(strs []string) bool {
	if len(strs) == 0 {
		return false
	}
	for _, s := range strs {
		if s == "" {
			return false
		}
	}
	return true
}

func allIndexableKeys(strs []string) bool {
	if len(strs) == 0 {
		return false
	}
	for _, s := range strs {
		if s == "" || s[0] == '_' {
			return false
		}
	}
	return true
}

func extractStringLiterals(v ast.Value) ([]string, bool) {
	switch c := v.(type) {
	case ast.Set:
		out := make([]string, 0, c.Len())
		ok := true
		c.Foreach(func(t *ast.Term) {
			if s, isStr := t.Value.(ast.String); isStr {
				out = append(out, string(s))
			} else {
				ok = false
			}
		})
		return out, ok && len(out) > 0
	case *ast.Array:
		out := make([]string, 0, c.Len())
		for i := 0; i < c.Len(); i++ {
			s, isStr := c.Elem(i).Value.(ast.String)
			if !isStr {
				return nil, false
			}
			out = append(out, string(s))
		}
		return out, len(out) > 0
	}
	return nil, false
}

// bodyAliases tracks simple top-level non-negated variable assignments to
// input.document[i] within a single rule body.
type bodyAliases struct {
	docVars map[ast.Var]ast.Var
}

func collectBodyDocAliases(body ast.Body) bodyAliases {
	a := bodyAliases{docVars: make(map[ast.Var]ast.Var)}
	for _, expr := range body {
		lhs, rhs, ok := topLevelAssignOperands(expr)
		if !ok {
			continue
		}
		a.tryBindDoc(lhs, rhs)
		a.tryBindDoc(rhs, lhs)
	}
	return a
}

func (a bodyAliases) tryBindDoc(lhs, rhs *ast.Term) {
	v, ok := lhs.Value.(ast.Var)
	if !ok || v.IsWildcard() {
		return
	}
	if idxVar, isDoc := matchInputDocRef(rhs); isDoc {
		a.docVars[v] = idxVar
	}
}

func matchInputDocRef(t *ast.Term) (ast.Var, bool) {
	ref, ok := t.Value.(ast.Ref)
	if !ok || len(ref) != 3 {
		return "", false
	}
	if !ref[0].Equal(ast.InputRootDocument) {
		return "", false
	}
	if s, ok := ref[1].Value.(ast.String); !ok || s != regoInputDocumentKey {
		return "", false
	}
	v, ok := ref[2].Value.(ast.Var)
	if !ok {
		return "", false
	}
	return v, true
}

func (a bodyAliases) docRefTail(ref ast.Ref) ([]*ast.Term, bool) {
	if len(ref) >= 4 && ref[0].Equal(ast.InputRootDocument) {
		if s, ok := ref[1].Value.(ast.String); ok && s == regoInputDocumentKey {
			if _, isVar := ref[2].Value.(ast.Var); isVar {
				return ref[3:], true
			}
		}
	}
	if len(ref) >= 2 {
		if v, ok := ref[0].Value.(ast.Var); ok {
			if _, isAlias := a.docVars[v]; isAlias {
				return ref[1:], true
			}
		}
	}
	return nil, false
}

func collectVarStringConstraints(body ast.Body, constSets map[string][]string) (exact, lower map[ast.Var][]string) {
	exact = make(map[ast.Var][]string)
	lower = make(map[ast.Var][]string)

	for _, expr := range body {
		if expr.Negated {
			continue
		}
		collectExprStringConstraint(expr, constSets, exact, lower)
	}
	return exact, lower
}

func collectExprStringConstraint(expr *ast.Expr, constSets map[string][]string, exact, lower map[ast.Var][]string) {
	if expr.IsCall() {
		op := expr.Operator().String()
		ops := expr.Operands()
		if len(ops) != 2 {
			return
		}
		switch op {
		case ast.Equal.Name, ast.Equality.Name, ast.Assign.Name:
			extractEqStringConstraint(ops[0], ops[1], constSets, exact, lower)
			extractEqStringConstraint(ops[1], ops[0], constSets, exact, lower)
		case ast.Member.Name:
			if v, ok := ops[0].Value.(ast.Var); ok && !v.IsWildcard() {
				if strs, ok := resolveStringCollection(ops[1], constSets); ok {
					exact[v] = append(exact[v], strs...)
				}
			}
		}
		return
	}
	if t, ok := expr.Terms.(*ast.Term); ok {
		if ref, ok := t.Value.(ast.Ref); ok && len(ref) == 2 {
			if v, ok := ref[1].Value.(ast.Var); ok && !v.IsWildcard() {
				if strs, ok := resolveStringCollection(ref[0], constSets); ok {
					exact[v] = append(exact[v], strs...)
				}
			}
		}
	}
}

func extractEqStringConstraint(lhs, rhs *ast.Term, constSets map[string][]string, exact, lower map[ast.Var][]string) {
	if v, ok := lhs.Value.(ast.Var); ok && !v.IsWildcard() {
		if s, ok := rhs.Value.(ast.String); ok {
			exact[v] = append(exact[v], string(s))
			return
		}
		if ref, ok := rhs.Value.(ast.Ref); ok && len(ref) == 2 {
			if strs, ok := resolveStringCollection(ref[0], constSets); ok {
				exact[v] = append(exact[v], strs...)
				return
			}
		}
	}
	if call, ok := lhs.Value.(ast.Call); ok && len(call) == 2 && call[0].String() == ast.Lower.Name {
		if v, ok := call[1].Value.(ast.Var); ok && !v.IsWildcard() {
			if s, ok := rhs.Value.(ast.String); ok {
				lower[v] = append(lower[v], strings.ToLower(string(s)))
			}
		}
	}
}

func resolveStringCollection(t *ast.Term, constSets map[string][]string) ([]string, bool) {
	if strs, ok := extractStringLiterals(t.Value); ok {
		return strs, true
	}
	if v, ok := t.Value.(ast.Var); ok {
		if strs, exists := constSets[string(v)]; exists {
			return strs, true
		}
	}
	return nil, false
}

// walkTopLevelNonNegatedRefs visits refs in a single top-level non-negated
// expression without descending into comprehensions or closures.
func walkTopLevelNonNegatedRefs(expr *ast.Expr, fn func(ast.Ref)) {
	if expr.Negated {
		return
	}
	var visit func(interface{})
	visit = func(x interface{}) {
		switch node := x.(type) {
		case *ast.Term:
			if node != nil {
				visit(node.Value)
			}
		case []*ast.Term:
			for _, t := range node {
				visit(t)
			}
		case ast.Call:
			for _, t := range node {
				visit(t)
			}
		case ast.Ref:
			fn(node)
			for _, t := range node {
				visit(t)
			}
		case *ast.Array:
			for i := 0; i < node.Len(); i++ {
				visit(node.Elem(i))
			}
		case ast.Object:
			_ = node.Iter(func(k, v *ast.Term) error {
				visit(k)
				visit(v)
				return nil
			})
		case ast.Set:
			node.Foreach(func(t *ast.Term) { visit(t) })
		}
	}
	visit(expr.Terms)
}


// propagateSubtreeBindings runs a fixed-point loop over top-level assignments in
// body, calling bind(lhs, rhs) and bind(rhs, lhs) until no new bindings are
// discovered or maxPasses is reached.
func propagateSubtreeBindings(body ast.Body, maxPasses int, bind func(lhs, rhs *ast.Term) bool) {
	for range maxPasses {
		changed := false
		for _, expr := range body {
			lhs, rhs, ok := topLevelAssignOperands(expr)
			if !ok {
				continue
			}
			changed = bind(lhs, rhs) || changed
			changed = bind(rhs, lhs) || changed
		}
		if !changed {
			break
		}
	}
}
