/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package engine

import (
	"maps"
	"slices"
	"sort"
	"strings"

	"github.com/open-policy-agent/opa/v1/ast"
)

func analyzeKubernetesRule(
	mod *ast.Module,
	policyRules []*ast.Rule,
	constSets map[string][]string,
	libSubtreeFuncs map[string]map[string]bool,
	canSubset bool,
) ruleDocFilter {
	if filter, ok := analyzeKubernetesKinds(policyRules, constSets, canSubset); ok {
		return filter
	}
	if len(policyRules) != 1 {
		return ruleDocFilter{}
	}
	k8sLibAliases := findPlatformLibAliases(mod, "k8s")
	conjuncts := extractK8sBodyKeyConjuncts(policyRules[0].Body, constSets, k8sLibAliases, libSubtreeFuncs)
	if len(conjuncts) == 0 {
		return ruleDocFilter{}
	}
	return ruleDocFilter{
		constrained:     true,
		canSubset:       canSubset,
		platform:        platformKubernetes,
		k8sKeyConjuncts: conjuncts,
	}
}

func analyzeKubernetesKinds(policyRules []*ast.Rule, constSets map[string][]string, canSubset bool) (ruleDocFilter, bool) {
	exactSet := make(map[string]struct{})
	lowerSet := make(map[string]struct{})

	for _, r := range policyRules {
		ex, lo := extractK8sBodyKinds(r.Body, constSets)
		if len(ex) == 0 && len(lo) == 0 {
			return ruleDocFilter{}, false
		}
		for _, k := range ex {
			exactSet[k] = struct{}{}
		}
		for _, k := range lo {
			lowerSet[k] = struct{}{}
		}
	}
	exact := sortedMapKeys(exactSet)
	lower := sortedMapKeys(lowerSet)
	var kb strings.Builder
	kb.WriteString("e:")
	kb.WriteString(strings.Join(exact, ","))
	kb.WriteString("|l:")
	kb.WriteString(strings.Join(lower, ","))
	return ruleDocFilter{
		constrained: true,
		canSubset:   canSubset,
		platform:    platformKubernetes,
		k8sExact:    exact,
		k8sLower:    lower,
		cacheKey:    kb.String(),
	}, true
}

func sortedMapKeys(m map[string]struct{}) []string {
	return slices.Sorted(maps.Keys(m))
}

func findPlatformLibAliases(mod *ast.Module, libName string) map[string]bool {
	aliases := make(map[string]bool)
	for _, imp := range mod.Imports {
		ref, ok := imp.Path.Value.(ast.Ref)
		if !ok || len(ref) != 3 || !ref[0].Equal(ast.DefaultRootDocument) {
			continue
		}
		s1, ok1 := ref[1].Value.(ast.String)
		s2, ok2 := ref[2].Value.(ast.String)
		if ok1 && ok2 && s1 == "generic" && string(s2) == libName {
			if imp.Alias != "" {
				aliases[string(imp.Alias)] = true
			} else {
				aliases[libName] = true
			}
		}
	}
	return aliases
}

type k8sSubtreeTracker struct {
	aliases         bodyAliases
	docSubtreeVars  map[ast.Var]bool
	wrappedSubtrees map[ast.Var]map[string]bool
	k8sLibAliases   map[string]bool
	libSubtreeFuncs map[string]map[string]bool
}

func (tr *k8sSubtreeTracker) isSubtreeRef(ref ast.Ref) (int, bool) {
	if _, ok := tr.aliases.docRefTail(ref); ok {
		if len(ref) >= 4 && ref[0].Equal(ast.InputRootDocument) {
			return 3, true
		}
		return 1, true
	}
	if len(ref) < 2 {
		return 0, false
	}
	v, ok := ref[0].Value.(ast.Var)
	if !ok {
		return 0, false
	}
	if tr.docSubtreeVars[v] {
		return 1, true
	}
	if fields, ok := tr.wrappedSubtrees[v]; ok {
		if f, ok := ref[1].Value.(ast.String); ok && fields[string(f)] {
			return 2, true
		}
	}
	return 0, false
}

func (tr *k8sSubtreeTracker) isSubtreeTerm(t *ast.Term) bool {
	if v, ok := t.Value.(ast.Var); ok {
		return tr.docSubtreeVars[v]
	}
	if ref, ok := t.Value.(ast.Ref); ok {
		_, ok := tr.isSubtreeRef(ref)
		return ok
	}
	return false
}

func (tr *k8sSubtreeTracker) bind(lhs, rhs *ast.Term) bool {
	v, ok := lhs.Value.(ast.Var)
	if !ok || v.IsWildcard() {
		return false
	}
	if tr.isSubtreeTerm(rhs) {
		if !tr.docSubtreeVars[v] {
			tr.docSubtreeVars[v] = true
			return true
		}
		return false
	}
	return tr.bindLibCall(v, rhs)
}

func (tr *k8sSubtreeTracker) bindLibCall(v ast.Var, rhs *ast.Term) bool {
	call, ok := rhs.Value.(ast.Call)
	if !ok || len(call) != 2 || !tr.isSubtreeTerm(call[1]) {
		return false
	}
	fnRef, ok := call[0].Value.(ast.Ref)
	if !ok || len(fnRef) != 2 {
		return false
	}
	alias, ok1 := fnRef[0].Value.(ast.Var)
	fnName, ok2 := fnRef[1].Value.(ast.String)
	if !ok1 || !ok2 || !tr.k8sLibAliases[string(alias)] {
		return false
	}
	fields, ok := tr.libSubtreeFuncs[string(fnName)]
	if !ok {
		return false
	}
	changed := false
	if fields[""] && !tr.docSubtreeVars[v] {
		tr.docSubtreeVars[v] = true
		changed = true
	}
	if _, exists := tr.wrappedSubtrees[v]; !exists {
		tr.wrappedSubtrees[v] = fields
		changed = true
	}
	return changed
}

func (tr *k8sSubtreeTracker) propagate(body ast.Body) {
	propagateSubtreeBindings(body, maxSubtreePass, tr.bind)
}

// extractK8sBodyKeyConjuncts finds object keys (or finite OR-sets of keys) that
// MUST exist inside `input.document[i]` for a single-body K8s rule to match.
func extractK8sBodyKeyConjuncts(
	body ast.Body,
	constSets map[string][]string,
	k8sLibAliases map[string]bool,
	libSubtreeFuncs map[string]map[string]bool,
) [][]string {
	scopedSets := bodyConstSets(body, constSets)
	aliases := collectBodyDocAliases(body)
	exactVar, _ := collectVarStringConstraints(body, scopedSets)

	docSubtreeVars := make(map[ast.Var]bool, len(aliases.docVars)+aliasExtraCap)
	for v := range aliases.docVars {
		docSubtreeVars[v] = true
	}
	tracker := &k8sSubtreeTracker{
		aliases:         aliases,
		docSubtreeVars:  docSubtreeVars,
		wrappedSubtrees: make(map[ast.Var]map[string]bool),
		k8sLibAliases:   k8sLibAliases,
		libSubtreeFuncs: libSubtreeFuncs,
	}
	tracker.propagate(body)

	seenGroups := make(map[string]struct{})
	var conjuncts [][]string
	for _, expr := range body {
		if expr.Negated {
			continue
		}
		walkTopLevelNonNegatedRefs(expr, func(ref ast.Ref) {
			start, ok := tracker.isSubtreeRef(ref)
			if !ok {
				return
			}
			for i := start; i < len(ref); i++ {
				if group := k8sStepKeys(ref[i].Value, exactVar, scopedSets); len(group) > 0 {
					conjuncts = appendUniqueKeyGroup(conjuncts, seenGroups, group)
				}
			}
		})
	}
	return conjuncts
}

func k8sStepKeys(v ast.Value, exactVar map[ast.Var][]string, constSets map[string][]string) []string {
	switch step := v.(type) {
	case ast.String:
		return []string{string(step)}
	case ast.Var:
		return exactVar[step]
	case ast.Ref:
		if len(step) == 2 {
			if strs, ok := resolveStringCollection(step[0], constSets); ok {
				return strs
			}
		}
	}
	return nil
}

func appendUniqueKeyGroup(conjuncts [][]string, seen map[string]struct{}, keys []string) [][]string {
	if !allIndexableKeys(keys) {
		return conjuncts
	}
	cp := make([]string, len(keys))
	copy(cp, keys)
	sort.Strings(cp)
	w := 1
	for i := 1; i < len(cp); i++ {
		if cp[i] != cp[w-1] {
			cp[w] = cp[i]
			w++
		}
	}
	cp = cp[:w]
	sig := strings.Join(cp, ",")
	if _, exists := seen[sig]; exists {
		return conjuncts
	}
	seen[sig] = struct{}{}
	return append(conjuncts, cp)
}

func extractK8sBodyKinds(body ast.Body, constSets map[string][]string) (exact, lower []string) {
	scopedSets := bodyConstSets(body, constSets)
	aliases := collectBodyDocAliases(body)
	exactVar, lowerVar := collectVarStringConstraints(body, scopedSets)

	for v := range collectKindAliasVars(body, aliases) {
		if ex := exactVar[v]; allNonEmptyStrings(ex) {
			exact = append(exact, ex...)
		}
		if lo := lowerVar[v]; allNonEmptyStrings(lo) {
			lower = append(lower, lo...)
		}
	}

	for _, expr := range body {
		if expr.Negated {
			continue
		}
		ex, lo := extractDirectKindExpr(expr, aliases, scopedSets)
		if allNonEmptyStrings(ex) {
			exact = append(exact, ex...)
		}
		if allNonEmptyStrings(lo) {
			lower = append(lower, lo...)
		}
	}
	return exact, lower
}

func collectKindAliasVars(body ast.Body, aliases bodyAliases) map[ast.Var]struct{} {
	kindVars := make(map[ast.Var]struct{})
	check := func(lhs, rhs *ast.Term) {
		if ref, ok := rhs.Value.(ast.Ref); ok && isDocKindRef(aliases, ref) {
			if v, ok := lhs.Value.(ast.Var); ok && !v.IsWildcard() {
				kindVars[v] = struct{}{}
			}
		}
	}
	for _, expr := range body {
		lhs, rhs, ok := topLevelAssignOperands(expr)
		if !ok {
			continue
		}
		check(lhs, rhs)
		check(rhs, lhs)
	}
	return kindVars
}

func extractDirectKindExpr(expr *ast.Expr, aliases bodyAliases, constSets map[string][]string) (exact, lower []string) {
	if expr.IsCall() {
		op := expr.Operator().String()
		ops := expr.Operands()
		if len(ops) != 2 {
			return nil, nil
		}
		switch op {
		case ast.Equal.Name, ast.Equality.Name, ast.Assign.Name:
			ex1, lo1 := matchDirectKindEq(ops[0], ops[1], aliases, constSets)
			ex2, lo2 := matchDirectKindEq(ops[1], ops[0], aliases, constSets)
			return append(ex1, ex2...), append(lo1, lo2...)
		case ast.Member.Name:
			if ref, ok := ops[0].Value.(ast.Ref); ok && isDocKindRef(aliases, ref) {
				if strs, ok := resolveStringCollection(ops[1], constSets); ok {
					return strs, nil
				}
			}
		}
		return nil, nil
	}
	if t, ok := expr.Terms.(*ast.Term); ok {
		if ref, ok := t.Value.(ast.Ref); ok && len(ref) == 2 {
			if inner, ok := ref[1].Value.(ast.Ref); ok && isDocKindRef(aliases, inner) {
				if strs, ok := resolveStringCollection(ref[0], constSets); ok {
					return strs, nil
				}
			}
		}
	}
	return nil, nil
}

func matchDirectKindEq(lhs, rhs *ast.Term, aliases bodyAliases, constSets map[string][]string) (exact, lower []string) {
	if ref, ok := lhs.Value.(ast.Ref); ok && isDocKindRef(aliases, ref) {
		if s, ok := rhs.Value.(ast.String); ok && string(s) != "" {
			return []string{string(s)}, nil
		}
		if r2, ok := rhs.Value.(ast.Ref); ok && len(r2) == 2 {
			if strs, ok := resolveStringCollection(r2[0], constSets); ok {
				return strs, nil
			}
		}
	}
	if call, ok := lhs.Value.(ast.Call); ok && len(call) == 2 && call[0].String() == ast.Lower.Name {
		if ref, ok := call[1].Value.(ast.Ref); ok && isDocKindRef(aliases, ref) {
			if s, ok := rhs.Value.(ast.String); ok && string(s) != "" {
				return nil, []string{strings.ToLower(string(s))}
			}
		}
	}
	return nil, nil
}

func isDocKindRef(aliases bodyAliases, ref ast.Ref) bool {
	tail, ok := aliases.docRefTail(ref)
	if !ok || len(tail) != 1 {
		return false
	}
	s, ok := tail[0].Value.(ast.String)
	return ok && s == "kind"
}

