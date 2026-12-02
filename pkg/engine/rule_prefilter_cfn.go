/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package engine

import (
	"sort"
	"strings"

	"github.com/open-policy-agent/opa/v1/ast"
)

func analyzeCloudFormationRule(policyRules []*ast.Rule, constSets map[string][]string, canSubset bool) ruleDocFilter {
	typeSet := make(map[string]struct{})
	for _, r := range policyRules {
		types := extractCFNBodyTypes(r.Body, constSets)
		if len(types) == 0 {
			return ruleDocFilter{}
		}
		for _, t := range types {
			typeSet[t] = struct{}{}
		}
	}
	types := sortedMapKeys(typeSet)
	return ruleDocFilter{
		constrained: true,
		canSubset:   canSubset,
		platform:    platformCloudFormation,
		cfnTypes:    types,
		cacheKey:    strings.Join(types, ","),
	}
}

type cfnSubtreeTracker struct {
	aliases        bodyAliases
	derivedFromDoc map[ast.Var]struct{}
}

func (tr *cfnSubtreeTracker) isDocSubtree(t *ast.Term) bool {
	if ref, ok := t.Value.(ast.Ref); ok {
		if _, ok := tr.aliases.docRefTail(ref); ok {
			return true
		}
		if len(ref) >= 1 {
			if v, ok := ref[0].Value.(ast.Var); ok {
				_, ok = tr.derivedFromDoc[v]
				return ok
			}
		}
	}
	if v, ok := t.Value.(ast.Var); ok {
		_, ok = tr.derivedFromDoc[v]
		return ok
	}
	return false
}

func (tr *cfnSubtreeTracker) isDerivedTypeRef(ref ast.Ref) bool {
	if len(ref) < 2 {
		return false
	}
	last, ok := ref[len(ref)-1].Value.(ast.String)
	if !ok || last != "Type" {
		return false
	}
	if _, ok := tr.aliases.docRefTail(ref); ok {
		return true
	}
	if v, ok := ref[0].Value.(ast.Var); ok {
		_, ok = tr.derivedFromDoc[v]
		return ok
	}
	return false
}

func (tr *cfnSubtreeTracker) bind(lhs, rhs *ast.Term) bool {
	if call, ok := rhs.Value.(ast.Call); ok && len(call) == 2 && call[0].String() == ast.WalkBuiltin.Name {
		if !tr.isDocSubtree(call[1]) {
			return false
		}
		if arr, ok := lhs.Value.(*ast.Array); ok && arr.Len() == 2 {
			if v, ok := arr.Elem(1).Value.(ast.Var); ok && !v.IsWildcard() {
				if _, exists := tr.derivedFromDoc[v]; !exists {
					tr.derivedFromDoc[v] = struct{}{}
					return true
				}
			}
		}
		return false
	}
	if v, ok := lhs.Value.(ast.Var); ok && !v.IsWildcard() && tr.isDocSubtree(rhs) {
		if _, exists := tr.derivedFromDoc[v]; !exists {
			tr.derivedFromDoc[v] = struct{}{}
			return true
		}
	}
	return false
}

func (tr *cfnSubtreeTracker) propagate(body ast.Body) {
	propagateSubtreeBindings(body, maxCFNPass, tr.bind)
}

func extractCFNBodyTypes(body ast.Body, constSets map[string][]string) []string {
	scopedSets := bodyConstSets(body, constSets)
	aliases := collectBodyDocAliases(body)
	exactVar, _ := collectVarStringConstraints(body, scopedSets)

	derived := make(map[ast.Var]struct{}, len(aliases.docVars)+aliasExtraCap)
	for v := range aliases.docVars {
		derived[v] = struct{}{}
	}
	tracker := &cfnSubtreeTracker{aliases: aliases, derivedFromDoc: derived}
	tracker.propagate(body)

	var out []string
	typeVars := make(map[ast.Var]struct{})
	for _, expr := range body {
		if expr.Negated || !expr.IsCall() {
			continue
		}
		out = appendCFNExprTypes(out, expr, tracker, scopedSets, typeVars)
	}
	for v := range typeVars {
		if strs := exactVar[v]; allNonEmptyStrings(strs) {
			out = append(out, strs...)
		}
	}
	if !allNonEmptyStrings(out) {
		return nil
	}
	return out
}

func appendCFNExprTypes(
	out []string,
	expr *ast.Expr,
	tracker *cfnSubtreeTracker,
	constSets map[string][]string,
	typeVars map[ast.Var]struct{},
) []string {
	op := expr.Operator().String()
	ops := expr.Operands()
	if len(ops) != 2 {
		return out
	}
	switch op {
	case ast.Equal.Name, ast.Equality.Name, ast.Assign.Name:
		out = matchCFNTypeEq(out, ops[0], ops[1], tracker, constSets, typeVars)
		out = matchCFNTypeEq(out, ops[1], ops[0], tracker, constSets, typeVars)
	case ast.Member.Name:
		if ref, ok := ops[0].Value.(ast.Ref); ok && tracker.isDerivedTypeRef(ref) {
			if strs, ok := resolveStringCollection(ops[1], constSets); ok {
				out = append(out, strs...)
			}
		}
	}
	return out
}

func matchCFNTypeEq(
	out []string,
	lhs, rhs *ast.Term,
	tracker *cfnSubtreeTracker,
	constSets map[string][]string,
	typeVars map[ast.Var]struct{},
) []string {
	ref, ok := lhs.Value.(ast.Ref)
	if !ok || !tracker.isDerivedTypeRef(ref) {
		return out
	}
	switch rv := rhs.Value.(type) {
	case ast.String:
		if string(rv) != "" {
			return append(out, string(rv))
		}
	case ast.Var:
		if !rv.IsWildcard() {
			typeVars[rv] = struct{}{}
		}
	case ast.Ref:
		if len(rv) == 2 {
			if strs, ok := resolveStringCollection(rv[0], constSets); ok {
				return append(out, strs...)
			}
		}
	}
	return out
}
