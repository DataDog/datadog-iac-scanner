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

func analyzeTerraformRule(policyRules []*ast.Rule, constSets map[string][]string, canSubset bool) ruleDocFilter {
	predSet := make(map[tfResourceKey]struct{})
	for _, r := range policyRules {
		bodyPreds := extractTerraformBodyPreds(r.Body, constSets)
		if len(bodyPreds) == 0 {
			return ruleDocFilter{}
		}
		for _, p := range bodyPreds {
			predSet[p] = struct{}{}
		}
	}
	if len(predSet) == 0 {
		return ruleDocFilter{}
	}
	preds := make([]tfResourceKey, 0, len(predSet))
	for p := range predSet {
		preds = append(preds, p)
	}
	sort.Slice(preds, func(i, j int) bool {
		if preds[i].section != preds[j].section {
			return preds[i].section < preds[j].section
		}
		return preds[i].typ < preds[j].typ
	})
	var kb strings.Builder
	for i, p := range preds {
		if i > 0 {
			kb.WriteByte('|')
		}
		kb.WriteString(p.section)
		if p.typ != "" {
			kb.WriteByte(':')
			kb.WriteString(p.typ)
		}
	}
	return ruleDocFilter{
		constrained: true,
		canSubset:   canSubset,
		platform:    platformTerraform,
		tfPreds:     preds,
		cacheKey:    kb.String(),
	}
}

func extractTerraformBodyPreds(body ast.Body, constSets map[string][]string) []tfResourceKey {
	scopedSets := bodyConstSets(body, constSets)
	aliases := collectBodyDocAliases(body)
	exactVar, _ := collectVarStringConstraints(body, scopedSets)

	var specific []tfResourceKey
	var sectionOnly []tfResourceKey

	for _, expr := range body {
		if expr.Negated {
			continue
		}
		walkTopLevelNonNegatedRefs(expr, func(ref ast.Ref) {
			collectTerraformRefPred(aliases, exactVar, ref, &specific, &sectionOnly)
		})
	}
	if len(specific) > 0 {
		return specific
	}
	return sectionOnly
}

func collectTerraformRefPred(
	aliases bodyAliases,
	exactVar map[ast.Var][]string,
	ref ast.Ref,
	specific, sectionOnly *[]tfResourceKey,
) {
	tail, ok := aliases.docRefTail(ref)
	if !ok || len(tail) == 0 {
		return
	}
	sec, ok := tail[0].Value.(ast.String)
	if !ok {
		return
	}
	secStr := string(sec)
	switch secStr {
	case tfSectionResource, dataRoot, tfSectionProvider:
		if len(tail) >= 2 {
			switch t := tail[1].Value.(type) {
			case ast.String:
				if s := string(t); s != "" && s[0] != '_' {
					*specific = append(*specific, tfResourceKey{section: secStr, typ: s})
					return
				}
			case ast.Var:
				if strs := exactVar[t]; allIndexableKeys(strs) {
					for _, s := range strs {
						*specific = append(*specific, tfResourceKey{section: secStr, typ: s})
					}
					return
				}
			}
		}
		*sectionOnly = append(*sectionOnly, tfResourceKey{section: secStr})
	case tfSectionModule, tfSectionLocals, tfSectionVariable, tfSectionOutput, platformTerraform:
		*sectionOnly = append(*sectionOnly, tfResourceKey{section: secStr})
	}
}
