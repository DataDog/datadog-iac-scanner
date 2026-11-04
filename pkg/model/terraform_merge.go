/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package model

import (
	"crypto/sha256"
	"math/bits"
	"sort"
	"strings"
)

// MergeDuplicates returns the finding reported for findings of one identity (see
// FindingIdentity). Ordinary duplicates report the first of them in CompareFindings order. When
// both HCL and plan findings are among them, which happens once plan-to-HCL mapping gives the plan
// findings the HCL finding's identity, the finding is reported as the HCL scan reports it
// (location, module attribution, fix): the first HCL finding in CompareFindings order, marked
// TerraformSourceTFPlanHCL and carrying the value the plans computed rather than the static HCL
// text, the least of them when they differ. Either way, a finding standing for plan findings
// carries the change action that matters most among them, such as for the instances of a counted
// resource. The result does not depend on the order of findings.
func MergeDuplicates(findings ...*Vulnerability) Vulnerability {
	first := firstFinding(findings, nil)
	if firstFinding(findings, hasPlanSource) == nil {
		return *first
	}
	base := firstFinding(findings, hasHCLSource)
	if base == nil {
		out := *first
		out.ChangeAction = mostSignificantChangeAction(findings)
		return out
	}
	out := *base
	out.TerraformSource = TerraformSourceTFPlanHCL
	out.ChangeAction = mostSignificantChangeAction(findings)
	if value := leastPlanValue(findings); value != nil {
		out.Value = value
	}
	return out
}

// firstFinding returns the first finding in CompareFindings order whose Terraform source source
// accepts, of all of them when source is nil; nil when there is none.
func firstFinding(findings []*Vulnerability, source func(string) bool) *Vulnerability {
	var first *Vulnerability
	for _, v := range findings {
		if source != nil && !source(v.TerraformSource) {
			continue
		}
		if first == nil || CompareFindings(v, first) < 0 {
			first = v
		}
	}
	return first
}

// mostSignificantChangeAction returns the change action that matters most among the plan findings of
// findings (see MostSignificantChangeAction).
func mostSignificantChangeAction(findings []*Vulnerability) string {
	action, found := "", false
	for _, v := range findings {
		if !hasPlanSource(v.TerraformSource) {
			continue
		}
		if !found {
			action, found = v.ChangeAction, true
			continue
		}
		action = MostSignificantChangeAction(action, v.ChangeAction)
	}
	return action
}

// leastPlanValue returns the least value a plan finding among findings carries, nil when none
// carries one.
func leastPlanValue(findings []*Vulnerability) *string {
	var least *string
	for _, v := range findings {
		if v.Value != nil && hasPlanSource(v.TerraformSource) && (least == nil || *v.Value < *least) {
			least = v.Value
		}
	}
	return least
}

// alignUnresolvedModuleInstances gives a plan finding mapped into a module instance the HCL scan
// could not key (an unresolved count or for_each, which the HCL scan evaluates once under the
// key-free module address) the call chain the HCL finding has, so the two merge: the exact chain
// with the keys of the unresolved levels dropped, which may be some of its levels only (see
// unkeyedChains). A plan finding keeps its exact chain whenever an HCL finding has it.
func alignUnresolvedModuleInstances(findings []Vulnerability) {
	var hcl map[[sha256.Size]byte]struct{}
	for i := range findings {
		v := &findings[i]
		if v.ConfigModuleCallChain == "" || v.ConfigModuleCallChain == v.ModuleCallChain {
			continue
		}
		if hcl == nil {
			hcl = make(map[[sha256.Size]byte]struct{})
			for j := range findings {
				if hasHCLSource(findings[j].TerraformSource) {
					hcl[sha256.Sum256([]byte(FindingIdentity(&findings[j])))] = struct{}{}
				}
			}
		}
		if _, exact := hcl[sha256.Sum256([]byte(FindingIdentity(v)))]; exact {
			continue
		}
		exactChain := v.ModuleCallChain
		for _, chain := range unkeyedChains(exactChain) {
			v.ModuleCallChain = chain
			if _, found := hcl[sha256.Sum256([]byte(FindingIdentity(v)))]; found {
				break
			}
			v.ModuleCallChain = exactChain
		}
	}
}

func hasHCLSource(source string) bool {
	return source == TerraformSourceHCL || source == TerraformSourceTFPlanHCL
}

func hasPlanSource(source string) bool {
	return source == TerraformSourceTFPlan || source == TerraformSourceTFPlanHCL
}

// maxUnkeyedLevels bounds the keyed module levels unkeyedChains varies: past it, only the chain
// without any key is tried.
const maxUnkeyedLevels = 6

// unkeyedChains returns the call chains ("<file>|module.a[\"x\"].module.b[0]") chain becomes with
// the keys of some of its keyed module levels dropped, as the HCL scan writes a chain whose
// levels it could not all key: fewest keys dropped first, then earliest levels kept, ending with
// the chain without any key. Nil when chain has no keyed level.
func unkeyedChains(chain string) []string {
	file, instance, found := strings.Cut(chain, "|")
	if !found {
		file, instance = "", chain
	}
	levels := splitModuleLevels(instance)
	var keyed []int
	for i, level := range levels {
		if strings.IndexByte(level, '[') > 0 {
			keyed = append(keyed, i)
		}
	}
	if len(keyed) == 0 {
		return nil
	}
	build := func(drop func(k int) bool) string {
		parts := make([]string, len(levels))
		copy(parts, levels)
		for k, i := range keyed {
			if drop(k) {
				parts[i] = parts[i][:strings.IndexByte(parts[i], '[')]
			}
		}
		out := strings.Join(parts, ".")
		if found {
			out = file + "|" + out
		}
		return out
	}
	if len(keyed) > maxUnkeyedLevels {
		return []string{build(func(int) bool { return true })}
	}
	masks := make([]int, 0, 1<<len(keyed)-1)
	for mask := 1; mask < 1<<len(keyed); mask++ {
		masks = append(masks, mask)
	}
	sort.SliceStable(masks, func(a, b int) bool {
		if ca, cb := bits.OnesCount(uint(masks[a])), bits.OnesCount(uint(masks[b])); ca != cb {
			return ca < cb
		}
		return bits.Reverse(uint(masks[a])) < bits.Reverse(uint(masks[b]))
	})
	chains := make([]string, len(masks))
	for i, mask := range masks {
		chains[i] = build(func(k int) bool { return mask&(1<<k) != 0 })
	}
	return chains
}

// splitModuleLevels splits a module instance address on the dots outside its keys:
// module.a["x.y"].module.b[0] gives module, a["x.y"], module, b[0].
func splitModuleLevels(instance string) []string {
	var levels []string
	depth, quoted, escaped, start := 0, false, false, 0
	for i := 0; i < len(instance); i++ {
		c := instance[i]
		switch {
		case escaped:
			escaped = false
		case quoted && c == '\\':
			escaped = true
		case c == '"':
			quoted = !quoted
		case quoted:
		case c == '[':
			depth++
		case c == ']':
			depth--
		case c == '.' && depth == 0:
			levels = append(levels, instance[start:i])
			start = i + 1
		}
	}
	return append(levels, instance[start:])
}
