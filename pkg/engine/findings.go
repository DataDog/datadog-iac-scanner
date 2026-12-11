/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package engine

import (
	"context"
	"crypto/sha256"

	"github.com/DataDog/datadog-iac-scanner/pkg/model"
)

// findingSet collects the findings of one rule as they are decoded and
// routed, optionally keeping one per identity.
//
// A compacting set keeps the first finding of each identity in
// model.CompareFindings order, the same finding storage reports (see
// Inspector.SetCompactFindingsAtDecode). The scan reports the first finding
// of each identity (see model.FindingIdentity), and a module instantiated per
// count or for_each instance raises the same finding once per instance: one
// rule can raise hundreds of thousands of findings that the report then
// collapses to a few thousand. Keeping each identity's first finding as they
// are decoded gives the report the same findings without holding the others
// until the scan ends.
//
// That reduction is only valid for a caller that, like storage, keeps the
// first finding of each identity in CompareFindings order and drops the rest.
// It must stay off for a caller that reads Inspect's return value directly,
// such as the test-rules rule harness, because identity does not include the
// line for most platforms and collapsing at decode would silently drop a
// second genuine violation of one resource.
//
// Routing runs before the identity is recorded. Two instances that share an
// identity can stand for different callers, and recording the identity first
// would drop the callers of every instance but the first.
type findingSet struct {
	out     []model.Vulnerability
	routing FindingRouter
	// kept maps the identities of the findings in out to their index. Nil
	// when the set is not reducing by identity, so every finding is appended.
	kept   map[keptKey]int
	keyBuf []byte
	// recordDuplicates merges occurrence references by finding identity.
	// The union is assigned once, after the reporting winner is known.
	recordDuplicates bool
	occurrences      map[int]model.OccurrenceSet
}

// newFindingSet starts a set that reduces findings to one per identity when
// compact is true, or keeps every finding it is given when compact is false.
// routing, which may be nil, routes each finding before it is kept.
func newFindingSet(compact bool, routing FindingRouter) *findingSet {
	s := &findingSet{routing: routing}
	if compact {
		s.kept = make(map[keptKey]int)
	}
	return s
}

// addRouted routes v to the module callers it stands for and keeps what
// routing produced. A compacting set keeps, of the findings sharing an
// identity, the first one in model.CompareFindings order.
func (s *findingSet) addRouted(ctx context.Context, c *Inspector, v *model.Vulnerability) {
	var routed []model.Vulnerability
	if s.routing == nil {
		routed = []model.Vulnerability{*v}
	} else {
		routed = s.routing.Route(ctx, c.ruleConfigs, []model.Vulnerability{*v})
	}
	if s.kept == nil {
		s.out = append(s.out, routed...)
		return
	}
	// Routing changes only the call chain of what goes into the identity.
	id, lineFree := model.IdentityBeforeLine(v)
	for i := range routed {
		r := &routed[i]
		var digest [sha256.Size]byte
		if lineFree {
			s.keyBuf = id.AppendWithChain(s.keyBuf[:0], r.ModuleCallChain)
			digest = sha256.Sum256(s.keyBuf)
		} else {
			digest = sha256.Sum256([]byte(model.FindingIdentity(r)))
		}
		s.keep(digest, r)
	}
}

// keep records v, unless the set already keeps a finding of identity digest
// from the same Terraform source: the two then give the finding
// model.MergeDuplicates reports. HCL and plan findings of one identity are all
// kept, for storage to merge them at once.
func (s *findingSet) keep(digest [sha256.Size]byte, v *model.Vulnerability) {
	key := keptKey{identity: digest, terraformSource: v.TerraformSource}
	if i, ok := s.kept[key]; ok {
		if s.recordDuplicates && (len(v.ResourceOccurrences) > 0 || len(s.out[i].ResourceOccurrences) > 0) {
			if s.occurrences == nil {
				s.occurrences = make(map[int]model.OccurrenceSet)
			}
			p := s.occurrences[i]
			if p == nil {
				p = model.OccurrenceSet{}
				p.Add(&s.out[i])
				s.occurrences[i] = p
			}
			p.Add(v)
		}
		// Duplicates that would fix the finding differently keep no fix.
		fixConflict := !sarifFixesEqual(s.out[i].SarifFix, v.SarifFix)
		s.out[i] = model.MergeDuplicates(&s.out[i], v)
		if fixConflict {
			s.out[i].SarifFix = nil
		}
		return
	}
	s.kept[key] = len(s.out)
	s.out = append(s.out, *v)
}

// keptKey is what the set keeps one finding for: an identity, per Terraform
// source.
type keptKey struct {
	identity        [sha256.Size]byte
	terraformSource string
}

func sarifFixesEqual(a, b *model.SarifFix) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	if a.Description != b.Description || len(a.ArtifactChanges) != len(b.ArtifactChanges) {
		return false
	}
	for i := range a.ArtifactChanges {
		ca, cb := a.ArtifactChanges[i], b.ArtifactChanges[i]
		if ca.ArtifactLocation != cb.ArtifactLocation || len(ca.Replacements) != len(cb.Replacements) {
			return false
		}
		for j := range ca.Replacements {
			if ca.Replacements[j] != cb.Replacements[j] {
				return false
			}
		}
	}
	return true
}

// findings returns what the set kept and empties the set.
func (s *findingSet) findings() []model.Vulnerability {
	for i, p := range s.occurrences {
		p.Assign(&s.out[i])
	}
	out := s.out
	s.out, s.kept, s.keyBuf, s.occurrences = nil, nil, nil, nil
	return out
}
