/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package unit

import (
	"slices"
	"strings"

	"github.com/zclconf/go-cty/cty"

	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/schema"
)

// Target is an attribute of an instance that identifies it (schema.Identifies).
type Target struct {
	Addr Addr
	Attr string
}

// Identities indexes the instances of a unit by the known value of each
// attribute that identifies them.
type Identities map[string][]Target

// IdentitiesOf indexes the instances of u. A declaration is not an instance a
// value can refer to.
func IdentitiesOf(u *Unit) Identities {
	ids := Identities{}
	for _, inst := range u.Instances {
		if inst.Addr.Declaration() || !inst.Value.Type().IsObjectType() || !inst.Value.IsKnown() || inst.Value.IsNull() {
			continue
		}
		lookup := inst.Addr.TypeKey()
		for name := range inst.Value.Type().AttributeTypes() {
			v := inst.Value.GetAttr(name)
			if v.Type() != cty.String || !v.IsKnown() || v.IsNull() || !schema.Identifies(lookup, name) {
				continue
			}
			ids[v.AsString()] = append(ids[v.AsString()], Target{Addr: inst.Addr, Attr: name})
		}
	}
	return ids
}

// MaxLiteralTargets is the most instances a literal is a candidate of.
const MaxLiteralTargets = 8

// AddLiteralEdges gives each instance of u a candidate edge from each known
// string of its value to each other instance that one of its identifying
// attributes has the string for. A string equal to an id or a name may name
// that instance, or another one Terraform does not see, so it is never
// certain. A string that more than MaxLiteralTargets other instances have,
// such as a name a count repeats or an account id, makes its path open
// instead, so that the edges grow with the instances and not with their
// square. Sensitive values are not read.
func AddLiteralEdges(u *Unit, ids Identities) {
	if len(ids) == 0 {
		return
	}
	for _, inst := range u.Instances {
		if inst.Addr.Declaration() {
			continue
		}
		self := inst.Addr.String()
		opened := map[string]bool{}
		_ = cty.Walk(inst.Value, func(p cty.Path, v cty.Value) (bool, error) {
			if v.Type() != cty.String || !v.IsKnown() || v.IsNull() || slices.ContainsFunc(inst.Sensitive, p.HasPrefix) {
				return true, nil
			}
			targets := ids[v.AsString()]
			if others(targets, self) > MaxLiteralTargets {
				inst.OpenOnce(opened, AttrNames(p))
				return true, nil
			}
			for _, t := range targets {
				if t.Addr.String() != self {
					inst.Edges = append(inst.Edges, Edge{Path: AttrNames(p), To: t.Addr, ToAttr: t.Attr})
				}
			}
			return true, nil
		})
	}
}

// OpenOnce appends path to the open paths of inst unless opened, the paths the
// caller has opened so far, has it.
func (inst *Instance) OpenOnce(opened map[string]bool, path []string) {
	if key := strings.Join(path, "\x00"); !opened[key] {
		opened[key] = true
		inst.Open = append(inst.Open, path)
	}
}

// others counts the instances but self that targets are on, up to one more
// than MaxLiteralTargets.
func others(targets []Target, self string) int {
	seen := map[string]bool{}
	for _, t := range targets {
		if addr := t.Addr.String(); addr != self && !seen[addr] {
			seen[addr] = true
			if len(seen) > MaxLiteralTargets {
				break
			}
		}
	}
	return len(seen)
}

// AttrNames is p without its index steps: the path of an edge.
func AttrNames(p cty.Path) []string {
	out := []string{}
	for _, s := range p {
		if a, ok := s.(cty.GetAttrStep); ok {
			out = append(out, a.Name)
		}
	}
	return out
}
