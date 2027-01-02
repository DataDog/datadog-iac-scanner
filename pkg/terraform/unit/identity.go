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

// Target is an attribute of an instance that identifies it (IdentitiesOf) or
// may name it (NamesOf).
type Target struct {
	Addr Addr
	Attr string
}

// Identities indexes the instances of a unit by the known values of some of
// their attributes: those that identify them (IdentitiesOf) or those that may
// name them (NamesOf).
type Identities map[string][]Target

// IdentitiesOf indexes the instances of u by the known value of each
// attribute that identifies them (schema.Identifies): the index a certain
// edge is read from. A declaration is not an instance a value can refer to.
func IdentitiesOf(u *Unit) Identities { return indexOf(u, schema.Identifies) }

// NamesOf indexes the instances of u by each string that may name them
// (schema.Names): the index of the candidates of literals (AddLiterals). It
// holds IdentitiesOf and more, so it never makes an edge certain.
func NamesOf(u *Unit) Identities { return indexOf(u, schema.Names) }

func indexOf(u *Unit, names func(typ string, major int, attr string) bool) Identities {
	ids := Identities{}
	for _, inst := range u.Instances {
		if inst.Addr.Declaration() || !inst.Value.Type().IsObjectType() || !inst.Value.IsKnown() || inst.Value.IsNull() {
			continue
		}
		lookup := inst.Addr.TypeKey()
		for name := range inst.Value.Type().AttributeTypes() {
			v := inst.Value.GetAttr(name)
			if v.Type() != cty.String || !v.IsKnown() || v.IsNull() || !names(lookup, inst.Major, name) {
				continue
			}
			ids[v.AsString()] = append(ids[v.AsString()], Target{Addr: inst.Addr, Attr: name})
		}
	}
	return ids
}

// AddLiterals gives each instance of u each known string of its value that
// identifies an instance other than itself, once per path: a string equal to
// an id or a name may name each instance that has it, or one Terraform does
// not see, so it is a candidate link to each of them, never a certain one.
// The links are the instances ids has for the string, resolved when read, so
// that a name a count repeats, or an account id, costs one literal per
// instance, not one edge per pair. Sensitive values are not read.
func AddLiterals(u *Unit, ids Identities) {
	if len(ids) == 0 {
		return
	}
	// owner is the one address that has each string, or "" when several do:
	// the string then identifies an instance other than any one of them.
	owner := make(map[string]string, len(ids))
	for s, targets := range ids {
		o := targets[0].Addr.String()
		for _, t := range targets[1:] {
			if t.Addr.String() != o {
				o = ""
				break
			}
		}
		owner[s] = o
	}
	for _, inst := range u.Instances {
		if inst.Addr.Declaration() {
			continue
		}
		self := inst.Addr.String()
		seen := map[string]bool{}
		_ = cty.Walk(inst.Value, func(p cty.Path, v cty.Value) (bool, error) {
			if v.Type() != cty.String || !v.IsKnown() || v.IsNull() || slices.ContainsFunc(inst.Sensitive, p.HasPrefix) {
				return true, nil
			}
			s := v.AsString()
			if o, ok := owner[s]; !ok || o == self {
				return true, nil
			}
			path := AttrNames(p)
			if key := strings.Join(path, "\x00") + "\x01" + s; !seen[key] {
				seen[key] = true
				inst.Literals = append(inst.Literals, Literal{Path: path, Value: s})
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
