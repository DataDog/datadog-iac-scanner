/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package plan

import (
	"maps"
	"slices"
	"strings"

	tfjson "github.com/hashicorp/terraform-json"

	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/facts"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/schema"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/unit"
)

// misfitScore is the score of a major whose schema has not the type of an
// instance: the plan cannot have been made with it.
const misfitScore = 1 << 20

// planMajors returns the major each provider of the plan p, by address, was
// made with, as far as the plan tells, for the instances srcs: a plan does not
// record the versions of its providers. The majors are the embedded ones
// (schema.Majors) that the version constraints of its configuration admit
// (facts.Admitted, none when they admit a newer one the scanner does not
// embed), one alone being the major. Else they are those whose schemas have the
// most of the keys the plan writes of the instances, which Terraform writes
// for every attribute and block of the schema of its provider. A provider with
// one embedded major, or with none, is not in the result.
func planMajors(p *tfjson.Plan, srcs []source) map[string]int {
	constraints := planConstraints(p)
	byProvider := map[string][]*source{}
	for i := range srcs {
		addr, err := parseAddress(srcs[i].address)
		if err != nil || addr.Mode != unit.Managed && addr.Mode != unit.Data {
			continue
		}
		address := schema.ProviderAddress(addr.TypeKey())
		byProvider[address] = append(byProvider[address], &srcs[i])
	}
	out := map[string]int{}
	for address, ss := range byProvider {
		majors := schema.Majors(strings.TrimPrefix(address, "registry.terraform.io/"))
		if len(majors) < 2 {
			continue
		}
		candidates := majors
		if cs := constraints[address]; len(cs) > 0 {
			admitted := admittedMajors(address, cs)
			if len(admitted) == 1 {
				out[address] = admitted[0]
				continue
			}
			if len(admitted) > 0 {
				candidates = admitted
			}
		}
		out[address] = choose(address, bestFits(candidates, ss))
	}
	return out
}

// ConstraintMajor returns the major of the provider at address, as a plan
// names it (registry.terraform.io/hashicorp/aws), that the version
// constraints the configuration of plan p records for it admit, when they
// admit exactly one embedded major (schema.Majors). It returns 0 when p
// records no constraint for the provider, when they admit several embedded
// majors or none, or when they admit a newer major than the scanner embeds
// (facts.Admitted). It reads the constraints only, never the planned values.
func ConstraintMajor(p *tfjson.Plan, address string) int {
	address = strings.ToLower(address)
	cs := planConstraints(p)[address]
	if len(cs) == 0 {
		return 0
	}
	if admitted := admittedMajors(address, cs); len(admitted) == 1 {
		return admitted[0]
	}
	return 0
}

// admittedMajors returns the embedded majors of the provider at address that
// the constraints cs admit (facts.Admitted).
func admittedMajors(address string, cs []string) []int {
	majors := schema.Majors(strings.TrimPrefix(address, "registry.terraform.io/"))
	return slices.DeleteFunc(facts.Admitted(address, cs), func(m int) bool { return !slices.Contains(majors, m) })
}

// planConstraints returns the version constraints of the providers p
// configures, by provider address.
func planConstraints(p *tfjson.Plan) map[string][]string {
	constraints := map[string][]string{}
	if p.Config == nil {
		return constraints
	}
	for _, pc := range p.Config.ProviderConfigs {
		if pc != nil && pc.VersionConstraint != "" {
			address := strings.ToLower(pc.FullName)
			constraints[address] = append(constraints[address], pc.VersionConstraint)
		}
	}
	return constraints
}

// bestFits returns the majors of candidates whose schemas leave out the
// fewest keys of the values of ss.
func bestFits(candidates []int, ss []*source) []int {
	type parsed struct {
		typ         string
		after, mask any
	}
	ps := make([]parsed, 0, len(ss))
	for _, s := range ss {
		addr, _ := parseAddress(s.address)
		if after, mask, _, err := planOf(s); err == nil {
			ps = append(ps, parsed{addr.TypeKey(), after, mask})
		}
	}
	best, out := -1, []int(nil)
	for _, m := range candidates {
		score := 0
		for _, p := range ps {
			res, ok := schema.LookupType(p.typ, m)
			if !ok {
				if anyMajorHas(p.typ) {
					score += misfitScore
				}
				continue
			}
			score += len(misfits(res.Block, p.after, p.mask, nil, nil))
		}
		switch {
		case best < 0 || score < best:
			best, out = score, []int{m}
		case score == best:
			out = append(out, m)
		}
	}
	return out
}

// anyMajorHas reports whether an embedded major of the provider of typ has a
// schema of it.
func anyMajorHas(typ string) bool {
	return slices.ContainsFunc(schema.TypeMajors(typ), func(m int) bool {
		_, ok := schema.LookupType(typ, m)
		return ok
	})
}

// choose is the major of those that fit best: the one, or, of several, the
// pinned one when it fits, else the newest. Terraform writes every attribute
// and block of the schema of its provider, so a key the plan does not write is
// absent from the version it was made with, whichever of fits that is.
func choose(address string, fits []int) int {
	if len(fits) == 0 {
		return 0
	}
	if pinned := facts.EmbeddedMajor(address); slices.Contains(fits, pinned) {
		return pinned
	}
	return fits[len(fits)-1]
}

// misfits appends to out the paths, under at, of the keys of after, a value of
// block b as a plan writes it, and of its after_unknown mask, that b has no
// attribute or block of.
func misfits(b *schema.Block, after, mask any, at []string, out [][]string) [][]string {
	values, _ := after.(map[string]any)
	unknown, _ := mask.(map[string]any)
	keys := map[string]bool{}
	for k := range values {
		keys[k] = true
	}
	for k := range unknown {
		keys[k] = true
	}
	for _, k := range slices.Sorted(maps.Keys(keys)) {
		if _, ok := b.Attributes[k]; ok {
			continue
		}
		nb, ok := b.Blocks[k]
		if !ok {
			out = append(out, append(slices.Clone(at), k))
			continue
		}
		in := append(slices.Clone(at), k)
		switch nb.Nesting {
		case nestingSingle, nestingGroup:
			out = misfits(nb.Block, values[k], unknown[k], in, out)
		default:
			elems, _ := values[k].([]any)
			masks, _ := unknown[k].([]any)
			for i, e := range elems {
				out = misfits(nb.Block, e, elemAt(masks, i), in, out)
			}
		}
	}
	return out
}
