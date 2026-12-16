/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package config

import (
	"github.com/zclconf/go-cty/cty"

	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/tfeval"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/schema"
)

// sensitivePaths lists the paths of v, an instance of the type lookup at major, that
// Terraform marks sensitive: those read from a sensitive variable, which
// marks gives, and every attribute the schema declares sensitive, whatever
// its value. A path into a set stops at the set, as a plan's after_sensitive
// marks a whole set.
func sensitivePaths(v cty.Value, lookup string, major int, marks []cty.PathValueMarks) []cty.Path {
	var out []cty.Path
	add := func(p cty.Path) {
		p = toSet(v, p)
		for _, q := range out {
			if q.Equals(p) {
				return
			}
		}
		out = append(out, p)
	}
	for _, m := range marks {
		if _, ok := m.Marks[tfeval.SensitiveMark]; ok {
			add(m.Path)
		}
	}
	if res, ok := schema.LookupType(lookup, major); ok {
		schemaSensitive(v, res.Block, nil, add)
	}
	return out
}

// schemaSensitive calls add with the path, under p, of each attribute of b
// that is sensitive, in v and in the elements of its nested blocks.
func schemaSensitive(v cty.Value, b *schema.Block, p cty.Path, add func(cty.Path)) {
	for name, a := range b.Attributes {
		if a.Sensitive {
			add(p.GetAttr(name))
		}
	}
	if !v.IsKnown() || v.IsNull() || !v.Type().IsObjectType() {
		return
	}
	for name, nb := range b.Blocks {
		if !v.Type().HasAttribute(name) {
			continue
		}
		bv, bp := v.GetAttr(name), p.GetAttr(name)
		if !bv.IsKnown() || bv.IsNull() {
			continue
		}
		if !bv.CanIterateElements() || bv.Type().IsObjectType() {
			schemaSensitive(bv, nb.Block, bp, add)
			continue
		}
		for it := bv.ElementIterator(); it.Next(); {
			k, e := it.Element()
			schemaSensitive(e, nb.Block, bp.Index(k), add)
		}
	}
}

// toSet cuts p at the first step into a set of v.
func toSet(v cty.Value, p cty.Path) cty.Path {
	for i, step := range p {
		if v.Type().IsSetType() {
			return p[:i:i]
		}
		next, err := step.Apply(v)
		if err != nil {
			return p
		}
		v = next
	}
	return p
}

// sensitiveMarks are the paths of marks that carry the sensitive mark, with it
// alone.
func sensitiveMarks(marks []cty.PathValueMarks) []cty.PathValueMarks {
	var out []cty.PathValueMarks
	for _, m := range marks {
		if m.Marks.Has(tfeval.SensitiveMark) {
			out = append(out, cty.PathValueMarks{Path: m.Path, Marks: cty.NewValueMarks(tfeval.SensitiveMark)})
		}
	}
	return out
}
