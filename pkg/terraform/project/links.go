/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package project

import (
	"slices"
	"strings"

	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/unit"
)

// instanceLinks returns the edges and open paths of inst: those of its
// references (unit.Instance) and those of the join keys (joined, of joinLinks),
// which link equal values that no reference writes.
func instanceLinks(inst *unit.Instance, joined map[*unit.Instance]*joined) (edges []unit.Edge, open [][]string) {
	edges, open = inst.Edges, inst.Open
	if j := joined[inst]; j != nil {
		edges = append(slices.Clone(edges), j.edges...)
		open = slices.Clone(open)
		for _, p := range j.open {
			if !slices.ContainsFunc(open, func(q []string) bool { return slices.Equal(p, q) }) {
				open = append(open, p)
			}
		}
	}
	return merged(edges), open
}

// merged returns edges with one edge per path, target and via path, in the
// order of their keys: the edges of the elements of one list share their
// path, and the target is certain when one of them is.
func merged(edges []unit.Edge) []unit.Edge {
	byKey := map[string]*unit.Edge{}
	var keys []string
	for i := range edges {
		e := edges[i]
		key := strings.Join(e.Path, "\x00") + "\x01" + e.To.String()
		if e.Via {
			key += "\x01" + strings.Join(e.Through, "\x00") + "\x02"
		}
		if m, ok := byKey[key]; ok {
			m.Certain = m.Certain || e.Certain
			continue
		}
		byKey[key] = &e
		keys = append(keys, key)
	}
	slices.Sort(keys)
	out := make([]unit.Edge, 0, len(keys))
	for _, k := range keys {
		out = append(out, *byKey[k])
	}
	return out
}
