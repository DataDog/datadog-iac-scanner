/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package schemapath

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/zclconf/go-cty/cty"

	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/facts"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/schema"
)

// Unfacted is the facts gate on rules: it returns the paths module reads that
// a configuration may omit, with no row of table for the major of the
// embedded schema: a row of the value the provider plans, of an unknown one,
// or a required row. Such a path is an Optional attribute, Computed or not,
// of a resource or of a nested block, or an attribute of an object an
// attribute's type holds, which blocks write, or a map, for a read of one of
// its keys. Omitted with no row, the decoder reads it as unknown, where a
// plan may have the provider's value, so the rule finds less in a
// configuration than in its plan. A read of a whole value, as value, state,
// known_but and fields of data.datadog.scoped make, reads each attribute and
// field under it: one that is unknown makes it unknown. Reason
// names the row it needs. It fails closed: a read of a resource whose type
// the module does not name, at a path whose step names an attribute the
// module does not name, or whose resource or path the checker cannot follow
// (Analyze), is a problem too, since the gate cannot tell which row it
// needs. library is the shared library module imports, as for Analyze.
func Unfacted(module, library *ast.Module, table facts.Table) []Problem {
	return check(module, library).unfacted(table)
}

func (c *checker) unfacted(table facts.Table) []Problem {
	var out []Problem
	seen := map[string]bool{}
	refuse := func(r read, typ, path, reason string) {
		if key := fmt.Sprintf("%v %s %s", r.at.Location, typ, path); !seen[key] {
			seen[key] = true
			out = append(out, Problem{Location: r.at.Location, Type: typ, Path: path, Reason: reason, Unresolved: r.unresolved})
		}
	}
	for _, r := range c.reads {
		if r.unresolved {
			refuse(r, "?", r.text, r.reason)
			continue
		}
		if r.opaque {
			refuse(r, "?", format(r.path), "it reads a resource of a type the module does not name, as a string or the strings of a literal "+
				"collection or a constant of the module, so the gate cannot tell which row of the facts it needs")
			continue
		}
		res, ok := schema.LookupType(r.typ, 0)
		if !ok {
			continue
		}
		paths, named := attrPaths(res.Block, r.path)
		if !named {
			refuse(r, r.typ, format(r.path), "a step of the path names an attribute the module does not name, as a string or the strings of a "+
				"literal collection or a constant of the module, so the gate cannot tell which row of the facts it needs")
			continue
		}
		for _, p := range paths {
			reads := []attrPath{p}
			if r.whole {
				for _, under := range observed(res.Block, p.names) {
					reads = append(reads, attrPath{shown: with(p.shown, toAny(under)...), names: append(slices.Clip(p.names), under...)})
				}
			}
			for _, q := range reads {
				path, major, needed := needsRow(table, r.typ, q.names)
				key := r.typ + " " + path
				if !needed || seen[key] {
					continue
				}
				seen[key] = true
				out = append(out, Problem{Location: r.at.Location, Type: r.typ, Path: format(q.shown),
					Reason: fmt.Sprintf("no row of the facts for %s major %d gives the value a provider plans when it is omitted", path, major)})
			}
		}
	}
	return out
}

func toAny(names []string) []any {
	out := make([]any, len(names))
	for i, n := range names {
		out[i] = n
	}
	return out
}

// observed returns the names, under the path names of block b, of each
// attribute and field a read of the whole value there observes: each
// attribute of a block and of the blocks nested in it, and each field of an
// object an attribute's type holds, of a list or a set of objects included.
// The values of a map are under its keys, which no row names.
func observed(b *schema.Block, names []string) [][]string {
	var out [][]string
	var inType func(t cty.Type, at []string)
	inType = func(t cty.Type, at []string) {
		if t.IsListType() || t.IsSetType() {
			t = t.ElementType()
		}
		if !t.IsObjectType() {
			return
		}
		for _, n := range slices.Sorted(maps.Keys(t.AttributeTypes())) {
			in := withName(at, n)
			out = append(out, in)
			inType(t.AttributeType(n), in)
		}
	}
	var inBlock func(b *schema.Block, at []string)
	inBlock = func(b *schema.Block, at []string) {
		for _, n := range slices.Sorted(maps.Keys(b.Attributes)) {
			in := withName(at, n)
			out = append(out, in)
			inType(b.Attributes[n].ImpliedType(), in)
		}
		for _, n := range slices.Sorted(maps.Keys(b.Blocks)) {
			inBlock(b.Blocks[n].Block, withName(at, n))
		}
	}
	for i, name := range names {
		if a := b.Attributes[name]; a != nil {
			t := a.ImpliedType()
			for _, field := range names[i+1:] {
				if t.IsListType() || t.IsSetType() {
					t = t.ElementType()
				}
				if !t.IsObjectType() || !t.HasAttribute(field) {
					return nil
				}
				t = t.AttributeType(field)
			}
			inType(t, nil)
			return out
		}
		nb := b.Blocks[name]
		if nb == nil {
			return nil
		}
		b = nb.Block
	}
	inBlock(b, nil)
	return out
}

// attrPath is a path a read takes, as the rule writes it with each variable
// step that names an attribute replaced by a name it takes, and the names of
// the attributes and blocks on it, as rows write them.
type attrPath struct {
	shown []any
	names []string
}

// attrPaths returns each path that path, a read of a resource of block b, may
// take, by the names its variable steps take. The names stop at a map, whose
// keys a row does not name. It returns false when a step where the schema
// names an attribute is a variable that takes no literal strings.
func attrPaths(b *schema.Block, path []any) ([]attrPath, bool) {
	w := &pathWalk{path: path, named: true}
	w.inBlock(b, 0, nil, nil)
	return w.out, w.named
}

// pathWalk is the state of attrPaths.
type pathWalk struct {
	path  []any
	out   []attrPath
	named bool
}

func (w *pathWalk) emit(shown []any, names []string) {
	w.out = append(w.out, attrPath{shown: shown, names: names})
}

// choices are the names the step at i takes, or false: a variable that takes
// no literal strings, which clears named, or an index.
func (w *pathWalk) choices(i int) ([]string, bool) {
	switch s := w.path[i].(type) {
	case string:
		return []string{s}, true
	case wildcard:
		if len(s.names) == 0 {
			w.named = false
			return nil, false
		}
		return s.names, true
	}
	return nil, false
}

func with(xs []any, x ...any) []any { return append(slices.Clip(xs), x...) }

func withName(xs []string, x string) []string { return append(slices.Clip(xs), x) }

// inBlock walks the path from step i in a block of the schema. A nested
// block's next step is an index.
func (w *pathWalk) inBlock(b *schema.Block, i int, shown []any, names []string) {
	if i == len(w.path) {
		w.emit(shown, names)
		return
	}
	cs, ok := w.choices(i)
	if !ok {
		w.emit(with(shown, w.path[i:]...), names)
		return
	}
	for _, name := range cs {
		switch a, nb := b.Attributes[name], b.Blocks[name]; {
		case a != nil:
			w.inType(a.ImpliedType(), i+1, with(shown, name), withName(names, name))
		case nb != nil && i+1 < len(w.path):
			w.inBlock(nb.Block, i+2, with(shown, name, w.path[i+1]), withName(names, name))
		default:
			w.emit(with(shown, append([]any{name}, w.path[i+1:]...)...), withName(names, name))
		}
	}
}

// inType walks the path from step i in a value of type t.
func (w *pathWalk) inType(t cty.Type, i int, shown []any, names []string) {
	switch {
	case i == len(w.path):
		w.emit(shown, names)
	case t.IsObjectType():
		cs, ok := w.choices(i)
		if !ok {
			w.emit(with(shown, w.path[i:]...), names)
			return
		}
		for _, name := range cs {
			if !t.HasAttribute(name) {
				w.emit(with(shown, append([]any{name}, w.path[i+1:]...)...), withName(names, name))
				continue
			}
			w.inType(t.AttributeType(name), i+1, with(shown, name), withName(names, name))
		}
	case t.IsListType() || t.IsSetType():
		w.inType(t.ElementType(), i+1, with(shown, w.path[i]), names)
	default:
		// A map's keys, a tuple's elements, or a dynamic value: no row names them.
		w.emit(with(shown, w.path[i:]...), names)
	}
}

// needsRow reports whether the attribute at the names path of typ is one the
// facts gate covers with no row of table for the embedded major, which it
// returns with the path as rows write it. The types Terraform itself plans,
// its pseudo types and terraform_data, need none: no provider plans them,
// and an omitted attribute is null in a plan as in the configuration.
func needsRow(table facts.Table, typ string, names []string) (path string, major int, needed bool) {
	address := schema.ProviderAddress(typ)
	path, major = strings.Join(names, "."), facts.EmbeddedMajor(address)
	_, attr, err := facts.Attribute(typ, names)
	if address == schema.BuiltinSource || err != nil || attr != nil && !attr.Optional {
		return path, major, false
	}
	return path, major, !table.Has(typ, path, major)
}
