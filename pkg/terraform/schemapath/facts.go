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
// configuration than in its plan. A read of a whole value, as value, state
// and fields of data.datadog.scoped make, reads each attribute and
// field under it: one that is unknown makes it unknown. Reason
// names the row it needs. It fails closed: a read of a resource whose type
// the module does not name, at a path whose step names an attribute the
// module does not name, or whose resource or path the checker cannot follow
// (Analyze), is a problem too, since the gate cannot tell which row it
// needs. library is the shared library module imports, as for Analyze.
// It reports as well the reads of absent that Absents refuses.
func Unfacted(module, library *ast.Module, table facts.Table) []Problem {
	c := check(module, library)
	out := c.unfacted(table)
	reported := map[string]bool{}
	for _, p := range out {
		reported[p.Type+" "+p.Path] = true
	}
	// absent of a read with no row is reported once, as the read
	for _, p := range c.absentFacts(table) {
		if !reported[p.Type+" "+p.Path] {
			out = append(out, p)
		}
	}
	return out
}

// Blocks returns the nested blocks module reads, a block a read's path passes
// through or ends at, or one under a read of a whole value, as "type path"
// with the path as rows write it, at each embedded major of the type. The
// schema does not say which blocks a provider plans unknown when a
// configuration omits them, as Optional and Computed blocks are: an omitted
// block reads as none, where a plan may have it unknown, unless a row of the
// facts says so. The rules harness checks these blocks against the plans of
// its fixtures. library is the shared library module imports, as for Analyze.
func Blocks(module, library *ast.Module) []string {
	c := check(module, library)
	seen := map[string]bool{}
	var out []string
	for _, r := range c.reads {
		if r.unresolved || r.opaque {
			continue
		}
		for _, ts := range typeSchemas(r.typ) {
			paths, _ := attrPaths(ts.block, r.path)
			for _, p := range paths {
				reads := [][]string{p.names}
				if r.whole {
					for _, under := range observed(ts.block, p.names) {
						reads = append(reads, append(slices.Clip(p.names), under...))
					}
				}
				for _, names := range reads {
					for i := 1; i <= len(names); i++ {
						if !isBlock(ts.block, names[:i]) {
							continue
						}
						if k := r.typ + " " + strings.Join(names[:i], "."); !seen[k] {
							seen[k] = true
							out = append(out, k)
						}
					}
				}
			}
		}
	}
	slices.Sort(out)
	return out
}

// Absents returns the reads of absent(r, "attrs", path) in module of an
// attribute for which no row of table, of any major and any condition, says
// the provider plans null when a configuration omits it: absent is then never
// true of an omitted value, which the decoder reads as the provider plans it,
// so a rule that asks absent to find the attribute missing finds nothing. The
// rule compares the value instead. A block is refused only when absent is
// true of it at no major (blockNeverAbsent): with no row, its absence is
// what a configuration writes. A key
// of a map, and an attribute a configuration cannot omit or never writes are
// not checked, nor are the types Terraform plans itself,
// which plan an omitted attribute null. Unfacted reports them too; a scan runs
// Absents with the facts of the library it loads.
func Absents(module, library *ast.Module, table facts.Table) []Problem {
	return check(module, library).absentFacts(table)
}

func (c *checker) absentFacts(table facts.Table) []Problem {
	var out []Problem
	// seen holds the reads of a path checked at a major, and reported those
	// refused at one.
	seen, reported := map[string]bool{}, map[string]bool{}
	for _, r := range c.absents {
		if schema.ProviderAddress(r.typ) == schema.BuiltinSource {
			continue
		}
		for _, ts := range typeSchemas(r.typ) {
			out = absentFactsAt(table, &r, ts, seen, reported, out)
		}
	}
	return out
}

// absentFactsAt is absentFacts of the read r in the schema ts of its type at
// one major: absent of a path a major lacks is true there, as Terraform holds
// it, and of a path it has needs a row of that major that gives null.
func absentFactsAt(table facts.Table, r *read, ts typeSchema, seen, reported map[string]bool, out []Problem) []Problem {
	paths, _ := attrPaths(ts.block, r.path)
	for _, p := range paths {
		if len(p.names) == 0 || len(p.shown) == 0 || p.shown[len(p.shown)-1] != any(p.names[len(p.names)-1]) {
			continue // a key of a map or an element of a list
		}
		block := isBlock(ts.block, p.names)
		if block && !blockNeverAbsent(table, r.typ, strings.Join(p.names, ".")) {
			continue
		}
		if _, attr, err := facts.AttributeAt(r.typ, ts.major, p.names); !block && (err != nil || attr != nil && !attr.Optional) {
			continue
		}
		path := strings.Join(p.names, ".")
		key := fmt.Sprintf("%v %s %s", r.at.Location, r.typ, path)
		if seen[fmt.Sprint(key, " ", ts.major)] || reported[key] {
			continue
		}
		seen[fmt.Sprint(key, " ", ts.major)] = true
		if reason, refused := plannedWhenOmitted(table, r.typ, path, ts.major, block); refused {
			reported[key] = true
			out = append(out, Problem{Location: r.at.Location, Type: r.typ, Path: format(p.shown),
				Reason: fmt.Sprintf("at major %d of its provider, %s", ts.major, reason)})
		}
	}
	return out
}

// blockNeverAbsent reports whether absent of the block at path of typ is
// true at no major of its provider that has it: each such major has a row
// for it (Blocks), and no row gives none. A block with no row at a major is
// none when a configuration omits it there, and a rule may read the absence
// of a block one major leaves to the service and another does not.
func blockNeverAbsent(table facts.Table, typ, path string) bool {
	names := strings.Split(path, ".")
	for _, ts := range typeSchemas(typ) {
		if !isBlock(ts.block, names) {
			continue
		}
		if _, refused := plannedWhenOmitted(table, typ, path, ts.major, true); !table.Has(typ, path, ts.major) || !refused {
			return false
		}
	}
	return true
}

// typeSchema is the schema of a type at a major of its provider.
type typeSchema struct {
	major int
	block *schema.Block
}

// typeSchemas returns the schema of typ at each embedded major of its
// provider that has it (schema.TypeMajors): a rule may read an attribute
// that one major names and another renames.
func typeSchemas(typ string) []typeSchema {
	var out []typeSchema
	for _, m := range schema.TypeMajors(typ) {
		if res, ok := schema.LookupType(typ, m); ok {
			out = append(out, typeSchema{major: m, block: res.Block})
		}
	}
	return out
}

// isBlock reports whether names, a path of block b, ends at a nested block.
func isBlock(b *schema.Block, names []string) bool {
	for i, name := range names {
		nb, ok := b.Blocks[name]
		if !ok {
			return false
		}
		if i == len(names)-1 {
			return true
		}
		b = nb.Block
	}
	return false
}

// givesNull reports whether row r, whose value or applied value is v, gives
// null: a row of a provider does, as does a row of the value null or of the
// applied value null, or of no block for a block.
func givesNull(r *facts.Row, v string, block bool) bool {
	return r.Provider != "" || v == "" || v == "null" || block && v == "[]"
}

// plannedWhenOmitted returns why absent of the attribute, or the block, at path of typ, at
// major, is refused: no row of table for major gives null for it, as the
// value the provider plans or the one the service applies, and what the rows
// say it is instead.
func plannedWhenOmitted(table facts.Table, typ, path string, major int, block bool) (string, bool) {
	var values []string
	unknown := false
	for i := range table {
		r := &table[i]
		if r.Path != path || !r.Covers(typ) || r.Required || !slices.Contains(r.Majors, major) {
			continue
		}
		v := strings.TrimSpace(string(r.Value))
		if r.Unknown || len(r.Applied) > 0 {
			v = strings.TrimSpace(string(r.Applied))
		}
		switch {
		case r.Unknown && v == "":
			unknown = true
		case givesNull(r, v, block):
			return "", false
		case !slices.Contains(values, v):
			values = append(values, v)
		}
	}
	switch {
	case len(values) > 0:
		return fmt.Sprintf("an omitted value is %s; compare the value", strings.Join(values, " or ")), true
	case unknown:
		return "the provider plans it unknown when omitted, so absent is never true of an omitted value; compare the value", true
	}
	return "no row of the facts says the provider plans null when it is omitted, so absent is never true of an omitted " +
		"value; compare the value", true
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
		for _, ts := range typeSchemas(r.typ) {
			var named bool
			if out, named = unfactedAt(table, &r, ts.block, seen, out); !named {
				refuse(r, r.typ, format(r.path), "a step of the path names an attribute the module does not name, as a string or the strings of a "+
					"literal collection or a constant of the module, so the gate cannot tell which row of the facts it needs")
				break
			}
		}
	}
	return out
}

// unfactedAt is unfacted of the read r in b, the schema of its type at one
// major. It is false when a step of the path names an attribute by a
// variable that takes no literal strings (attrPaths).
func unfactedAt(table facts.Table, r *read, b *schema.Block, seen map[string]bool, out []Problem) ([]Problem, bool) {
	paths, named := attrPaths(b, r.path)
	if !named {
		return out, false
	}
	for _, p := range paths {
		reads := []attrPath{p}
		if r.whole {
			for _, under := range observed(b, p.names) {
				reads = append(reads, attrPath{shown: with(p.shown, toAny(under)...), names: append(slices.Clip(p.names), under...)})
			}
		}
		for _, q := range reads {
			path, majors := unfactedMajors(table, r.typ, q.names)
			for _, major := range majors {
				key := fmt.Sprintf("%s %s %d", r.typ, path, major)
				if seen[key] {
					continue
				}
				seen[key] = true
				out = append(out, Problem{Location: r.at.Location, Type: r.typ, Path: format(q.shown), Major: major,
					Reason: fmt.Sprintf("no row of the facts for %s major %d gives the value a provider plans when it is omitted", path, major)})
			}
		}
	}
	return out, true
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

// unfactedMajors returns, with the path as rows write it, the majors of the
// embedded schemas of typ's provider whose schema has the attribute at the
// names path, one a configuration may omit, and no row of table speaks for
// it: a root module may select any of them (facts.Select), and an omitted
// attribute no row speaks for reads unknown there. The types Terraform
// itself plans, its pseudo types and terraform_data, need none: no provider
// plans them, and an omitted attribute is null in a plan as in the
// configuration.
func unfactedMajors(table facts.Table, typ string, names []string) (path string, majors []int) {
	path = strings.Join(names, ".")
	if schema.ProviderAddress(typ) == schema.BuiltinSource {
		return path, nil
	}
	for _, m := range schema.TypeMajors(typ) {
		if _, attr, err := facts.AttributeAt(typ, m, names); err == nil && (attr == nil || attr.Optional) && !table.Has(typ, path, m) {
			majors = append(majors, m)
		}
	}
	return path, majors
}
