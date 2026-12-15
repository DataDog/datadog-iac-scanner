/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package schemapath

import (
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/zclconf/go-cty/cty"

	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/facts"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/schema"
)

//go:embed facts_exceptions.json
var exceptionsJSON []byte

//go:embed facts_required.json
var requiredJSON []byte

// Digest returns a SHA-256 of every input of Check and Unfacted but their
// code: the schemas, the facts, and the exceptions and required fields of the
// facts gate.
func Digest() [sha256.Size]byte {
	h := sha256.New()
	for _, d := range [][sha256.Size]byte{schema.Digest(), facts.Digest(), sha256.Sum256(exceptionsJSON), sha256.Sum256(requiredJSON)} {
		h.Write(d[:])
	}
	return [sha256.Size]byte(h.Sum(nil))
}

// exception is a path the facts gate accepts with no row, with the reason the
// decoder's answer for it is the one rules are meant to get: most are
// Optional and Computed attributes that Terraform plans unknown when omitted,
// as the decoder makes them.
type exception struct {
	Type   string `json:"type"`
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

// exceptions are the entries of facts_exceptions.json, by "type path". The
// list only shrinks: TestUnfacted fails on an entry the gate would accept
// without it.
var exceptions = sync.OnceValue(func() map[string]exception { return entries("facts_exceptions.json", exceptionsJSON) })

// required are the entries of facts_required.json, by "type path": fields of
// the elements of an attribute written as blocks that each element must
// write, as its provider requires and its schema does not say. The type of
// such an attribute is an object type with no optional attributes, though
// its other fields may be omitted, so the schema cannot tell them apart. A
// read of one needs no row: no configuration omits it. Their tests prove
// each with a case Terraform refuses for omitting it.
var required = sync.OnceValue(func() map[string]exception { return entries("facts_required.json", requiredJSON) })

// entries reads a list of the facts gate, the file name of data, by "type path".
func entries(name string, data []byte) map[string]exception {
	var list []exception
	if err := json.Unmarshal(data, &list); err != nil {
		panic("schemapath: " + name + ": " + err.Error())
	}
	out := make(map[string]exception, len(list))
	for _, x := range list {
		out[x.Type+" "+x.Path] = x
	}
	return out
}

// Unfacted is the facts gate on rules: it returns the paths module reads that
// a configuration may omit, with no row of facts.json for the major of the
// embedded schema and no entry of facts_exceptions.json or
// facts_required.json. Such a path is an Optional attribute, Computed or not,
// of a resource or of a nested block, or an attribute of an object an
// attribute's type holds, which blocks write, or a map, for a read of one of
// its keys. Omitted, the decoder reads it as null, or as unknown when it is
// Computed, where a plan may have the provider's value. Reason names the row
// it needs. It fails closed: a read of a resource whose type the module does
// not name, at a path whose step names an attribute the module does not name,
// or whose resource or path the checker cannot follow (Check), is a problem
// too, since the gate cannot tell which row it needs. library is the shared
// library module imports, as for Check.
func Unfacted(module, library *ast.Module) []Problem {
	var out []Problem
	seen := map[string]bool{}
	refuse := func(r read, typ, path, reason string) {
		if key := fmt.Sprintf("%v %s %s", r.at.Location, typ, path); !seen[key] {
			seen[key] = true
			out = append(out, Problem{Location: r.at.Location, Type: typ, Path: path, Reason: reason, Unresolved: r.unresolved})
		}
	}
	for _, r := range check(module, library).reads {
		if r.unresolved {
			refuse(r, "?", r.text, r.reason)
			continue
		}
		if r.opaque {
			refuse(r, "?", format(r.path), "it reads a resource of a type the module does not name, as a string or the strings of a literal "+
				"collection or a constant of the module, so the gate cannot tell which row of facts.json it needs")
			continue
		}
		res, ok := schema.LookupType(r.typ)
		if !ok {
			continue
		}
		paths, named := attrPaths(res.Block, r.path)
		if !named {
			refuse(r, r.typ, format(r.path), "a step of the path names an attribute the module does not name, as a string or the strings of a "+
				"literal collection or a constant of the module, so the gate cannot tell which row of facts.json it needs")
			continue
		}
		for _, p := range paths {
			path, major, needed := needsRow(r.typ, p.names)
			key := r.typ + " " + path
			_, excepted := exceptions()[key]
			if _, written := required()[key]; !needed || excepted || written || seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, Problem{Location: r.at.Location, Type: r.typ, Path: format(p.shown),
				Reason: fmt.Sprintf("no row of facts.json for %s major %d gives the value a provider plans when it is omitted", path, major)})
		}
	}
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
// facts gate covers with no row of facts.json for the embedded major, which it
// returns with the path as rows write it. The types Terraform itself plans,
// its pseudo types and terraform_data, need none: no provider plans them,
// and an omitted attribute is null in a plan as in the configuration.
func needsRow(typ string, names []string) (path string, major int, needed bool) {
	address := schema.ProviderAddress(typ)
	path, major = strings.Join(names, "."), facts.Versions{}.Major(address)
	_, attr, err := facts.Attribute(typ, names)
	if address == schema.BuiltinSource || err != nil || attr != nil && !attr.Optional {
		return path, major, false
	}
	return path, major, !slices.ContainsFunc(facts.Default(), func(row facts.Row) bool {
		return row.Path == path && slices.Contains(row.Majors, major) && row.Covers(typ)
	})
}
