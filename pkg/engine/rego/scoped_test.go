/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package rego

import (
	"context"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
	"github.com/stretchr/testify/require"
)

// TestScopedBuiltinsBuildNoContext pins that OPA builds no context for a call
// of a builtin of datadog.scoped, which reads none: a scan calls them for each
// value its results rules read.
func TestScopedBuiltinsBuildNoContext(t *testing.T) {
	for _, name := range []string{
		"datadog_scoped_value", "datadog_scoped_state", "datadog_scoped_keys", "datadog_scoped_starts_with",
		"datadog_scoped_ends_with",
	} {
		require.True(t, ast.BuiltinMap[name].CanSkipBctx, name)
	}
}

// scopedReference is the Rego the builtins of datadog.scoped replaced, as
// scoped.rego defined value, state, starts_with and ends_with before them,
// and keys as scoped.rego says it: the keys of the map at path with those its
// mask names, which the payload leaves out as unknown, or the indexes of the
// list at path, but not a key whose value is null, under the conditions of
// value, but for the mask under path, which may be anything but true,
// with the incomplete types an argument, as the builtins take them, and the
// answer of starts_with and ends_with for an unknown string that its known
// start or end decides, as scoped.rego and scoped.go say it: true when the
// known text has s, false when s does not have it either, and undefined
// otherwise, as when the type is incomplete, the space is not attrs, s is not
// a string or r._partial has no entry for path with a string of the known
// text. The first such entry decides.
const scopedReference = `package scoped_reference

answers := [answer(c) | some c in input.cases]

answer(c) := {
	"state": [x | x := state(c.r, c.space, c.path, c.types)],
	"value": [x | x := value(c.r, c.space, c.path, c.types)],
	"starts_with": [x | x := affix(c.r, c.space, c.path, c.s, c.types, "prefix")],
	"ends_with": [x | x := affix(c.r, c.space, c.path, c.s, c.types, "suffix")],
	"keys": [sort(x) | x := keys(c.r, c.space, c.path, c.types)],
}

node(x, path) := v if {
	countable(path)
	v := object.get(x, path, false)
	v == object.get(x, path, true)
}

countable(path) if count(path) >= 0

incomplete(types, t) if types[t]

# "*" makes incomplete the values of every type but one types has false: the
# unit has read the instances of it wholly, though it may miss some.
incomplete(types, t) if {
	types["*"]
	object.get(types, t, null) == null
}

unknown_at(_, _, path) if not countable(path)

unknown_at(r, space, path) if {
	some n in numbers.range(0, count(path) - 1)
	node(r._unknowns[space], array.slice(path, 0, n)) == true
}

unknown_at(r, space, path) if walk(node(r._unknowns[space], path), [_, true])

representative_at(r, _, _) if r._maybe

representative_at(r, space, path) if {
	some block in r._representatives
	space == "attrs"
	n := min([count(block), count(path)])
	array.slice(block, 0, n) == array.slice(path, 0, n)
}

counts_representative(r, space, path) if {
	some block in r._representatives
	space == "attrs"
	count(path) <= count(block)
	array.slice(block, 0, count(path)) == path
}

settled(r, space, path, types) if {
	r.type
	not incomplete(types, r.type)
	not unknown_at(r, space, path)
}

state(r, space, path, types) := "unknown" if not settled(r, space, path, types)

state(r, space, path, types) := "unknown" if {
	settled(r, space, path, types)
	representative_at(r, space, path)
}

state(r, space, path, types) := "absent" if {
	settled(r, space, path, types)
	not representative_at(r, space, path)
	not present(r, space, path)
}

state(r, space, path, types) := "known" if {
	settled(r, space, path, types)
	not representative_at(r, space, path)
	present(r, space, path)
}

present(r, space, path) if node(r[space], path) != null

value(r, space, path, types) := v if {
	settled(r, space, path, types)
	not counts_representative(r, space, path)
	v := node(r[space], path)
	v != null
}

valued(r, space, path, types) if {
	_ := value(r, space, path, types)
}

has("prefix", a, b) if startswith(a, b)

has("suffix", a, b) if endswith(a, b)

affix(r, space, path, s, types, end) := partial(r, space, path, s, types, end) if {
	state(r, space, path, types) == "unknown"
	not valued(r, space, path, types)
}

affix(r, space, path, s, types, end) := true if {
	v := value(r, space, path, types)
	is_string(v)
	has(end, v, s)
}

affix(r, space, path, _, types, _) := false if state(r, space, path, types) == "absent"

affix(r, space, path, _, types, _) := false if {
	v := value(r, space, path, types)
	not is_string(v)
}

affix(r, space, path, s, types, end) := false if {
	v := value(r, space, path, types)
	is_string(v)
	not has(end, v, s)
}

partial(r, space, path, s, types, end) := decide(known_text(r, space, path, s, types, end), s, end)

known_text(r, space, path, s, types, end) := texts[0] if {
	is_string(s)
	space == "attrs"
	r.type
	not incomplete(types, r.type)
	texts := [k | some p in r._partial; p.path == path; k := p[end]; is_string(k)]
}

decide(k, s, end) := true if has(end, k, s)

decide(k, s, end) := false if {
	not has(end, k, s)
	not has(end, s, k)
}

unknown_above(_, _, path) if not countable(path)

unknown_above(r, space, path) if {
	some n in numbers.range(0, count(path) - 1)
	node(r._unknowns[space], array.slice(path, 0, n)) == true
}

unknown_above(r, space, path) if node(r._unknowns[space], path) == true

keys(r, space, path, types) := ks if {
	r.type
	not incomplete(types, r.type)
	not unknown_above(r, space, path)
	not counts_representative(r, space, path)
	v := node(r[space], path)
	ks := key_set(v, [m | m := node(r._unknowns[space], path)])
}

key_set(v, _) := {i | some i, _ in v} if is_array(v)

key_set(v, masks) := {k | some k, e in v; e != null} | {k | some m in masks; is_object(m); some k, mk in m; walk(mk, [_, true])} if is_object(v)
`

// TestScopedBuiltinsAnswerAsTheirRego is the invariant of the builtins of
// datadog.scoped: on any resource, space, path, string and incomplete types,
// value, state, starts_with, ends_with and keys answer exactly as
// scopedReference does. It generates resources with values, masks of unknowns that are true at
// a value, above it or under it, representatives and representative blocks,
// types a scan has incomplete, and the known ends of unknown strings, and
// reads them at their paths and at paths they lack, and that are not arrays. Every answer of every builtin occurs.
func TestScopedBuiltinsAnswerAsTheirRego(t *testing.T) {
	const n = 4000
	rng := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // a reproducible generator, not a secret
	cases := make([]any, n)
	for i := range cases {
		cases[i] = scopedCase(rng)
	}
	input, err := ast.InterfaceToValue(map[string]any{"cases": cases})
	require.NoError(t, err)
	rs, err := rego.New(rego.Query("data.scoped_reference.answers"), rego.Module("reference.rego", scopedReference),
		rego.ParsedInput(input)).Eval(context.Background())
	require.NoError(t, err)
	require.Len(t, rs, 1)
	answers, err := ast.InterfaceToValue(rs[0].Expressions[0].Value)
	require.NoError(t, err)
	seen := map[string]int{}
	for i := range n {
		c, want := input.(ast.Object).Get(ast.StringTerm("cases")).Value.(*ast.Array).Elem(i), answers.(*ast.Array).Elem(i)
		r, space, path, s, types := c.Get(ast.StringTerm("r")), c.Get(ast.StringTerm("space")), c.Get(ast.StringTerm("path")),
			c.Get(ast.StringTerm("s")), c.Get(ast.StringTerm("types"))
		got := map[string]*ast.Term{
			"state":       state(r, space, path, types),
			"value":       value(r, space, path, types),
			"starts_with": withAffix(r, space, path, s, types, strings.HasPrefix, prefixTerm),
			"ends_with":   withAffix(r, space, path, s, types, strings.HasSuffix, suffixTerm),
			"keys":        keys(r, space, path, types),
		}
		for name, g := range got {
			w := want.Get(ast.StringTerm(name)).Value.(*ast.Array)
			// The answers of the reference are JSON, which has no set: it
			// gives keys sorted.
			gv := ast.Value(nil)
			if g != nil {
				gv = g.Value
				if set, ok := gv.(ast.Set); ok {
					gv = set.Sorted()
				}
			}
			switch {
			case w.Len() > 1:
				t.Fatalf("case %d: the reference gives %s %v", i, name, w)
			case g == nil && w.Len() == 1, g != nil && (w.Len() == 0 || gv.Compare(w.Elem(0).Value) != 0):
				t.Fatalf("case %d: %s is %v, its Rego answers %v, on %v", i, name, g, w, c)
			}
			answer := "undefined"
			if g != nil {
				answer = g.String()
				if name == "value" || name == "keys" {
					answer = "defined"
				}
			}
			seen[name+" "+answer]++
		}
		if k := got["keys"]; k != nil {
			switch {
			case truthy(get(r, maybeTerm)):
				seen["keys of a representative"]++
			case representativeAt(r, space, path):
				seen["keys in a representative block"]++
			}
			switch {
			case got["value"] != nil:
				require.True(t, keysOfValue(k, got["value"]), "case %d: keys %v of the value %v", i, k, got["value"])
			case k.Value.(ast.Set).Contains(ast.StringTerm("d")):
				// Only a mask has the key d (scopedMask).
				seen["keys of a mask"]++
			default:
				seen["keys of a value with an unknown under it"]++
			}
		}
		for name, by := range map[string]string{"starts_with": "a known start", "ends_with": "a known end"} {
			switch {
			case got["value"] != nil && got[name].Equal(trueTerm):
				seen[name+" true of a value"]++
			case got["value"] == nil && got["state"].Equal(unknownTerm) && got[name] != nil:
				seen[name+" decided by "+by]++
			}
		}
	}
	t.Logf("%v", seen)
	for _, answer := range []string{
		`state "known"`, `state "absent"`, `state "unknown"`, "value defined", "value undefined",
		"starts_with true", "starts_with false", "starts_with undefined", "ends_with true", "ends_with false", "ends_with undefined",
		"starts_with true of a value", "ends_with true of a value",
		"starts_with decided by a known start", "ends_with decided by a known end",
		"keys defined", "keys undefined", "keys of a value with an unknown under it", "keys of a mask",
		"keys of a representative", "keys in a representative block",
	} {
		require.Positive(t, seen[answer], "no case gives %s", answer)
	}
}

// keysOfValue is true when k is the keys of v, an object, whose value is not
// null, or the indexes of v, an array.
func keysOfValue(k, v *ast.Term) bool {
	want := ast.NewSet()
	switch x := v.Value.(type) {
	case ast.Object:
		x.Foreach(func(key, e *ast.Term) {
			if !isNull(e) {
				want.Add(key)
			}
		})
	case *ast.Array:
		for i := range x.Len() {
			want.Add(ast.IntNumberTerm(i))
		}
	}
	return want.Compare(k.Value) == 0
}

// scopedTexts are the strings of the generated values, known ends and affixes:
// each is a start, an end, or neither, of another.
var scopedTexts = []string{"", "a", "ab", "abc", "bc", "c", "xa"}

// scopedCase returns a case of TestScopedBuiltinsAnswerAsTheirRego: a
// resource, the space and path it is read at, an affix and the incomplete
// types.
func scopedCase(rng *rand.Rand) map[string]any {
	pick := func(xs ...any) any { return xs[rng.IntN(len(xs))] }
	chance := func(p float64) bool { return rng.Float64() < p }
	r := map[string]any{}
	switch x := rng.IntN(20); {
	case x < 17:
		r["type"] = "aws_x"
	case x == 17:
		r["type"] = "aws_y"
	case x == 18:
		r["type"] = false
	}
	space := "attrs"
	if chance(0.2) {
		space = "computed"
	}
	for _, sp := range []string{"attrs", "computed"} {
		if chance(0.9) {
			r[sp] = scopedValue(rng, 0, true)
		}
	}
	var paths [][]any
	scopedPaths(r[space], nil, &paths)
	var path any
	switch x := rng.IntN(20); {
	case x < 7 && len(paths) > 0:
		path = paths[rng.IntN(len(paths))]
	case x < 13 && len(paths) > 0:
		// The deepest path, often a string.
		path = slices.MaxFunc(paths, func(a, b []any) int { return len(a) - len(b) })
	case x < 15 && len(paths) > 0:
		p := paths[rng.IntN(len(paths))]
		path = append(slices.Clone(p), pick("a", "z", 0, 2))
	case x == 15:
		path = []any{}
	case x == 16:
		path = []any{"a", "a", "a", "a", "a", "a", "a", "a", "a"}
	case x == 17:
		path = pick("a", 0, map[string]any{"a": 1})
	default:
		path = []any{pick("a", "b", "z"), pick(0, 1, "a")}
	}
	at, _ := path.([]any)
	if chance(0.6) {
		mask := map[string]any{}
		for _, sp := range []string{"attrs", "computed"} {
			if chance(0.8) {
				mask[sp] = scopedMask(rng, r[sp], at, 0)
			}
		}
		r["_unknowns"] = mask
	}
	if x := rng.IntN(20); x < 2 {
		r["_maybe"] = x == 0
	}
	if chance(0.3) && len(paths) > 0 {
		var reps []any
		for range 1 + rng.IntN(2) {
			reps = append(reps, paths[rng.IntN(len(paths))])
		}
		r["_representatives"] = reps
	}
	if chance(0.5) {
		var entries []any
		for range 1 + rng.IntN(3) {
			e := map[string]any{"path": path}
			if chance(0.3) && len(paths) > 0 {
				e["path"] = paths[rng.IntN(len(paths))]
			}
			for _, end := range []string{"prefix", "suffix"} {
				if chance(0.7) {
					e[end] = pick(scopedTexts[rng.IntN(len(scopedTexts))], 1)
				}
			}
			entries = append(entries, pick(e, e, e, 1))
		}
		r["_partial"] = entries
	}
	var s any = scopedTexts[rng.IntN(len(scopedTexts))]
	if chance(0.05) {
		s = 1
	}
	types := pick(map[string]any{}, map[string]any{}, map[string]any{"aws_x": true}, map[string]any{"aws_x": false},
		map[string]any{"*": true}, map[string]any{"aws_y": true}, map[string]any{"*": true, "aws_x": false})
	return map[string]any{"r": r, "space": space, "path": path, "s": s, "types": types}
}

// scopedValue returns a value of depth at most 3 below depth: a string of
// scopedTexts, a number, a boolean, null, an object of keys a, b and c, or a
// list. top is set for the value of a space, which is an object.
func scopedValue(rng *rand.Rand, depth int, top bool) any {
	kind := rng.IntN(7)
	if top {
		kind = 5
	} else if depth >= 3 {
		kind = rng.IntN(4)
	}
	switch kind {
	case 0:
		return scopedTexts[rng.IntN(len(scopedTexts))]
	case 1:
		return rng.IntN(3)
	case 2:
		return rng.IntN(2) == 0
	case 3:
		return nil
	case 4, 6:
		list := make([]any, 1+rng.IntN(3))
		for i := range list {
			list[i] = scopedValue(rng, depth+1, false)
		}
		return list
	}
	obj := map[string]any{}
	for _, k := range []string{"a", "b", "c"} {
		if rng.IntN(3) > 0 {
			obj[k] = scopedValue(rng, depth+1, false)
		}
	}
	return obj
}

// scopedPaths appends to paths the path of v under at, and of every value
// under it.
func scopedPaths(v any, at []any, paths *[][]any) {
	*paths = append(*paths, slices.Clone(at))
	switch v := v.(type) {
	case map[string]any:
		for k, e := range v {
			scopedPaths(e, append(slices.Clone(at), k), paths)
		}
	case []any:
		for i, e := range v {
			scopedPaths(e, append(slices.Clone(at), i), paths)
		}
	}
}

// scopedMask returns a mask of unknowns for v, as the payload gives one: true
// where a value is unknown, false or absent where it is not, and the masks of
// the values of an object or a list. It is more often true on path, the path
// read, an ancestor of it or a value under it.
func scopedMask(rng *rand.Rand, v any, path []any, depth int) any {
	p := 0.1
	if len(path) > 0 {
		p = 0.05
	} else if depth > 0 {
		p = 0.3
	}
	if rng.Float64() < p {
		return true
	}
	switch v := v.(type) {
	case map[string]any:
		out := map[string]any{}
		// The payload leaves out a value that is unknown, which its mask
		// names.
		if rng.IntN(6) == 0 {
			out["d"] = true
		}
		for k, e := range v {
			var rest []any
			if len(path) > 0 && path[0] == k {
				rest = path[1:]
			}
			if rng.IntN(4) > 0 {
				out[k] = scopedMask(rng, e, rest, depth+1)
			}
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, e := range v {
			var rest []any
			if len(path) > 0 && path[0] == i {
				rest = path[1:]
			}
			out[i] = scopedMask(rng, e, rest, depth+1)
		}
		return out
	}
	return false
}

// benchResource is a resource of a payload, with an unknown attribute.
func benchResource(t testing.TB) (r, types *ast.Term) {
	t.Helper()
	v, err := ast.InterfaceToValue(map[string]any{
		"id": "aws_s3_bucket.b", "type": "aws_s3_bucket",
		"attrs":     map[string]any{"bucket": "b", "acl": "private", "tags": map[string]any{"a": "b"}},
		"computed":  map[string]any{},
		"_unknowns": map[string]any{"attrs": map[string]any{"policy": true}, "computed": map[string]any{}},
		"_maybe":    false, "_representatives": []any{}, "_partial": []any{},
	})
	require.NoError(t, err)
	return ast.NewTerm(v), ast.ObjectTerm()
}

// BenchmarkScopedValue reads a value of a resource, as each results rule of a
// scan does for each value it reads.
func BenchmarkScopedValue(b *testing.B) {
	r, types := benchResource(b)
	acl := ast.ArrayTerm(ast.StringTerm("acl"))
	b.ReportAllocs()
	for b.Loop() {
		if value(r, ast.StringTerm("attrs"), acl, types) == nil {
			b.Fatal("no value")
		}
	}
}

// BenchmarkScopedRule evaluates, with the stage, a results rule that reads two
// values of each of 1000 resources through the builtins, as the rules of a
// scan do on a unit.
func BenchmarkScopedRule(b *testing.B) {
	resources := map[string]any{}
	for i := range 1000 {
		resources[fmt.Sprintf("aws_s3_bucket.b%d", i)] = map[string]any{
			"id": fmt.Sprintf("aws_s3_bucket.b%d", i), "type": "aws_s3_bucket",
			"attrs":     map[string]any{"bucket": fmt.Sprintf("b-%d", i), "acl": "private"},
			"_unknowns": map[string]any{"attrs": map[string]any{}}, "_maybe": false,
			"_representatives": []any{}, "_partial": []any{},
		}
	}
	input, err := ast.InterfaceToValue(map[string]any{
		"resources": map[string]any{"aws_s3_bucket": resources}, "_incomplete": map[string]any{"types": map[string]any{}},
	})
	require.NoError(b, err)
	rule := `package x

import data.datadog.scoped as dd

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	dd.value(r, "attrs", ["acl"]) == "private"
	dd.starts_with(r, "attrs", ["bucket"], "b-")
}
`
	c := ast.NewCompiler().WithStageAfter("ResolveRefs", CallBuiltins)
	c.Compile(map[string]*ast.Module{
		"scoped.rego": ast.MustParseModuleWithOpts(Scoped, ast.ParserOptions{RegoVersion: ast.RegoV1}),
		"x.rego":      ast.MustParseModuleWithOpts(rule, ast.ParserOptions{RegoVersion: ast.RegoV1}),
	})
	require.Empty(b, c.Errors)
	pq, err := rego.New(rego.Compiler(c), rego.Query("data.x.results")).PrepareForEval(context.Background())
	require.NoError(b, err)
	b.ReportAllocs()
	for b.Loop() {
		rs, err := pq.Eval(context.Background(), rego.EvalParsedInput(input))
		if err != nil || len(rs) != 1 {
			b.Fatal(err, rs)
		}
	}
}
