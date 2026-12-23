/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package schemapath

import (
	"fmt"
	"strings"

	"github.com/open-policy-agent/opa/v1/ast"
)

// The codes of the problems of the forms check and of the payload check.
const (
	codeUnknown  = "unknown_value"
	codePayload  = "payload_read"
	codePossible = "link_possible"
	codeParsedID = "parsed_id"
	// codeWholeRead is a read of a whole collection where a member may
	// decide (wholeReads).
	codeWholeRead = "whole_read"
)

// fieldsFunction is the data.datadog.scoped function whose answer is the
// fields of names at its path that are present, when each is known or absent.
const fieldsFunction = "fields"

// The other names the checks compare: functions of data.datadog.scoped and
// builtins.
const (
	absentFunction   = "absent"
	linksFunction    = "links"
	startsFunction   = "starts_with"
	endsFunction     = "ends_with"
	opEqual          = "equal"
	opEq             = "eq"
	opNeq            = "neq"
	opCount          = "count"
	opAssign         = "assign"
	opMember         = "internal.member_2"
	opKeyedMember    = "internal.member_3"
	opIsBoolean      = "is_boolean"
	opIsNumber       = "is_number"
	opIsString       = "is_string"
	opObjectGet      = "object.get"
	opGt             = "gt"
	opLt             = "lt"
	opGte            = "gte"
	opLte            = "lte"
	presentFunction  = "present"
	someKeysFunction = "some_keys"
)

// fieldsArity is the length of the call fields(r, space, path, names).
const fieldsArity = 5

// ruleAPI are the functions of data.datadog.scoped a rule may call: each is
// undefined unless it knows. The others, such as state, whose answer may be
// "unknown", are the library's own.
var ruleAPI = map[string]bool{
	valueFunction: true, keysFunction: true, instancesFunction: true, fieldsFunction: true, absentFunction: true, presentFunction: true,
	startsFunction: true, endsFunction: true, linksFunction: true, someKeysFunction: true,
}

// parsingBuiltins are the builtins that parse a string: an id is an address,
// whose form changes with count, for_each and module paths, not a format.
var parsingBuiltins = map[string]bool{
	"contains": true, "endswith": true, "glob.match": true, "indexof": true, "regex.find_all_string_submatch_n": true,
	"regex.find_n": true, "regex.match": true, "regex.replace": true, "regex.split": true, "replace": true, "split": true,
	"startswith": true, "strings.any_prefix_match": true, "strings.any_suffix_match": true, "strings.replace_n": true,
	"substring": true, "trim": true, "trim_left": true, "trim_prefix": true, "trim_right": true, "trim_suffix": true,
}

// allowedBuiltins are the builtins a rule, and the library, may call: those
// the forms check classifies. Each gives a certain value over certain
// arguments, and a partial argument is accepted only where the builtin reads
// a scalar (scalarParam), but for those that keep what their arguments lack
// and the forms check follows by name: array.concat, the set union (or) and
// intersection (and), object.union, object.get, net.cidr_merge and
// graph.reachable. A builtin not in it, which the check cannot tell over a
// value that may lack members, is rejected: a builtin OPA adds is not
// accepted until it is classified here.
var allowedBuiltins = map[string]bool{
	// The operators: bindings, comparisons, membership, arithmetic and sets.
	opAssign: true, opEq: true, opEqual: true, opNeq: true, opLt: true, opGt: true, opLte: true, opGte: true,
	opMember: true, opKeyedMember: true, "plus": true, "minus": true, "mul": true, "div": true, "rem": true,
	"and": true, "or": true, "internal.print": true, "print": true,
	// Types.
	"is_array": true, opIsBoolean: true, "is_null": true, opIsNumber: true, "is_object": true, "is_set": true,
	opIsString: true, "type_name": true,
	// Numbers.
	"abs": true, "ceil": true, "floor": true, "format_int": true, "round": true, "to_number": true, "min": true,
	"numbers.range": true,
	// Strings.
	"concat": true, "contains": true, "endswith": true, "glob.match": true, "indexof": true, "lower": true,
	"regex.find_all_string_submatch_n": true, "regex.match": true, "regex.replace": true, "split": true,
	"sprintf": true, "startswith": true, "substring": true, "trim": true, "trim_prefix": true, "trim_space": true,
	"trim_suffix": true, "upper": true,
	// Collections.
	opCount: true, "array.concat": true, "array.slice": true, opObjectGet: true, "object.keys": true,
	"object.union": true, "walk": true, "graph.reachable": true,
	// Encodings, networks and times.
	"base64.decode": true, "crypto.x509.parse_certificates": true, "json.is_valid": true, "json.unmarshal": true,
	"yaml.unmarshal": true, "net.cidr_contains": true, "net.cidr_is_valid": true, "net.cidr_merge": true,
	"time.date": true, "time.now_ns": true, "time.parse_rfc3339_ns": true,
}

// scopedArity and outputArity are the number of arguments of each function
// of data.datadog.scoped and data.datadog.output a rule calls: one more is an
// output argument.
var (
	scopedArity = map[string]int{
		valueFunction: 3, absentFunction: 3, keysFunction: 3, someKeysFunction: 3, fieldsFunction: 4, startsFunction: 4,
		endsFunction: 4, presentFunction: 1, instancesFunction: 1, linksFunction: 4,
	}
	outputArity = map[string]int{"format": 3, "set": 1, "add_block": 1}
)

const (
	reasonInternal = "%s is an internal field of the payload, how data.datadog.scoped answers unknown: ask data.datadog.scoped " +
		"(value, absent, keys, links, instances), which accounts for unknown values"
	reasonRecordKey = "this reads a resource or input by a key that is not a literal, which can name an internal field of the " +
		"payload: read attrs and computed by any key, and the other fields by name"
	reasonInput = "this reads input other than as input.resources.<type>, which reaches the internal fields of the payload: read " +
		"the resources of a type as input.resources.<type> or instances(<type>), and do not bind, walk or pass input or input.resources"
	reasonDocument = "input.document is the input of legacy DatadogPolicy rules, which a results rule never sees: read " +
		"input.resources through data.datadog.scoped"
	reasonBuiltin = "%s is a builtin of data.datadog.scoped, given the incomplete types of input: call the function of " +
		"data.datadog.scoped it answers"
	reasonWith = "with replaces what the rule reads, which can hide the unknown values data.datadog.scoped accounts for: read " +
		"the payload as it is"
	reasonPrivate = "%s of a resource is private to data.datadog.scoped, which reads it with its unknowns: ask value, absent, " +
		"fields, keys, starts_with or ends_with of the path, and iterate the keys the payload holds with some k in some_keys(…)"
	reasonSomeKeys = "some_keys may hold fewer keys than Terraform plans, so it is only the domain of some k in or some k, _ in: " +
		"read the value under each key with value(…), absent(…) or fields(…), and ask keys(…) for a set of keys that is complete"
	reasonParseID = "this parses the id of a resource with %s: an id is an address, whose form changes with count, for_each and " +
		"module paths; compare it, or read the attributes the rule needs"
	reasonBuiltinAllowed = "%s is not a builtin a rule calls: the gate cannot tell whether it concludes from a value it does " +
		"not know, so it accepts only the builtins it classifies (allowedBuiltins)"
	reasonOutputArg = "this passes %s an output argument, which compares its answer with what it binds, out of the gate's " +
		"sight: bind the answer with := and compare it"
	reasonData = "this reads data other than data.datadog.scoped, data.datadog.output and data.datadog.policy, which the gate " +
		"does not follow: call a function of the module by its name, or of the shared library through data.datadog.policy"
)

// checkPayload checks what a module reads of the payload but through
// data.datadog.scoped: its internal fields, whose names start with _, input
// other than input.resources.<type>, input.document, the builtins of
// data.datadog.scoped, with, the parsing of an id, and some_keys other than as
// the domain of some. It reads the module alone, every rule of it. The checker
// reports a ref to the attrs or computed of a resource (checkPrivate), which
// needs to know what is a resource.
//
//nolint:gocyclo // one walk over the module for each read of the payload
func (c *checker) checkPayload(module *ast.Module) {
	add := func(loc *ast.Location, code, text, reason string) {
		if loc == nil {
			return
		}
		c.problems = append(c.problems, Problem{Location: loc, Code: code, Path: text, Reason: reason, Unresolved: true})
	}
	for _, imp := range module.Imports {
		if ref, ok := imp.Path.Value.(ast.Ref); ok && !c.followedData(ref) {
			add(imp.Path.Location, codePayload, imp.Path.String(), reasonData)
		}
	}
	heads := map[*ast.Term]bool{}
	domains := map[*ast.Term]bool{}
	// someKeys are the calls of some_keys that are the domain of some k in or
	// some k, _ in, the only place it may be.
	someKeys := map[*ast.Term]bool{}
	for _, rule := range module.Rules {
		ast.WalkTerms(rule, func(t *ast.Term) bool {
			if ref, ok := t.Value.(ast.Ref); ok {
				heads[ref[0]] = true
			}
			return false
		})
		ast.WalkExprs(rule, func(e *ast.Expr) bool {
			switch x := e.Terms.(type) {
			case *ast.Every:
				domains[x.Domain] = true
			case *ast.SomeDecl:
				for _, s := range x.Symbols {
					call, ok := s.Value.(ast.Call)
					if !ok || len(call) < 3 {
						continue
					}
					d := call[len(call)-1]
					domains[d] = true
					_, keyVar := call[1].Value.(ast.Var)
					valueWild := len(call) == 3
					if v, ok := call[2].Value.(ast.Var); ok && len(call) == keyedMember {
						valueWild = v.IsWildcard()
					}
					if dc, ok := d.Value.(ast.Call); ok && keyVar && valueWild && c.function(dc) == someKeysFunction {
						someKeys[d] = true
					}
				}
			}
			for _, w := range e.With {
				add(w.Location, codePayload, w.String(), reasonWith)
			}
			return false
		})
	}
	for _, rule := range module.Rules {
		ast.WalkTerms(rule, func(t *ast.Term) bool {
			switch v := t.Value.(type) {
			case ast.Var:
				if v.Equal(ast.InputRootDocument.Value) && !heads[t] {
					add(t.Location, codePayload, t.String(), reasonInput)
				}
			case ast.Ref:
				for i, s := range v {
					if str, ok := s.Value.(ast.String); ok && i > 0 && strings.HasPrefix(string(str), "_") {
						add(t.Location, codePayload, t.String(), fmt.Sprintf(reasonInternal, str))
					}
				}
				if !c.followedData(v) {
					add(t.Location, codePayload, t.String(), reasonData)
				}
				if v[0].Equal(ast.InputRootDocument) {
					switch {
					case len(v) == 1:
						add(t.Location, codePayload, t.String(), reasonInput)
					case isString(v[1], "document"):
						add(t.Location, codePayload, t.String(), reasonDocument)
					case !isStringTerm(v[1]):
						add(t.Location, codePayload, t.String(), reasonRecordKey)
					case !isString(v[1], "resources"):
						if s := string(v[1].Value.(ast.String)); !strings.HasPrefix(s, "_") {
							add(t.Location, codePayload, t.String(), reasonInput)
						}
					case len(v) == 2 && !domains[t]:
						add(t.Location, codePayload, t.String(), reasonInput)
					}
				}
			case ast.Call:
				c.payloadCall(v, t.Location, add)
				if c.function(v) == someKeysFunction && !someKeys[t] {
					add(t.Location, codePayload, t.String(), reasonSomeKeys)
				}
			}
			return false
		})
		ast.WalkExprs(rule, func(e *ast.Expr) bool {
			if terms, ok := e.Terms.([]*ast.Term); ok && e.IsCall() {
				c.payloadCall(ast.Call(terms), e.Location, add)
				if c.function(ast.Call(terms)) == someKeysFunction {
					add(e.Location, codePayload, e.String(), reasonSomeKeys)
				}
			}
			return false
		})
	}
}

// followedData reports whether ref, under data, is one the gate follows:
// data.datadog.scoped, data.datadog.output and data.datadog.policy, whose
// functions it checks; ref is true when it is not under data.
func (c *checker) followedData(ref ast.Ref) bool {
	if !ref[0].Equal(ast.DefaultRootDocument) {
		return true
	}
	for _, p := range []ast.Ref{scopedRef, outputRef, policyRef} {
		if len(ref) >= len(p) && ref[:len(p)].Equal(p) {
			return true
		}
	}
	return false
}

// payloadCall checks a call: a builtin of data.datadog.scoped, a builtin the
// gate does not classify, an output argument, object.get of an internal
// field, and the parsing of an id.
//
//nolint:gocyclo // one check of the call each
func (c *checker) payloadCall(call ast.Call, loc *ast.Location, add func(*ast.Location, string, string, string)) {
	op := call[0].String()
	decl, builtin := ast.BuiltinMap[op]
	switch {
	case strings.HasPrefix(op, "datadog_scoped_"):
		add(loc, codePayload, op, fmt.Sprintf(reasonBuiltin, op))
	case builtin && !allowedBuiltins[op]:
		add(loc, codeUnknown, op, fmt.Sprintf(reasonBuiltinAllowed, op))
	}
	// The arguments a call is given beyond those its function takes are
	// outputs: count(x, 0) is count(x) == 0, which the forms check would not
	// see. walk binds its pair so, as the checker follows.
	arity := -1
	switch name, _, rules, isFn := c.callee(call); {
	case builtin && decl.Decl != nil && decl.Decl.FuncArgs().Variadic == nil && op != "walk":
		arity = len(decl.Decl.FuncArgs().Args)
	case c.function(call) != "":
		if n, ok := scopedArity[c.function(call)]; ok {
			arity = n
		}
	case c.isOutput(call):
		if ref, ok := call[0].Value.(ast.Ref); ok {
			if s, ok := ref[len(ref)-1].Value.(ast.String); ok {
				if n, ok := outputArity[string(s)]; ok {
					arity = n
				}
			}
		}
	case isFn && name != "":
		arity = len(rules[0].Head.Args)
	}
	if arity >= 0 && len(call)-1 > arity {
		add(loc, codeUnknown, call.String(), fmt.Sprintf(reasonOutputArg, call[0]))
	}
	if op == opObjectGet && len(call) >= 3 {
		keys := []*ast.Term{call[2]}
		if arr, ok := call[2].Value.(*ast.Array); ok {
			keys = nil
			arr.Foreach(func(k *ast.Term) { keys = append(keys, k) })
		}
		for _, k := range keys {
			if s, ok := k.Value.(ast.String); ok && strings.HasPrefix(string(s), "_") {
				add(k.Location, codePayload, k.String(), fmt.Sprintf(reasonInternal, s))
			}
		}
	}
	if parsingBuiltins[op] {
		for _, a := range call[1:] {
			if ref, ok := a.Value.(ast.Ref); ok && len(ref) > 1 && isString(ref[len(ref)-1], "id") {
				add(a.Location, codeParsedID, a.String(), fmt.Sprintf(reasonParseID, op))
			}
		}
	}
}

// checkRecordKey reports ref, a ref of a resource by a key that is not a
// literal, which can name an internal field: attrs and computed, under it,
// may be read by any key.
func (c *checker) checkRecordKey(vars env, x *ast.Term, ref ast.Ref) {
	if len(ref) < 2 || isStringTerm(ref[1]) {
		return
	}
	if b, ok := c.resolve(vars, ref[0]); ok && b.kind == resource {
		c.recordProblem(x, codePayload, reasonRecordKey)
	}
}

// checkPrivate reports ref when a step of it reads the attrs or computed of a
// resource, or of a variable the checker cannot tell is not one: they are
// private to data.datadog.scoped, as the internal fields are.
func (c *checker) checkPrivate(vars env, x *ast.Term, ref ast.Ref) {
	for i := 1; i < len(ref); i++ {
		s, ok := ref[i].Value.(ast.String)
		if !ok || (s != "attrs" && s != "computed") {
			continue
		}
		b, resolved := c.resolve(vars, ast.NewTerm(ref[:i]))
		v, isVar := ref[0].Value.(ast.Var)
		unbound := i == 1 && isVar && !v.IsWildcard() && !resolved
		if resolved && b.kind == resource || unbound {
			c.recordProblem(x, codePayload, fmt.Sprintf(reasonPrivate, s))
			return
		}
	}
}

// recordProblem records a problem of the payload at at, or at the call in the
// module whose callee reads it.
func (c *checker) recordProblem(at *ast.Term, code, reason string) {
	if c.suppress || !c.once(at, code) {
		return
	}
	site, via := c.where(at)
	c.problems = append(c.problems, Problem{Location: site.Location, Code: code, Path: at.String(), Reason: reason + via, Unresolved: true})
}

// checkParsedID reports an id of a resource, or a string built from one, that
// a parsing builtin is passed: one bound to a variable, sprintf or concat of
// one, and the address a resource is keyed by in the resources of its type
// (some addr, r in input.resources.<type>) are ids too (class.id). A ref to an
// id passed directly is payloadCall's.
func (c *checker) checkParsedID(vars env, call ast.Call) {
	op := call[0].String()
	if !parsingBuiltins[op] {
		return
	}
	// cls only classifies here: what it records is the forms check's.
	gate, rec, bare := c.fs.gate, c.fs.record, c.fs.bare
	c.fs.record = false
	defer func() { c.fs.gate, c.fs.record, c.fs.bare = gate, rec, bare }()
	for _, a := range call[1:] {
		if ref, ok := a.Value.(ast.Ref); ok && len(ref) > 1 && isString(ref[len(ref)-1], "id") {
			continue
		}
		if x := c.cls(vars, a); x.by(func(f *class) bool { return f.id }) {
			c.recordProblem(a, codeParsedID, fmt.Sprintf(reasonParseID, op))
		}
	}
}
