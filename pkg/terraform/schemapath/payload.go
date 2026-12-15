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
	codeUnknown    = "unknown_value"
	codePayload    = "payload_read"
	codeCandidates = "link_candidates"
	codeParsedID   = "parsed_id"
)

// fieldsFunction is the data.datadog.scoped function whose answer is the
// fields of names at its path that are present, when each is known or absent.
const fieldsFunction = "fields"

// The other names the checks compare: functions of data.datadog.scoped and
// builtins.
const (
	absentFunction   = "absent"
	knownButFunction = "known_but"
	linksFunction    = "links"
	startsFunction   = "starts_with"
	endsFunction     = "ends_with"
	opEqual          = "equal"
	opEq             = "eq"
	opNeq            = "neq"
	opCount          = "count"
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
)

// fieldsArity is the length of the call fields(r, space, path, names).
const fieldsArity = 5

// ruleAPI are the functions of data.datadog.scoped a rule may call: each is
// undefined unless it knows. The others, such as state, whose answer may be
// "unknown", are the library's own.
var ruleAPI = map[string]bool{
	valueFunction: true, keysFunction: true, instancesFunction: true, fieldsFunction: true, absentFunction: true, presentFunction: true,
	startsFunction: true, endsFunction: true, linksFunction: true, knownButFunction: true,
}

// parsingBuiltins are the builtins that parse a string: an id is an address,
// whose form changes with count, for_each and module paths, not a format.
var parsingBuiltins = map[string]bool{
	"contains": true, "endswith": true, "indexof": true, "regex.find_all_string_submatch_n": true, "regex.find_n": true,
	"regex.match": true, "regex.replace": true, "regex.split": true, "split": true, "startswith": true, "substring": true,
	"trim_prefix": true, "trim_suffix": true,
}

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
	reasonParseID = "this parses the id of a resource with %s: an id is an address, whose form changes with count, for_each and " +
		"module paths; compare it, or read the attributes the rule needs"
)

// checkPayload checks what a module reads of the payload but through
// data.datadog.scoped: its internal fields, whose names start with _, input
// other than input.resources.<type>, input.document, the builtins of
// data.datadog.scoped, with, and the parsing of an id. It reads the module
// alone, every rule of it.
//
//nolint:gocyclo // one walk over the module for each read of the payload
func (c *checker) checkPayload(module *ast.Module) {
	add := func(loc *ast.Location, code, text, reason string) {
		if loc == nil {
			return
		}
		c.problems = append(c.problems, Problem{Location: loc, Code: code, Path: text, Reason: reason, Unresolved: true})
	}
	heads := map[*ast.Term]bool{}
	domains := map[*ast.Term]bool{}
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
					if call, ok := s.Value.(ast.Call); ok && len(call) >= 3 {
						domains[call[len(call)-1]] = true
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
			}
			return false
		})
		ast.WalkExprs(rule, func(e *ast.Expr) bool {
			if terms, ok := e.Terms.([]*ast.Term); ok && e.IsCall() {
				c.payloadCall(ast.Call(terms), e.Location, add)
			}
			return false
		})
	}
}

// payloadCall checks a call: a builtin of data.datadog.scoped, object.get of
// an internal field, and the parsing of an id.
func (c *checker) payloadCall(call ast.Call, loc *ast.Location, add func(*ast.Location, string, string, string)) {
	op := call[0].String()
	if strings.HasPrefix(op, "datadog_scoped_") {
		add(loc, codePayload, op, fmt.Sprintf(reasonBuiltin, op))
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

// recordProblem records a problem of the payload at at, or at the call in the
// module whose callee reads it.
func (c *checker) recordProblem(at *ast.Term, code, reason string) {
	if c.suppress || !c.once(at, code) {
		return
	}
	site, via := c.where(at)
	c.problems = append(c.problems, Problem{Location: site.Location, Code: code, Path: at.String(), Reason: reason + via, Unresolved: true})
}
