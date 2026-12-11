# METADATA
# description: results rules must not read attrs with object.get and a non-null default
package custom.regal.rules.datadog["results-object-get-default"]

import data.regal.ast
import data.regal.result

# object.get(r.attrs, key, default) returns default for an unknown value, so a
# value that may be set is read as absent. A null default is the one form that
# does not hide it, since null is not a value a rule can match on.
report contains violation if {
	_is_scoped_module

	some rule in ast.rules
	some call in _calls(rule)
	call[0] == "object.get"
	count(call[1]) == 3
	_is_attrs_read(call[1][0])
	call[1][2].type != "null"

	violation := result.fail(
		rego.metadata.chain(),
		object.union(
			result.location(call[1][0]),
			{"description": "results rule reads attrs with object.get and a non-null default, which hides an unknown value. Use attr_or_default, or is_absent with has_unknown"},
		),
	)
}

# _calls(rule) is the calls in the body of rule as [name, args] pairs: calls
# nested in an expression, and the call an expression is made of.
_calls(rule) := {[ast.ref_to_string(node.value[0].value), array.slice(node.value, 1, count(node.value))] |
	walk(rule.body, [_, node])
	node.type == "call"
} | {[ast.ref_to_string(expr.terms[0].value), array.slice(expr.terms, 1, count(expr.terms))] |
	some expr in rule.body
	is_array(expr.terms)
	count(expr.terms) > 0
	expr.terms[0].type == "ref"
}

_is_attrs_read(term) if {
	term.type == "ref"
	some i, seg in term.value
	i > 0
	seg.type == "string"
	seg.value == "attrs"
}

# A module is scoped when one of its rules is a results rule.
_is_scoped_module if {
	some rule in ast.rules
	ast.ref_to_string(rule.head.ref) == "results"
}
