# METADATA
# description: results rules must not parse the id of a resource
package custom.regal.rules.datadog["results-parse-id"]

import data.regal.ast
import data.regal.result

# A resource id is an address, not a format to parse: its form changes with
# count, for_each and module paths. Compare the address or the attributes instead.
_parsing_builtins := {
	"contains",
	"endswith",
	"indexof",
	"regex.find_all_string_submatch_n",
	"regex.find_n",
	"regex.match",
	"regex.replace",
	"regex.split",
	"split",
	"startswith",
	"substring",
	"trim_prefix",
	"trim_suffix",
}

report contains violation if {
	_is_scoped_module

	some rule in ast.rules
	some call in _calls(rule)
	call[0] in _parsing_builtins
	some arg in call[1]
	_is_id_read(arg)

	violation := result.fail(
		rego.metadata.chain(),
		object.union(
			result.location(arg),
			{"description": sprintf("results rule parses the id of a resource with %s. Resource ids are addresses; compare them, or read the attributes the rule needs", [call[0]])},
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

_is_id_read(term) if {
	term.type == "ref"
	count(term.value) > 1
	last := term.value[count(term.value) - 1]
	last.type == "string"
	last.value == "id"
}

# A module is scoped when one of its rules is a results rule.
_is_scoped_module if {
	some rule in ast.rules
	ast.ref_to_string(rule.head.ref) == "results"
}
