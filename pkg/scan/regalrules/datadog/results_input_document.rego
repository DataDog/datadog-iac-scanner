# METADATA
# description: results rules must not read input.document
package custom.regal.rules.datadog["results-input-document"]

import data.regal.ast
import data.regal.result

# input.document is the legacy input of DatadogPolicy rules. A results rule is
# evaluated on input.resources, so a read of input.document never sees the
# resources it is meant to check.
report contains violation if {
	_is_scoped_module

	some rule in ast.rules
	walk(rule.body, [_, node])
	node.type == "ref"
	count(node.value) > 1
	node.value[0].type == "var"
	node.value[0].value == "input"
	node.value[1].type == "string"
	node.value[1].value == "document"

	violation := result.fail(
		rego.metadata.chain(),
		object.union(
			result.location(node),
			{"description": "results rule reads input.document, the input of legacy DatadogPolicy rules. Read input.resources through the data.datadog.scoped helpers"},
		),
	)
}

# A module is scoped when one of its rules is a results rule.
_is_scoped_module if {
	some rule in ast.rules
	ast.ref_to_string(rule.head.ref) == "results"
}
