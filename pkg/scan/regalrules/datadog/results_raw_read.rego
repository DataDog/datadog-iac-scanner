# METADATA
# description: scoped modules read resources through data.datadog.scoped helpers, not raw fields
package custom.regal.rules.datadog["results-raw-read"]

import data.regal.ast
import data.regal.result

# Fields of a resource that the helpers of data.datadog.scoped read for a rule.
# A raw read skips the unknown and incomplete accounting the helpers do, so a
# finding can be raised for a value that may not exist.
_internal_fields := {
	"unknowns",
	"computed_unknowns",
	"refs",
	"inferred_refs",
	"referenced_by",
	"inferred_referenced_by",
	"open_blocks",
	"conditional",
}

report contains violation if {
	_is_scoped_module

	some rule in ast.rules
	walk(rule.body, [_, node])
	node.type == "ref"
	some i, seg in node.value
	i > 0
	seg.type == "string"
	seg.value in _internal_fields

	violation := result.fail(
		rego.metadata.chain(),
		object.union(
			result.location(node),
			{"description": sprintf(
				"scoped rule reads .%s directly. Use the data.datadog.scoped helpers (has_unknown, linking_state, exists, ...): they account for unknown and incomplete values that a raw read misses",
				[seg.value],
			)},
		),
	)
}

# A module is scoped when one of its rules is a results rule.
_is_scoped_module if {
	some rule in ast.rules
	ast.ref_to_string(rule.head.ref) == "results"
}
