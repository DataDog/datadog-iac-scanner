# METADATA
# description: Custom rules must define a `DatadogPolicy` or `results` rule
package custom.regal.rules.datadog["policy-rule"]

import data.regal.ast
import data.regal.result

_valid_entrypoints := {"DatadogPolicy", "results"}

report contains violation if {
	every rule in ast.rules {
		not ast.ref_to_string(rule.head.ref) in _valid_entrypoints
	}

	violation := result.fail(
		rego.metadata.chain(),
		object.union(
			_location,
			{"description": concat("", [
				"no 'DatadogPolicy' or 'results' rule found. The scanner evaluates ",
				"data.datadog.DatadogPolicy (legacy) or data.datadog.results (scoped) ",
				"so the rule must use one of those exact names",
			])},
		),
	)
}

# Point at the misnamed rule when there is one, since that is what needs renaming.
_location := result.location(ast.rules[0].head) if count(ast.rules) > 0

_location := result.location(input["package"]) if count(ast.rules) == 0
