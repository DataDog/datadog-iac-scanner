# METADATA
# description: a module defines either a DatadogPolicy rule or a results rule, not both
package custom.regal.rules.datadog["results-and-policy"]

import data.regal.ast
import data.regal.result

# The scanner runs a module that defines both as a legacy rule and ignores
# results.
report contains violation if {
	some rule in ast.rules
	ast.ref_to_string(rule.head.ref) == "results"

	some other in ast.rules
	ast.ref_to_string(other.head.ref) == "DatadogPolicy"

	violation := result.fail(
		rego.metadata.chain(),
		object.union(
			result.location(rule.head),
			{"description": "module defines both a DatadogPolicy rule and a results rule. Keep one: results for scoped Terraform rules, DatadogPolicy for legacy rules"},
		),
	)
}
