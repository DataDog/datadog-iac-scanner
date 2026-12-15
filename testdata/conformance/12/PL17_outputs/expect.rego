# An output of a plan links to what its expression reads: unknown reads the
# id of src, which the plan does not know, so src is its candidate, in both
# directions, and not certain. known is a literal no instance has as an id.
package conformance

import data.datadog.scoped

outputs := input.resources["terraform.output"]

pass if {
	scoped.links(outputs["output.unknown"], "out", "terraform_data", ["value"]) == {"linked": set(), "candidates": {"terraform_data.src"}}
	scoped.links(input.resources.terraform_data["terraform_data.src"], "in", "terraform.output", ["value"]) == {"linked": set(), "candidates": {"output.unknown"}}
	count(scoped.links(outputs["output.known"], "out", "terraform_data", ["value"]).candidates) == 0
}
