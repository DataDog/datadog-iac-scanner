# A conditional on a known condition takes the branch it chooses: x is
# certain to a, and b, the branch it does not take, is not a candidate. A
# condition on an id the plan does not know may go either way at apply, so
# both branches of y are candidates and neither is certain, though the second
# evaluation of the tracer picks one.
package conformance

import data.datadog.scoped

pass if {
	scoped.links(input.resources.terraform_data["terraform_data.x"], "out", "terraform_data", ["input"]) == {"linked": {"terraform_data.a"}, "candidates": {"terraform_data.a"}}
	scoped.links(input.resources.terraform_data["terraform_data.y"], "out", "terraform_data", ["input"]) == {"linked": set(), "candidates": {"terraform_data.a", "terraform_data.b"}}
}
