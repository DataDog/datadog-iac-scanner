# Each element of a splat or a for expression is certain to its instance, and
# so is an attribute of an object. A template is a candidate only: it holds
# the id, but does not equal it. A copy of an attribute is certain to its
# instance, though the attribute does not identify it: the reference reads
# the value of that instance.
package conformance

import data.datadog.scoped

d := input.resources.terraform_data

pass if {
	every name in ["splat", "for"] {
		scoped.links(d[sprintf("terraform_data.%s", [name])], "out", "terraform_data", ["input"]).linked == {"terraform_data.t[0]", "terraform_data.t[1]"}
	}
	scoped.links(d["terraform_data.object"], "out", "terraform_data", ["input"]).linked == {"terraform_data.t[0]"}
	scoped.links(d["terraform_data.template"], "out", "terraform_data", ["input"]) == {"linked": set(), "candidates": {"terraform_data.t[1]"}}
	scoped.links(d["terraform_data.copy"], "out", "terraform_data", ["input"]) == {"linked": {"terraform_data.t[0]"}, "candidates": {"terraform_data.t[0]"}}
	scoped.links(d["terraform_data.t[0]"], "in", "terraform_data", ["input"]).linked == {"terraform_data.splat", "terraform_data.for", "terraform_data.object", "terraform_data.copy"}
}
