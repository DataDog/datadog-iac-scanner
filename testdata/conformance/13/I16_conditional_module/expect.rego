# An instance of a module call with an unknown count stands for instances
# that may not exist: it refers to the root instance in each of them, but the
# root instance is not certain to be referred to.
package conformance

import data.datadog.scoped

d := input.resources.terraform_data

pass if {
	scoped.links(d["module.m[*].terraform_data.t"], "out", "terraform_data", ["input"]).linked == {"terraform_data.root"}
	scoped.links(d["terraform_data.root"], "in", "terraform_data", ["input"]) == {"linked": set(), "candidates": {"module.m[*].terraform_data.t"}}
}
