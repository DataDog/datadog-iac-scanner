# An unknown element of a list is null, so the element before it keeps its
# index. The mask marks the element as unknown.
package conformance

import data.datadog.scoped

r := input.resources.terraform_data["terraform_data.x"]

pass if {
	r.attrs.input == ["a", null]
	r._unknowns.attrs.input == [false, true]
	scoped.state(r, "attrs", ["input", 0]) == "known"
	scoped.state(r, "attrs", ["input", 1]) == "unknown"
}
