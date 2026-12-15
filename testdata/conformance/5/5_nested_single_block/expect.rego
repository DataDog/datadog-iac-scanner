# A single nested block is a one-element array of its object.
package conformance

import data.datadog.scoped

r := input.resources.aws_security_group["aws_security_group.x"]

pass if {
	scoped.value(r, "attrs", ["name"]) == "conformance-5-single"
	count(r.attrs.timeouts) == 1
	r.attrs.timeouts[0].create == "5m"
}
