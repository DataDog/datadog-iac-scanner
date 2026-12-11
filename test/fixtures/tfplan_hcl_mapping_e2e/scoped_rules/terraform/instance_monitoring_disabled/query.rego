package datadog

import data.datadog.output as dd_output

results contains result if {
	some r in input.resources.aws_instance
	r.attrs.monitoring == false
	result := dd_output.format(r, ["monitoring"], null)
}
