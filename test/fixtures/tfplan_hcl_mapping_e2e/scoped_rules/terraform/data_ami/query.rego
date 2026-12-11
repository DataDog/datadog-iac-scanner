package datadog

import data.datadog.output as dd_output

results contains result if {
	some d in input.resources["data.aws_ami"]
	d.attrs.most_recent == true
	result := dd_output.format(d, ["most_recent"], null)
}
