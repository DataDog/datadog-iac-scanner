package datadog

import data.datadog.output as dd_output
import data.datadog.scoped as dd

results contains result if {
	some v in input.resources.aws_ebs_volume
	dd.value(v, "attrs", ["encrypted"]) == false
	result := dd_output.format(v, ["encrypted"], dd_output.set(true))
}
