package datadog

import data.datadog.output as dd_output
import data.datadog.scoped as dd

results contains result if {
	some volume in input.resources.aws_ebs_volume
	dd.value(volume, "attrs", ["encrypted"]) == false
	result := dd_output.format(volume, ["encrypted"], dd_output.set(true))
}
