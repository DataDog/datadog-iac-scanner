package datadog

import data.datadog.output as dd_output
import data.datadog.scoped as dd

results contains result if {
	some r in input.resources.aws_instance
	dd.attr_or_default(r, ["monitoring"], false) != true
	result := dd_output.format(r, [], null)
}
