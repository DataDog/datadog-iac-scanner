package datadog

import data.datadog.output as dd_output
import data.datadog.scoped as dd

results contains result if {
	some d in input.resources.terraform_data
	some k in dd.keys(d, "attrs", ["input"])
	dd.value(d, "attrs", ["input", k]) == "bad"
	result := dd_output.format(d, ["input", k], null)
}
