package datadog

import data.datadog.output as dd_output
import data.datadog.scoped as dd

results contains result if {
	some r in input.resources.terraform_data
	dd.starts_with(r, ["input"], "insecure")
	result := dd_output.format(r, ["input"], null)
}
