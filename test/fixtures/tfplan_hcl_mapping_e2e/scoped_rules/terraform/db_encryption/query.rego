package datadog

import data.datadog.output as dd_output
import data.datadog.scoped as dd

results contains result if {
	some r in input.resources.aws_db_instance
	dd.attr_or_default(r, ["storage_encrypted"], false) != true
	result := dd_output.format(r, ["storage_encrypted"], null)
}
