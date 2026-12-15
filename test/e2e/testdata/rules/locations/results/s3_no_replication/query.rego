package datadog

import data.datadog.output as dd_output
import data.datadog.scoped as dd

results contains result if {
	some b in input.resources.aws_s3_bucket
	dd.absent(b, "attrs", ["replication_configuration"])
	result := dd_output.format(b, ["replication_configuration"], null)
}
