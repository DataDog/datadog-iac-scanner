package datadog

import data.datadog.output as dd_output
import data.datadog.scoped as dd

results contains result if {
	some b in input.resources.aws_s3_bucket
	some i, _ in b.attrs.replication_configuration[0].rules
	dd.value(b, "attrs", ["replication_configuration", 0, "rules", i, "destination", 0, "storage_class"]) == "REDUCED_REDUNDANCY"
	result := dd_output.format(b, ["replication_configuration", 0, "rules", i, "destination", 0, "storage_class"], dd_output.set("STANDARD"))
}
