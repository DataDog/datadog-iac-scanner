package datadog

import data.datadog.output as dd_output
import data.datadog.scoped as dd

results contains result if {
	some a in input.resources.aws_s3_bucket_acl
	dd.absent(a, "attrs", ["acl"])
	result := dd_output.format(a, ["acl"], dd_output.set("private"))
}
