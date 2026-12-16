package datadog

import data.datadog.output as dd_output
import data.datadog.scoped as dd

results contains result if {
	some acl in input.resources.aws_s3_bucket_acl
	dd.value(acl, "attrs", ["acl"]) == "public-read"
	result := dd_output.format(acl, ["acl"], dd_output.set("private"))
}
