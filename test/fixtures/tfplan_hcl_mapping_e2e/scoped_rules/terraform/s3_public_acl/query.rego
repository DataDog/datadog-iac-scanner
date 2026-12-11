package datadog

import data.datadog.output as dd_output

results contains result if {
	some r in input.resources.aws_s3_bucket
	r.attrs.acl == "public-read"
	result := dd_output.format(r, ["acl"], null)
}
