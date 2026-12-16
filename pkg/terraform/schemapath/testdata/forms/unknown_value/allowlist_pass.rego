package datadog

import data.datadog.output as dd_output
import data.datadog.scoped as dd

# The controls of the review: a value compared, and an Optional attribute read
# by value(…), which the facts gate checks.
results contains result if {
	some b in input.resources.aws_s3_bucket
	dd.value(b, "attrs", ["acl"]) == "public-read"
	result := dd_output.format(b, ["acl"], null)
}

results contains result if {
	some acl in input.resources.aws_s3_bucket_acl
	dd.value(acl, "attrs", ["expected_bucket_owner"]) == "x"
	result := dd_output.format(acl, [], null)
}
