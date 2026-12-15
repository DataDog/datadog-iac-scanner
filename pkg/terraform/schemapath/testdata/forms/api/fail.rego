package datadog

import data.datadog.output as dd_output
import data.datadog.scoped as dd

# The library's own answers, whose "unknown" a comparison reads as known, are
# not functions a rule calls: it asks the predicates, undefined unless they
# know.
results contains result if {
	some b in input.resources.aws_s3_bucket
	dd.state(b, "attrs", ["acl"]) != "known" # want: payload_read unknown_value
	result := dd_output.format(b, ["acl"], null)
}

results contains result if {
	some b in input.resources.aws_s3_bucket
	dd.incomplete("aws_s3_bucket") # want: payload_read
	result := dd_output.format(b, ["acl"], null)
}

results contains result if {
	some b in input.resources.aws_s3_bucket
	dd.links(b, "in", "aws_s3_bucket_policy", ["bucket"]).state == "unknown" # want: link_candidates
	result := dd_output.format(b, ["acl"], null)
}

# The predicates are certain: their negation and their comparison to false
# are sound.
results contains result if {
	some b in input.resources.aws_s3_bucket
	not dd.absent(b, "attrs", ["acl"]) # want: unknown_value
	dd.starts_with(b, "attrs", ["bucket"], "logs-") == false
	count(dd.links(b, "in", "aws_s3_bucket_policy", ["bucket"]).candidates) == 0
	stmt := dd.fields(b, "attrs", ["versioning", 0], ["enabled", "mfa_delete"])
	not stmt.enabled == true
	result := dd_output.format(b, ["acl"], null)
}
