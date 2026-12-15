package conformance

import data.datadog.scoped

policy := input.resources.aws_s3_bucket_policy["aws_s3_bucket_policy.p"]

# The statements of the document are unknown, not a known list without the
# Deny.
pass if {
	scoped.state(policy, "computed", ["policy_doc", "Statement"]) == "unknown"
	not scoped.value(policy, "computed", ["policy_doc", "Statement"])
}
