package datadog

import data.datadog.policy as dd_policy
import data.datadog.scoped as dd

results contains r.id if {
	some r in input.resources.aws_network_acl_rule
	dd_policy.open_rule(r.attrs) # want: payload_read unknown_value
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket_policy
	some stmt in r.computed.policy_doc.Statement # want: payload_read
	dd_policy.allows(stmt) # want: unknown_value
}

results contains r.id if {
	some r in input.resources.aws_network_acl_rule
	rule := {"rule_action": dd.value(r, "attrs", ["rule_action"]), "egress": dd.value(r, "attrs", ["egress"])}
	dd_policy.open_rule(rule)
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	dd_policy.public(r)
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	dd_policy.private(r) # want: unknown_value
}
