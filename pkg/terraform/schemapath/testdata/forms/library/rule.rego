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

results contains b.id if {
	some b in input.resources.aws_s3_bucket
	dd_policy.owned(b) # want: schema_path
	dd_policy.owned_via(b) # want: schema_path
	dd_policy.valid(b)
}

results contains r.id if {
	some resources in input.resources
	some r in resources
	dd.value(r, "attrs", dd_policy.paths[r.type]) # want: schema_path
}

results contains r.id if {
	some t in {"aws_s3_bucket", "aws_instance"}
	some r in input.resources[t]
	some name in dd_policy.names[r.type]
	dd.value(r, "attrs", [name]) # want: schema_path
}
