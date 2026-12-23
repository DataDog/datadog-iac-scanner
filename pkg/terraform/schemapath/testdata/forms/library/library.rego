package datadog.policy

import data.datadog.scoped as dd

# Sound over a certain value, not over raw attrs a rule passes: the library
# is checked at each call, with what the rule passes.
open_rule(rule) if {
	lower(rule.rule_action) == "allow"
	not rule.egress == true
}

allows(stmt) if not stmt.Effect == "Deny"

public(r) if not dd.value(r, "attrs", ["acl"]) in {"private"}

private(r) if not public(r)

# A read of a parameter is checked at each call, with what the caller passes.
owned(r) if dd.value(r, "attrs", ["acll"]) == "x"

owned_via(r) if _acl(r) == "x"

_acl(r) := dd.value(r, "attrs", ["acll"])

valid(r) if dd.value(r, "attrs", ["acl"]) == "x"

# A constant object indexed by type is read for the type its key names.
paths := {"aws_s3_bucket": ["acll"]}

names := {"aws_s3_bucket": ["acll", "acl"], "aws_instance": ["private_ip"]}

# A read that needs no caller is checked in the library alone.
bad contains r.id if {
	some r in input.resources.aws_s3_bucket
	dd.value(r, "attrs", ["acll"]) # want: schema_path
}
