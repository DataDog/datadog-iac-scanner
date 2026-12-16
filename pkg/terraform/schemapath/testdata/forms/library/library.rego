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
