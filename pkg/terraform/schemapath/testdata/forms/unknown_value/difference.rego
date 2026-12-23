package datadog

import data.datadog.scoped as dd

# A set difference A - B is a negation of B: it holds what B lacks, and B
# lacks what is unknown when it is read from resources.
results contains r.id if {
	some r in input.resources.aws_s3_bucket
	count({true} - {true | _versioned(r)}) > 0 # want: unknown_value
}

_versioned(r) if dd.value(r, "attrs", ["versioning", 0, "enabled"]) == true

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	count({r.id} - _with_policy) > 0 # want: unknown_value
}

_with_policy contains id if {
	some p in input.resources.aws_s3_bucket_policy
	id := dd.value(p, "attrs", ["bucket"])
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	some _ in ({r.id} - _with_policy) # want: unknown_value
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	r.id in ({r.id} - _with_policy) # want: unknown_value
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	grants := {g.permission | some g in dd.value(r, "attrs", ["grant"])} # want: schema_path
	count({"READ"} - grants) > 0 # want: unknown_value
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	count(_required - {k | some k in object.keys(r.attrs.tags)}) > 0 # want: payload_read unknown_value
}

_required := {"owner", "team"}

# Through a function, which receives a set it cannot see the source of.
results contains r.id if {
	some r in input.resources.aws_s3_bucket
	_lacks({k | some k, _ in dd.value(r, "attrs", ["tags"])})
}

_lacks(keys) if count(_required - keys) > 0 # want: unknown_value

# Tainted through _with_policy, which it names: it reads nothing itself.
_without_policy contains id if {
	some id in _bucket_ids
	not id in _with_policy # want: unknown_value
}

_bucket_ids contains r.id if some r in input.resources.aws_s3_bucket

results contains id if some id in _without_policy

# Tainted through the calls of their heads: _iam_uncovered and _iam_covered
# read resources only by a call in the value of their heads, and the rules
# that call them do so in their heads too.
results contains r.id if {
	some r in input.resources.aws_iam_policy
	_iam_denied(r) # want: payload_read
}

_iam_denied(r) := count(_iam_uncovered(r)) > 0

_iam_uncovered(r) := _iam_actions(r) - _iam_covered(r) # want: unknown_value

_iam_actions(r) := {a | some a in _iam_statements(r)}

_iam_covered(r) := {a | some a in _iam_grants(r)}

_iam_statements(r) := dd.value(r, "computed", ["policy_doc", "actions"])

_iam_grants(r) := {g.action | some g in input.resources.aws_iam_role_policy; g.attrs.policy == r.id}

# Tainted through _reviewed, which its head names: a rule that names one whose
# head names a rule that reads resources.
results contains id if some id in _unreviewed_ids

_unreviewed_ids := _bucket_ids - _reviewed # want: unknown_value

_reviewed := {id | some id in _with_policy}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	grants := dd.value(r, "attrs", ["grantees"]) # want: schema_path
	count({"owner"} - grants) > 0
}
