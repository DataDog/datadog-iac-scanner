package datadog

import data.datadog.scoped as dd

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	some p in input.resources.aws_s3_bucket_policy
	not p.id in dd.links(r, "in", "aws_s3_bucket_policy", ["bucket"]).possible
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	every grant in dd.value(r, "attrs", ["grant"]) {
		grant.permission == "FULL_CONTROL"
	}
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	l := dd.links(r, "in", "aws_s3_bucket_policy", ["bucket"])
	every p in l.possible {
		p != r.id
	}
}

results contains r.id if {
	some r in input.resources.aws_iam_policy
	every action in {"iam:PassRole", "ec2:RunInstances"} {
		action in dd.value(r, "computed", ["policy_doc", "actions"])
	}
}

# Called by no rule that reads resources.
_internal_name(name) if not startswith(name, "aws_")

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	some p in input.resources.aws_s3_bucket_policy
	cands := dd.links(r, "in", "aws_s3_bucket_policy", ["bucket"]).possible
	not p.id in cands
}

# A known value outside a constant set.
results contains r.id if {
	some r in input.resources.aws_s3_bucket
	acl := dd.value(r, "attrs", ["acl"])
	not acl in {"private", "log-delivery-write"}
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	acl := dd.value(r, "attrs", ["acl"])
	not acl in _private_acls
}

_private_acls := {"private", "log-delivery-write"}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	acl := dd.value(r, "attrs", ["acl"])
	not acl in _canned_acls
}

_canned_acls contains "private"

_canned_acls contains "public-read"

# every over an undefined domain is false, and count of one is undefined: both
# fail when the links are open.
results contains r.id if {
	some r in input.resources.aws_instance
	every c in dd.links(r, "out", "aws_subnet", ["subnet_id"]).possible {
		c != r.id
	}
}

results contains r.id if {
	some r in input.resources.aws_instance
	count(dd.links(r, "out", "aws_subnet", ["subnet_id"]).possible) == 0
}

# The instances of a type the unit has all of are complete: a domain of every
# and some, and the set of not x in S. Each is a resource, whose id is known.
results contains r.id if {
	some r in input.resources.aws_s3_bucket
	every p in dd.instances("aws_s3_bucket_policy") {
		count(dd.links(p, "out", "aws_s3_bucket", ["bucket"]).certain) > 0
	}
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	policies := dd.instances("aws_s3_bucket_policy")
	every p in policies {
		count(dd.links(p, "out", "aws_s3_bucket", ["bucket"]).certain) > 0
	}
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	some p in dd.instances("aws_s3_bucket_policy")
	not p.id in {r.id}
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	policy := dd.value(r, "attrs", ["policy"])
	not policy in dd.instances("aws_s3_bucket_policy")
}

# The keys of a value are complete, whatever the values under them.
results contains r.id if {
	some r in input.resources.aws_s3_bucket
	not "owner" in dd.keys(r, "attrs", ["tags"])
}

# every over the keys of a value, which are defined only when all of them are
# known, by a call or by a variable bound once to one.
results contains r.id if {
	some r in input.resources.aws_iam_policy
	every i in dd.keys(r, "computed", ["policy_doc", "Statement"]) {
		dd.value(r, "computed", ["policy_doc", "Statement", i, "Effect"]) == "Allow"
	}
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	tags := dd.keys(r, "attrs", ["tags"])
	every k in tags {
		dd.absent(r, "attrs", ["tags", k])
	}
}

# A comparison to false over a membership or a count that misses no member,
# as not v in S over a complete S, or over a known scalar, which is undefined
# when it is unknown.
results contains r.id if {
	some r in input.resources.aws_s3_bucket
	grantees := dd.value(r, "attrs", ["grantees"])
	listed := "owner" in grantees
	listed == false
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	acl := dd.value(r, "attrs", ["acl"])
	private := acl in _private_acls
	false == private
	count(dd.keys(r, "attrs", ["tags"]) & {"owner"}) > 0 == false
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	granted := count(dd.value(r, "attrs", ["grant"])) > 0
	granted == false
	contains(dd.value(r, "attrs", ["bucket"]), "$") == false
	contains(r.attrs.bucket, "$") == false # want: payload_read
	r.attrs.force_destroy == false # want: payload_read
	dd.value(r, "attrs", ["acl"]) == "private" == false
	on := upper(dd.value(r, "attrs", ["object_lock_enabled"])) == "ON"
	on == false
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	some p in input.resources.aws_s3_bucket_policy
	linked := p.id in dd.links(r, "in", "aws_s3_bucket_policy", ["bucket"]).possible
	linked == false
	acl := dd.value(r, "attrs", ["acl"])
	canned := acl in _canned_acls
	canned == true
}

# A function that is false otherwise and reads no resource, called with a term
# that reads none: the id and type of a resource are known.
results contains r.id if {
	some r in input.resources.aws_s3_bucket
	_aws(r.type) == false
	dd.value(r, "attrs", ["acl"]) == "private"
}

_aws(t) if {
	startswith(t, "aws_")
} else := false

# The key and the element of a complete domain are known, and so is a builtin
# over known arguments.
results contains r.id if {
	some r in input.resources.aws_s3_bucket
	req := "Team"
	every k in dd.keys(r, "attrs", ["tags"]) {
		lower(k) == lower(req) == false
	}
	every k in dd.keys(r, "attrs", ["tags"]) {
		not lower(k) in {"team"}
	}
	some name, _ in dd.value(r, "attrs", ["tags"])
	lk := lower(name)
	not lk in {"owner"}
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	cap := dd.value(r, "attrs", ["acl"])
	not upper(cap) in {"ALL", "NET_RAW"}
	b := upper(cap) in _private_acls
	b == false
}

# Tainted through results, which calls it with a value: it reads nothing itself.
results contains r.id if {
	some r in input.resources.aws_s3_bucket
	_public(dd.value(r, "attrs", ["acl"]))
}

_public(acl) if not acl in {"private"}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	not dd.value(r, "attrs", ["acl"]) in {"private"}
}

# Tainted through _iam_actions, which the value of its head calls, and called
# only by the value of the head of _iam_open_count.
results contains r.id if {
	some r in input.resources.aws_iam_policy
	_iam_open_count(r) > 0
}

_iam_open_count(r) := count(_iam_open(r))

_iam_open(r) := {a |
	some a in _iam_actions(r)
	not a in _iam_allowed
}

_iam_actions(r) := dd.value(r, "computed", ["policy_doc", "actions"])

_iam_allowed := {"s3:GetObject"}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	_named(r, "logs")
}

_named(r, name) if dd.value(r, "attrs", ["bucket"]) == name == false

# The key of raw attrs, and a builtin over raw attrs, are not known.
results contains r.id if {
	some r in input.resources.aws_s3_bucket
	some k, _ in r.attrs.tags # want: payload_read
	not lower(k) in {"team"}
	lower(k) == "team" == false
	cap := r.attrs.acl # want: payload_read
	not upper(cap) in {"ALL", "NET_RAW"}
	not upper(dd.value(r, "attrs", ["acl"])) in {"ALL"}
	b := upper(cap) in {"PRIVATE"}
	b == false
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	r.attrs.acl == "private" == false # want: payload_read unknown_value
}

# An object whose fields may be left out, passed to a function that does not
# read them, or whose every else reads them too.
_stmt(r) := object.union(
	{f: v | some f in ["Resource"]; v := dd.value(r, "computed", ["policy_doc", f])},
	dd.fields(r, "computed", ["policy_doc"], ["Effect"]),
)

_denies(stmt) if stmt.Effect == "Deny"

_resource_kind(stmt) := "any" if {
	stmt.Resource == "*"
} else := "list" if {
	is_array(stmt.Resource)
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	stmt := _stmt(r)
	not _denies(stmt)
	_resource_kind(stmt) == "any"
}
