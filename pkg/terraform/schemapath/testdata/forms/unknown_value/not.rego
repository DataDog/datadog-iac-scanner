package datadog

import data.datadog.scoped as dd

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	not _versioned(r) # want: unknown_value
}

_versioned(r) if dd.value(r, "attrs", ["versioning", 0, "enabled"]) == true

# Tainted through _versioned, which it calls: it reads nothing itself.
results contains r.id if {
	some r in input.resources.aws_s3_bucket
	_unprotected(r)
}

_unprotected(r) if {
	r.id
	not _versioned(r) # want: unknown_value
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	every rule in r.attrs.lifecycle_rule { # want: payload_read unknown_value
		rule.enabled == false
	}
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	l := dd.links(r, "in", "aws_s3_bucket_policy", ["bucket"])
	names := [t | some t in l.certain]
	every t in names { # want: unknown_value
		t != r.id
	}
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	_ = [x | x := r.attrs.tags; not x.owner] # want: payload_read unknown_value
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	acl := dd.value(r, "attrs", ["acl"])
	not acl in _canned # want: unknown_value
}

_canned contains acl if {
	some b in input.resources.aws_s3_bucket_acl
	acl := dd.value(b, "attrs", ["acl"])
}

# The resources of a type in the payload may miss those of a type that is
# incomplete.
results contains r.id if {
	some r in input.resources.aws_s3_bucket
	every p in input.resources.aws_s3_bucket_policy { # want: unknown_value
		count(dd.links(p, "out", "aws_s3_bucket", ["bucket"]).certain) > 0
	}
}

# The raw attrs of a value lack its elements that are unknown.
results contains r.id if {
	some r in input.resources.aws_s3_bucket
	every k, _ in r.attrs.tags { # want: payload_read unknown_value
		dd.absent(r, "attrs", ["tags", k])
	}
}

# A comparison to false is a negation: b == false is not b.
results contains r.id if {
	some r in input.resources.aws_s3_bucket
	acl := dd.value(r, "attrs", ["acl"])
	canned := acl in _canned
	canned == false # want: unknown_value
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	listed := "owner" in r.attrs.grantees # want: payload_read
	false == listed # want: unknown_value
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	acl := dd.value(r, "attrs", ["acl"])
	count({acl} & _canned) > 0 == false # want: unknown_value
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	acl := dd.value(r, "attrs", ["acl"])
	shared := count({acl} & _canned) > 0
	shared == false # want: unknown_value
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	granted := count(r.attrs.grant) > 0 # want: payload_read
	granted = false # want: unknown_value
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	acl := dd.value(r, "attrs", ["acl"])
	canned := acl in _canned
	canned != true # want: unknown_value
	canned != false # want: unknown_value
}

# A function that is false otherwise, compared to false, negates what it asks:
# f(r) == false is true when the value f reads is unknown.
results contains r.id if {
	some r in input.resources.aws_s3_bucket
	_encrypted(r) == false # want: unknown_value
	false == _logged(r) # want: unknown_value
	encrypted := _encrypted(r)
	encrypted == false # want: unknown_value
	_encrypted(r) != true # want: unknown_value
	_any_public == false # want: unknown_value
}

_encrypted(r) if {
	dd.value(r, "attrs", ["server_side_encryption_configuration", 0, "rule", 0, "bucket_key_enabled"]) == true
} else := false

default _logged(_) := false

_logged(r) if dd.value(r, "attrs", ["logging", 0, "target_bucket"]) == "logs"

_any_public if {
	some b in input.resources.aws_s3_bucket
	dd.value(b, "attrs", ["acl"]) == "public-read"
} else := false

# An object written out with a value that may lack its unknown members.
results contains r.id if {
	some r in input.resources.aws_s3_bucket
	o := {"a": r.attrs.tags} # want: payload_read
	not o == {"a": {"env": "prod"}} # want: unknown_value
}

# The same object passed to a function that reads a field that may be left
# out, negated, or whose else gives a value when it is.
_on_any(stmt) if stmt.Resource == "*"

_kind(stmt) := "any" if {
	stmt.Resource == "*"
} else := "none"

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	stmt := object.union(
		{f: v | some f in ["Resource"]; v := dd.value(r, "computed", ["policy_doc", f])},
		dd.fields(r, "computed", ["policy_doc"], ["Effect"]),
	)
	not _on_any(stmt) # want: unknown_value
	_kind(stmt) == "none" # want: unknown_value
}

# An else whose body reads another field that may be left out stands for the
# first one.
_resource_or_sid(stmt) := "any" if {
	stmt.Resource == "*"
} else := "sid" if {
	stmt.Sid == "x"
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	stmt := {f: v | some f in ["Resource", "Sid"]; v := dd.value(r, "computed", ["policy_doc", f])}
	_resource_or_sid(stmt) == "sid" # want: unknown_value
}
