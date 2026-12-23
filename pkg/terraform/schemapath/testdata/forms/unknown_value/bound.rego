package datadog

import data.datadog.scoped as dd

_private := {x | some x in input.resources.aws_s3_bucket_acl; dd.value(x, "attrs", ["acl"]) == "private"}

_none_private := count(_private) == 0

_falsy(x) if not x # want: unknown_value

results contains b.id if {
	some b in input.resources.aws_s3_bucket
	none := count(_private) == 0
	none # want: unknown_value
}

results contains b.id if {
	some b in input.resources.aws_s3_bucket
	some_private := count(_private) > 0
	not some_private # want: unknown_value
}

results contains b.id if {
	some b in input.resources.aws_s3_bucket
	e := _private == set()
	e # want: unknown_value
}

results contains b.id if {
	some b in input.resources.aws_s3_bucket
	has := "private" in {dd.value(x, "attrs", ["acl"]) | some x in input.resources.aws_s3_bucket_acl}
	not has # want: unknown_value
}

results contains b.id if {
	some b in input.resources.aws_s3_bucket
	_none_private # want: unknown_value
}

results contains b.id if {
	some b in input.resources.aws_s3_bucket
	_falsy(count(_private) > 0)
}
