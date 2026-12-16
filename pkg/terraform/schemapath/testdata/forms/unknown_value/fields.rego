package datadog

import data.datadog.output as dd_output
import data.datadog.scoped as dd

# An object of constant fields, each the value of a resource or left out when
# it is unknown: a field read is undefined then, but not under not … == nor
# for object.get.
_parts(b) := {f: v |
	some f in ["acl", "bucket"]
	v := dd.value(b, "attrs", [f])
}

results contains result if {
	some b in input.resources.aws_s3_bucket
	parts := _parts(b)
	parts.acl == "public-read"
	parts.bucket != "logs"
	object.get(parts, "acl", "private") == "public-read" # want: unknown_value
	result := dd_output.format(b, ["acl"], null)
}

results contains result if {
	some b in input.resources.aws_s3_bucket
	not _parts(b).acl == "private" # want: unknown_value
	result := dd_output.format(b, ["acl"], null)
}

# fields of names that are not ground is a read the schema paths cannot follow.
results contains result if {
	some b in input.resources.aws_s3_bucket
	names := [n | some n, _ in b.attrs.tags]
	not dd.fields(b, "attrs", ["tags"], names).env == "prod" # want: schema_path
	result := dd_output.format(b, ["tags"], null)
}

# A function over a certain value is certain, however often it is called.
_acl(r) := dd.value(r, "attrs", ["acl"])

_same(x) := x

_public(x) if {
	_same(x) == "public-read"
	_same(x) != "private"
}

results contains result if {
	some b in input.resources.aws_s3_bucket
	acl := _acl(b)
	not _public(acl)
	result := dd_output.format(b, ["acl"], null)
}

# A field of a constant value, left out when what its body reads is unknown.
results contains result if {
	some b in input.resources.aws_s3_bucket
	private := {f: true | some f in ["acl", "bucket"]; dd.value(b, "attrs", [f]) == "private"}
	not private.acl # want: unknown_value
	object.get(private, "acl", false) == false # want: unknown_value
	result := dd_output.format(b, ["acl"], null)
}

# known_but leaves out an unknown member at a key it ignores: a read of that
# key, or a form over the whole value, concludes from what it lacks.
results contains result if {
	some b in input.resources.aws_s3_bucket
	tags := dd.known_but(b, "attrs", ["tags"], {"env"})
	object.get(tags, "env", null) == null # want: unknown_value
	not tags.env # want: unknown_value
	count(tags) == 0 # want: unknown_value
	tags == {} # want: unknown_value
	result := dd_output.format(b, ["tags"], null)
}

# An object reached by iterating the value of known_but lacks the unknown
# members at the keys it ignores too.
results contains result if {
	some b in input.resources.aws_s3_bucket
	tags := dd.known_but(b, "attrs", ["tags"], {"env"})
	some _, sub in tags
	object.get(sub, "env", null) == null # want: unknown_value
	count(sub) == 0 # want: unknown_value
	result := dd_output.format(b, ["tags"], null)
}
