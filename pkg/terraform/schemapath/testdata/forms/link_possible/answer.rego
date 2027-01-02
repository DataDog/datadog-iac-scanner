package datadog

import data.datadog.output as dd_output
import data.datadog.scoped as dd

# The possible links read other than by a literal step, which object.get answers
# with its default, and walk and a key in a variable iterate.
results contains result if {
	some b in input.resources.aws_s3_bucket
	ls := dd.links(b, "out", "aws_kms_key", ["acl"])
	some x in object.get(ls, "possible", []) # want: unknown_value
	x == "y"
	result := dd_output.format(b, ["acl"], null)
}

results contains result if {
	some b in input.resources.aws_s3_bucket
	ls := dd.links(b, "out", "aws_kms_key", ["acl"])
	k := "possible"
	some x in ls[k] # want: link_possible
	x == "y"
	result := dd_output.format(b, ["acl"], null)
}

results contains result if {
	some b in input.resources.aws_s3_bucket
	ls := dd.links(b, "out", "aws_kms_key", ["acl"])
	walk(ls, [["possible", _], x]) # want: link_possible
	x == "y"
	result := dd_output.format(b, ["acl"], null)
}

results contains result if {
	some b in input.resources.aws_s3_bucket
	some x in object.get(dd.links(b, "out", "aws_kms_key", ["acl"]), "possible", []) # want: unknown_value
	x == "y"
	result := dd_output.format(b, ["acl"], null)
}

# Its fields by a literal step, bound or passed to a function of the module.
results contains result if {
	some b in input.resources.aws_s3_bucket
	some p in input.resources.aws_kms_key
	ls := dd.links(b, "out", "aws_kms_key", ["kms_key_id"]) # want: schema_path
	not p.id in ls.possible
	_open(dd.links(b, "out", "aws_kms_key", ["kms_key_id"])) # want: schema_path
	_open(ls)
	result := dd_output.format(b, ["kms_key_id"], null)
}

_open(l) if count(l.possible) == 0
