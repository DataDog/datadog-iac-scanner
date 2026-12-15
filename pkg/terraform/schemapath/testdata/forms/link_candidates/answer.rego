package datadog

import data.datadog.output as dd_output
import data.datadog.scoped as dd

# The candidates read other than by a literal step, which object.get answers
# with its default, and walk and a key in a variable iterate.
results contains result if {
	some b in input.resources.aws_s3_bucket
	ls := dd.links(b, "out", "aws_kms_key", ["acl"])
	some x in object.get(ls, "candidates", []) # want: unknown_value
	x == "y"
	result := dd_output.format(b, ["acl"], null)
}

results contains result if {
	some b in input.resources.aws_s3_bucket
	ls := dd.links(b, "out", "aws_kms_key", ["acl"])
	k := "candidates"
	some x in ls[k] # want: link_candidates
	x == "y"
	result := dd_output.format(b, ["acl"], null)
}

results contains result if {
	some b in input.resources.aws_s3_bucket
	ls := dd.links(b, "out", "aws_kms_key", ["acl"])
	walk(ls, [["candidates", _], x]) # want: link_candidates
	x == "y"
	result := dd_output.format(b, ["acl"], null)
}

results contains result if {
	some b in input.resources.aws_s3_bucket
	some x in object.get(dd.links(b, "out", "aws_kms_key", ["acl"]), "candidates", []) # want: unknown_value
	x == "y"
	result := dd_output.format(b, ["acl"], null)
}

# Its fields by a literal step, bound or passed to a function of the module.
results contains result if {
	some b in input.resources.aws_s3_bucket
	some p in input.resources.aws_kms_key
	ls := dd.links(b, "out", "aws_kms_key", ["kms_key_id"])
	not p.id in ls.candidates
	_open(dd.links(b, "out", "aws_kms_key", ["kms_key_id"]))
	_open(ls)
	result := dd_output.format(b, ["kms_key_id"], null)
}

_open(l) if count(l.candidates) == 0
