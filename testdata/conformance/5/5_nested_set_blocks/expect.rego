# A set of blocks is an array with one element per block. A set has no order,
# so each block is looked up by its content.
package conformance

import data.datadog.scoped

r := input.resources.aws_s3_bucket["aws_s3_bucket.x"]

pass if {
	scoped.value(r, "attrs", ["bucket"]) == "conformance-5-set"
	count(r.attrs.grant) == 2
	some g in r.attrs.grant
	g.permissions == ["READ"]
	some h in r.attrs.grant
	h.permissions == ["WRITE"]
}
