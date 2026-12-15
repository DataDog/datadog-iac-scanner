# A representative block stands for every block of its dynamic block, which may
# be none: what it knows holds in each, and the number of blocks, and whether a
# value in them is absent, is unknown.
package conformance

import data.datadog.scoped

r := input.resources.aws_s3_bucket_lifecycle_configuration["aws_s3_bucket_lifecycle_configuration.x"]

pass if {
	scoped.value(r, "attrs", ["rule", 0, "status"]) == "Enabled"
	scoped.value(r, "attrs", ["rule", 0, "filter", 0, "prefix"]) == "logs/"
	not scoped.value(r, "attrs", ["rule"])
	scoped.state(r, "attrs", ["rule"]) == "unknown"
	scoped.state(r, "attrs", ["rule", 0, "expiration"]) == "unknown"
	scoped.state(r, "attrs", ["bucket"]) == "known"
}
