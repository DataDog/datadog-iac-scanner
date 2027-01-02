package datadog

import data.datadog.scoped as dd

results := {b.id | some b in input.resources.aws_s3_bucket; not dd.absent(b, "attrs", ["acl"]) == true} # want: unknown_value
