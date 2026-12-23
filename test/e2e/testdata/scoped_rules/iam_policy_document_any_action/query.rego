package datadog

import data.datadog.output as dd_output
import data.datadog.scoped as dd

results contains result if {
	some document in input.resources["data.aws_iam_policy_document"]
	some i in dd.some_keys(document, "attrs", ["statement"])
	some j in dd.some_keys(document, "attrs", ["statement", i, "actions"])
	dd.value(document, "attrs", ["statement", i, "actions", j]) == "*"
	result := dd_output.format(document, ["statement", i, "actions"], dd_output.set(["s3:GetObject"]))
}
