package datadog

import data.datadog.output as dd_output
import data.datadog.scoped as dd

results contains result if {
	some document in input.resources["data.aws_iam_policy_document"]
	some i, statement in document.attrs.statement
	"*" in statement.actions
	result := dd_output.format(document, ["statement", i, "actions"], dd_output.set(["s3:GetObject"]))
}
