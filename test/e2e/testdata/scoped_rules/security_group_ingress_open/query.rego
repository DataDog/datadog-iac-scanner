package datadog

import data.datadog.output as dd_output
import data.datadog.scoped as dd

results contains result if {
	some sg in input.resources.aws_security_group
	some i, rule in sg.attrs.ingress
	"0.0.0.0/0" in rule.cidr_blocks
	result := dd_output.format(sg, ["ingress", i, "cidr_blocks"], dd_output.set(["10.0.0.0/8"]))
}
