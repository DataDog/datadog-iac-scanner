package datadog

import data.datadog.output as dd_output
import data.datadog.scoped as dd

results contains result if {
	some sg in input.resources.aws_security_group
	some i in dd.some_keys(sg, "attrs", ["ingress"])
	some j in dd.some_keys(sg, "attrs", ["ingress", i, "cidr_blocks"])
	dd.value(sg, "attrs", ["ingress", i, "cidr_blocks", j]) == "0.0.0.0/0"
	result := dd_output.format(sg, ["ingress", i, "cidr_blocks"], dd_output.set(["10.0.0.0/8"]))
}
