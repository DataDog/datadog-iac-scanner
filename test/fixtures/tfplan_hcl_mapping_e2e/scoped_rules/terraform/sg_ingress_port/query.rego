package datadog

import data.datadog.output as dd_output

results contains result if {
	some r in input.resources.aws_security_group
	some j, ingress in r.attrs.ingress
	"0.0.0.0/0" in ingress.cidr_blocks
	result := dd_output.format(r, ["ingress", j, "from_port"], null)
}
