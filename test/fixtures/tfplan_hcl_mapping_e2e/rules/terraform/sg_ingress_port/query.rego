package datadog

import rego.v1

DatadogPolicy contains result if {
	resource := input.document[i].resource.aws_security_group[name]
	some j, ingress in resource.ingress
	"0.0.0.0/0" in ingress.cidr_blocks

	result := {
		"documentId": input.document[i].id,
		"resourceType": "aws_security_group",
		"resourceName": name,
		"searchKey": sprintf("aws_security_group[%s].ingress.from_port={{%v}}", [name, ingress.from_port]),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "closed",
		"keyActualValue": "open",
	}
}
