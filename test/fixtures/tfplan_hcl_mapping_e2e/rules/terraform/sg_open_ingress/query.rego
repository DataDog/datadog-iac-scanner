package datadog

import rego.v1

DatadogPolicy contains result if {
	resource := input.document[i].resource.aws_security_group[name]
	some ingress in resource.ingress
	"0.0.0.0/0" in ingress.cidr_blocks

	result := {
		"documentId": input.document[i].id,
		"resourceType": "aws_security_group",
		"resourceName": name,
		"searchKey": sprintf("aws_security_group[%s].ingress", [name]),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "ingress is not open to the internet",
		"keyActualValue": "ingress is open to the internet",
	}
}
