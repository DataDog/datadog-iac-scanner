package datadog

import rego.v1

# An ingress block of a security group open to every address, on the documents
# of the legacy contract.
DatadogPolicy contains result if {
	group := input.document[i].resource.aws_security_group[name]
	some ingress in ingresses(group.ingress)
	"0.0.0.0/0" in ingress.cidr_blocks

	result := {
		"documentId": input.document[i].id,
		"resourceType": "aws_security_group",
		"resourceName": name,
		"searchKey": sprintf("aws_security_group[%s].ingress", [name]),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "ingress is not open to 0.0.0.0/0",
		"keyActualValue": "ingress is open to 0.0.0.0/0",
	}
}

ingresses(x) := x if is_array(x)

ingresses(x) := [x] if is_object(x)
