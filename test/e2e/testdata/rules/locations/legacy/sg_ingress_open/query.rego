package datadog

DatadogPolicy contains result if {
	some doc in input.document
	some name, r in doc.resource.aws_security_group
	is_array(r.ingress)
	some i, ing in r.ingress
	"0.0.0.0/0" in ing.cidr_blocks
	result := {
		"documentId": doc.id,
		"resourceType": "aws_security_group",
		"resourceName": name,
		"searchKey": sprintf("aws_security_group[%s].ingress[%d].cidr_blocks", [name, i]),
	}
}

DatadogPolicy contains result if {
	some doc in input.document
	some name, r in doc.resource.aws_security_group
	is_object(r.ingress)
	"0.0.0.0/0" in r.ingress.cidr_blocks
	result := {
		"documentId": doc.id,
		"resourceType": "aws_security_group",
		"resourceName": name,
		"searchKey": sprintf("aws_security_group[%s].ingress.cidr_blocks", [name]),
	}
}
