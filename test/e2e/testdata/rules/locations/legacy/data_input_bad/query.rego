package datadog

DatadogPolicy contains result if {
	some doc in input.document
	some name, r in doc.resource.terraform_data
	some k, val in r.input
	val == "bad"
	result := {
		"documentId": doc.id,
		"resourceType": "terraform_data",
		"resourceName": name,
		"searchKey": sprintf("terraform_data[%s].input.%s", [name, k]),
	}
}
