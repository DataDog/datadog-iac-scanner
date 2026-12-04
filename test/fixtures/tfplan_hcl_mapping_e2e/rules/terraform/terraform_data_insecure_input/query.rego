package datadog

import rego.v1

# The search key uses a dot-separated spelling, not the usual type[name] one: the plan finding
# must still map to HCL from the line the plan line detector finds.
DatadogPolicy contains result if {
	resource := input.document[i].resource.terraform_data[name]
	startswith(resource.input, "insecure")

	result := {
		"documentId": input.document[i].id,
		"resourceType": "terraform_data",
		"resourceName": name,
		"searchKey": sprintf("terraform_data.%s.input", [name]),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "input is secure",
		"keyActualValue": "input is insecure",
	}
}
