package datadog

import rego.v1

DatadogPolicy contains result if {
	resource := input.document[i].resource.local_file[name]
	resource.file_permission == "0777"

	result := {
		"documentId": input.document[i].id,
		"resourceType": "local_file",
		"resourceName": name,
		"searchKey": sprintf("local_file[%s].file_permission", [name]),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "file_permission is not world writable",
		"keyActualValue": "file_permission is 0777",
	}
}
