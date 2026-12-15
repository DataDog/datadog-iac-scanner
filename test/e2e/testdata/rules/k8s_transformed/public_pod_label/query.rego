package datadog

import rego.v1

DatadogPolicy contains result if {
	document := input.document[i]
	document.kind == "Deployment"
	document.spec.template.metadata.labels.exposure == "public"

	result := {
		"documentId": document.id,
		"resourceType": document.kind,
		"resourceName": document.metadata.name,
		"searchKey": sprintf("metadata.name={{%s}}.spec.template.metadata.labels.exposure", [document.metadata.name]),
	}
}
