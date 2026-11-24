package datadog

import rego.v1

DatadogPolicy contains result if {
	document := input.document[i]
	document.kind == "Deployment"
	sa := document.spec.template.spec.serviceAccountName
	other := input.document[j]
	i != j
	other.kind == "Deployment"
	other.spec.template.spec.serviceAccountName == sa
	result := {
		"documentId": document.id,
		"resourceType": "ServiceAccount",
		"resourceName": sa,
		"searchKey": sprintf("metadata.name={{%s}}.spec.template.spec.serviceAccountName", [document.metadata.name]),
	}
}
