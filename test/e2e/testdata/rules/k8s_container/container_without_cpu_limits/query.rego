package datadog

import rego.v1

import data.generic.k8s as k8sLib

DatadogPolicy contains result if {
	document := input.document[i]
	metadata := document.metadata

	specInfo := k8sLib.spec_info(document)
	container := specInfo.spec.containers[_]

	not container.resources.limits.cpu

	result := {
		"documentId": document.id,
		"resourceType": document.kind,
		"resourceName": metadata.name,
		"searchKey": sprintf("metadata.name={{%s}}.%s.containers.name={{%s}}", [metadata.name, specInfo.path, container.name]),
	}
}
