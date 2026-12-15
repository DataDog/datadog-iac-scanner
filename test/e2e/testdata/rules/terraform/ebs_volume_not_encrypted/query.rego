package datadog

import rego.v1

import data.generic.common as common_lib

# A volume whose encrypted argument is not true, on the documents of the legacy
# contract, beside the seed results rule that reads the same type.
DatadogPolicy contains result if {
	volume := input.document[i].resource.aws_ebs_volume[name]
	not volume.encrypted == true

	result := {
		"documentId": input.document[i].id,
		"resourceType": "aws_ebs_volume",
		"resourceName": name,
		"searchKey": sprintf("aws_ebs_volume[%s]", [name]),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "encrypted is true",
		"keyActualValue": "encrypted is not true",
		"searchLine": common_lib.build_search_line(["resource", "aws_ebs_volume", name], []),
	}
}
