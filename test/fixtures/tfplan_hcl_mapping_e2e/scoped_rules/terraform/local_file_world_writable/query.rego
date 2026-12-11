package datadog

import data.datadog.output as dd_output

results contains result if {
	some r in input.resources.local_file
	r.attrs.file_permission == "0777"
	result := dd_output.format(r, ["file_permission"], null)
}
