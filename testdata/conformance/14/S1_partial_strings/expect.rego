package conformance

import data.datadog.scoped

groups := input.resources.terraform_data

# The known start and end of each name decide what they can, and the rest is
# unknown.
pass if {
	scoped.starts_with(groups["terraform_data.exec"], "attrs", ["input"], "API-Gateway-Execution-Logs_")
	count([x | x := scoped.starts_with(groups["terraform_data.exec"], "attrs", ["input"], "API-Gateway-Execution-Logs_x")]) == 0
	count([x | x := scoped.ends_with(groups["terraform_data.exec"], "attrs", ["input"], "/prod")]) == 0
	scoped.ends_with(groups["terraform_data.suffixed"], "attrs", ["input"], "-logs")
	count([x | x := scoped.ends_with(groups["terraform_data.suffixed"], "attrs", ["input"], "-dev-logs")]) == 0
	count([x | x := scoped.starts_with(groups["terraform_data.suffixed"], "attrs", ["input"], "x")]) == 0
	scoped.starts_with(groups["terraform_data.middle"], "attrs", ["input"], "b") == false
	scoped.ends_with(groups["terraform_data.middle"], "attrs", ["input"], "-c")
	scoped.ends_with(groups["terraform_data.middle"], "attrs", ["input"], "-d") == false
	scoped.ends_with(groups["terraform_data.tail"], "attrs", ["input"], "-mid-end")
}
