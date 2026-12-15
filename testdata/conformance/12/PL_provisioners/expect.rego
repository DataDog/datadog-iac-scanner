package conformance

import data.datadog.scoped

box := input.resources.terraform_data["terraform_data.box"]

# The plan shows the constant arguments of a provisioner, and has the one that
# reads self unknown.
pass if {
	scoped.value(box, "computed", ["provisioners", 0, "type"]) == "remote-exec"
	scoped.state(box, "computed", ["provisioners", 0, "inline"]) == "unknown"
	scoped.value(box, "computed", ["provisioners", 1, "type"]) == "file"
	scoped.value(box, "computed", ["provisioners", 1, "destination"]) == "/home/conf/.aws/credentials"
	scoped.value(box, "computed", ["provisioners", 1, "content"]) == "conf"
}
