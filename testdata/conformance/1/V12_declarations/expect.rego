# The declarations are instances in both forms, with what the general rules
# read of them: a description, a default, an output's value and a module's
# source. O1 cannot tell that they are there when both forms leave them out.
package conformance

import data.datadog.scoped

vars := input.resources["terraform.variable"]

outs := input.resources["terraform.output"]

mods := input.resources["terraform.module"]

pass if {
	object.keys(vars) == {"var.region", "var.untyped", "var.token", "module.m.var.name"}
	object.keys(outs) == {"output.known", "output.unknown", "output.secret", "module.m.output.name"}
	object.keys(mods) == {"module.m"}
	scoped.value(vars["var.region"], "attrs", ["description"]) == "Where"
	scoped.value(vars["var.region"], "attrs", ["default"]) == {"name": "eu", "zone": "a"}
	scoped.state(vars["var.untyped"], "attrs", ["description"]) == "absent"
	vars["var.token"]._sensitive == [["default"]]
	scoped.value(outs["output.known"], "attrs", ["description"]) == "Known"
	scoped.value(outs["output.known"], "attrs", ["value"]) == "a"
	scoped.state(outs["output.unknown"], "attrs", ["description"]) == "absent"
	scoped.state(outs["output.unknown"], "attrs", ["value"]) == "unknown"
	outs["output.secret"]._sensitive == [["value"]]
	scoped.value(outs["module.m.output.name"], "attrs", ["description"]) == "The name"
	scoped.value(mods["module.m"], "attrs", ["source"]) == "./mod"
	scoped.state(mods["module.m"], "attrs", ["version"]) == "absent"
}
