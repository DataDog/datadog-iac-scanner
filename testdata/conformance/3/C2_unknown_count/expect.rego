# A representative may stand for no instance: what it knows holds in each
# instance it stands for, and whether a value is absent is unknown.
package conformance

import data.datadog.scoped

r := input.resources.terraform_data["terraform_data.c[*]"]

pass if {
	scoped.value(r, "attrs", ["input", "fixed"]) == "x"
	scoped.state(r, "attrs", ["input", "fixed"]) == "unknown"
	scoped.state(r, "attrs", ["triggers_replace"]) == "unknown"
	not scoped.present("terraform_data")
	not scoped.instances("terraform_data")
}
