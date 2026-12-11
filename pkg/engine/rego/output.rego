package datadog.output

import rego.v1

# format builds a scoped IaC finding referencing resource at finding anchor path
# (e.g. [] for the resource block, or ["acl"] / ["logging", 0, "target_bucket"])
# with an optional declarative remediation (null when no deterministic fix is provided).
format(resource, path, remediation) := {
	"resource_id": resource.id,
	"path": path,
	"remediation": remediation,
}

# set sets the attribute or list item at the finding's path to value (replacing
# an existing pure literal or inserting the attribute when absent).
set(value) := {"set": value}

# remove deletes the pure literal attribute or list item at the finding's path.
remove := {"remove": true}

# add_block inserts an absent unlabeled nested block at the finding's path.
add_block(body) := {"add_block": body}
