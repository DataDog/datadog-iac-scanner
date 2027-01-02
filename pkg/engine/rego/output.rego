# Package datadog.output builds the parts of a finding: where it is, what to
# write about it, and the fix a rule proposes. A fix is one of set, remove or
# add_block. The renderer of the fixes (pkg/engine) turns them into text.
package datadog.output

# format is the location of a finding and its remediation text.
format(resource, path, remediation) := {"id": resource.id, "path": path, "remediation": remediation}

# set replaces the value at the path of a fix with value.
set(value) := {"op": "set", "value": value}

# remove deletes the attribute at the path of a fix.
remove := {"op": "remove"}

# add_block adds a block, whose body is body, to the resource of a fix.
add_block(body) := {"op": "add_block", "body": body}
