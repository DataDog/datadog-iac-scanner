# Table tests of datadog.output: each function's fix has the shape the
# renderer reads.
package datadog.output_test

import data.datadog.output

test_format_location if output.format({"id": "aws_x.a"}, ["attrs", "b"], "fix it") == {"id": "aws_x.a", "path": ["attrs", "b"], "remediation": "fix it"}

test_set_value if output.set("public") == {"op": "set", "value": "public"}

test_set_null if output.set(null) == {"op": "set", "value": null}

test_remove if output.remove == {"op": "remove"}

test_add_block if output.add_block({"rule": 1}) == {"op": "add_block", "body": {"rule": 1}}
