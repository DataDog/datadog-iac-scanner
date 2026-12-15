package conformance

import data.datadog.scoped

topic := input.resources.aws_sns_topic["aws_sns_topic.t"]

# The configuration knows every tag but the one read from the arn, and the
# keys of all of them.
pass if {
	scoped.value(topic, "computed", ["effective_tags", "Team"]) == "conf"
	scoped.value(topic, "computed", ["effective_tags", "Name"]) == "topic"
	scoped.state(topic, "computed", ["effective_tags", "Bucket"]) == "unknown"
	scoped.keys(topic, "computed", ["effective_tags"]) == {"Bucket", "Name", "Team"}
}
