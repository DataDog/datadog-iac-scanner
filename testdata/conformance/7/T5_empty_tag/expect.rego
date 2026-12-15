package conformance

import data.datadog.scoped

topic := input.resources.aws_sns_topic["aws_sns_topic.t"]

own := input.resources.aws_sns_topic["aws_sns_topic.own"]

over := input.resources.aws_sns_topic["aws_sns_topic.over"]

# The provider plans a tag whose value is empty as unknown: the default one
# alone in tags_all, unless the resource sets that tag, and every tag when the
# resource sets one empty. The keys of the tags are known all the same.
pass if {
	scoped.value(topic, "computed", ["effective_tags", "Name"]) == "x"
	scoped.value(topic, "computed", ["effective_tags", "Env"]) == "dev"
	scoped.state(topic, "computed", ["effective_tags", "Team"]) == "unknown"
	scoped.keys(topic, "computed", ["effective_tags"]) == {"Env", "Name", "Team"}
	scoped.state(own, "computed", ["effective_tags"]) == "unknown"
	scoped.value(over, "computed", ["effective_tags"]) == {"Team": "a", "Env": "dev"}
}
