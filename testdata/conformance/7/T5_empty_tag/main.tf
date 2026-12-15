# A default tag whose value is empty: the plan has that tag of tags_all
# unknown, and the others known, unless the resource sets it.
resource "aws_sns_topic" "t" {
  name = "conf-topic"
  tags = { Name = "x" }
}

resource "aws_sns_topic" "own" {
  name = "conf-own"
  tags = { Team = "a", Owner = "" }
}

resource "aws_sns_topic" "over" {
  name = "conf-over"
  tags = { Team = "a" }
}
