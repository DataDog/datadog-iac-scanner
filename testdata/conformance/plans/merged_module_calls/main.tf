# Unencrypted volumes: one of the root, two of a count, and one in each
# instance of a module the root calls. A finding on the plan merged with this
# root is the finding of the root alone: on the line of the root, or at the
# module call reaching it. On the plan alone, each instance has its own.
resource "aws_ebs_volume" "root" {
  availability_zone = "us-east-1a"
  size              = 8
  encrypted         = false
}

resource "aws_ebs_volume" "counted" {
  count             = 2
  availability_zone = "us-east-1a"
  size              = 8
  encrypted         = false
}

module "once" {
  source = "./volume"
}

module "counted" {
  source = "./volume"
  count  = 2
}
