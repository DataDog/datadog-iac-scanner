# The image lookup omits most_recent and owners, which aws 6 plans false and
# null. generate.sh plans it against ec2stub, which answers the lookup.

data "aws_ami" "a" {
  filter {
    name   = "name"
    values = ["conf-*"]
  }
}
