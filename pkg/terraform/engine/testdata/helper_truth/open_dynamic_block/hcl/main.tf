variable "opts" {
  type = list(string)
}

resource "aws_instance" "s" {
  ami           = "ami-0123456789abcdef0"
  instance_type = "t3.micro"

  dynamic "metadata_options" {
    for_each = var.opts
    content {
      http_tokens = metadata_options.value
    }
  }
}
