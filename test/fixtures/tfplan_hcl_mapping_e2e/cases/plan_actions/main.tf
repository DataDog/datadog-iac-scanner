resource "aws_instance" "created" {
  ami = "ami-1"
}

resource "aws_instance" "updated" {
  ami = "ami-1"
}

resource "aws_instance" "replaced" {
  ami = "ami-1"
}

resource "aws_instance" "replaced_first" {
  ami = "ami-1"
  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_instance" "unchanged" {
  ami = "ami-1"
}

resource "aws_instance" "counted" {
  count = 2
  ami   = "ami-1"
}

resource "aws_instance" "counted_reversed" {
  count = 2
  ami   = "ami-1"
}

resource "aws_instance" "counted_replaced" {
  count = 2
  ami   = "ami-1"
}
