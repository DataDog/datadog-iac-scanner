# Provisioners are in the configuration only: the plan's values have none.
resource "terraform_data" "box" {
  input = "box"

  provisioner "remote-exec" {
    inline = ["aws configure set aws_access_key_id conf", "echo ${self.output}"]
    connection {
      host     = "conf.invalid"
      password = "conf"
    }
  }

  provisioner "file" {
    content     = "conf"
    destination = "/home/conf/.aws/credentials"
  }
}
