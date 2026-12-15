# Each resource omits Optional attributes whose planned value facts.json gives.

resource "tencentcloud_clb_instance" "c" {
  clb_name     = "conf"
  network_type = "OPEN"
}

resource "tencentcloud_instance" "i" {
  image_id          = "img-conf"
  availability_zone = "ap-guangzhou-3"
  instance_type     = "S5.SMALL1"
}

resource "tencentcloud_mysql_instance" "m" {
  instance_name = "conf"
  mem_size      = 1000
  volume_size   = 50
}
