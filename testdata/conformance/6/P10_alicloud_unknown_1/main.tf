# Each resource omits Optional and Computed attributes its provider plans unknown.

resource "alicloud_disk" "d" {
  zone_id = "cn-hangzhou-h"
  size    = 20
}

resource "alicloud_nas_file_system" "f" {
  protocol_type = "NFS"
  storage_type  = "Performance"
}

resource "alicloud_ram_security_preference" "p" {}
