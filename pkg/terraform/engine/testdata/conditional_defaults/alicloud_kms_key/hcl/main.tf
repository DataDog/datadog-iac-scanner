resource "alicloud_kms_key" "omitted" {
  description = "omitted"
}

resource "alicloud_kms_key" "enabled" {
  description = "enabled"
  status      = "Enabled"
}

resource "alicloud_kms_key" "disabled" {
  description = "disabled"
  status      = "Disabled"
}

resource "alicloud_kms_key" "pending_deletion" {
  description = "pending deletion"
  status      = "PendingDeletion"
}

resource "alicloud_kms_key" "key_state" {
  description = "key state"
  key_state   = "Disabled"
}

resource "alicloud_kms_key" "written" {
  description = "written"
  status      = "Disabled"
  is_enabled  = true
}
