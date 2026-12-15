terraform {
  required_providers {
    alicloud = { source = "aliyun/alicloud", version = "2.5.0" }
  }
}

provider "alicloud" {
  access_key = "fake"
  secret_key = "fake"
  region     = "cn-hangzhou"
}
