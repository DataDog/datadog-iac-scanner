terraform {
  required_providers {
    tencentcloud = { source = "tencentcloudstack/tencentcloud", version = "1.83.49" }
  }
}

provider "tencentcloud" {
  secret_id  = "fake"
  secret_key = "fake"
  region     = "ap-guangzhou"
}
