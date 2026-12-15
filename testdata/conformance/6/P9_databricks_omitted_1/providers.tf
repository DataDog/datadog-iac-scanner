terraform {
  required_providers {
    databricks = { source = "databricks/databricks", version = "1.147.1" }
  }
}

provider "databricks" {
  host  = "https://conf.cloud.databricks.com"
  token = "fake"
}
