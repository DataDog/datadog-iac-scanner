# Each resource omits Optional attributes whose planned value facts.json gives.

resource "databricks_token" "t" {}

resource "databricks_obo_token" "t" {
  application_id = "00000000-0000-0000-0000-000000000000"
}
