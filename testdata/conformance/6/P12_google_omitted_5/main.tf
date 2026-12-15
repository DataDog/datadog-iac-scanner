# Omitted attributes that facts.json or facts_exceptions.json covers.

resource "google_dns_managed_zone" "z" {
  name     = "conf"
  dns_name = "conf.example.com."
  dnssec_config {
    default_key_specs {
      key_type = "keySigning"
    }
  }
}

resource "google_project_iam_audit_config" "a" {
  project = "conf-project"
  service = "allServices"
  audit_log_config {
    log_type = "DATA_READ"
  }
}

resource "google_service_account_key" "k" {
  service_account_id = "conf@conf-project.iam.gserviceaccount.com"
}
