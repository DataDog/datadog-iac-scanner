# Omitted attributes that facts.json or facts_exceptions.json covers.

resource "google_sql_database_instance" "i" {
  name             = "conf"
  database_version = "POSTGRES_15"
  region           = "us-central1"
  settings {
    tier = "db-f1-micro"
    backup_configuration {
      start_time = "03:00"
    }
    ip_configuration {
      psc_config {}
    }
  }
}
