# The runtime template and the instance from a template omit labels, which
# google 6 plans unknown.

resource "google_colab_runtime_template" "t" {
  display_name = "conf"
  location     = "us-central1"
}

resource "google_compute_instance_from_template" "i" {
  name                     = "conf"
  source_instance_template = "projects/conf-project/global/instanceTemplates/conf"
}
