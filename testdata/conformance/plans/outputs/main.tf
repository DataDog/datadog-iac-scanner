resource "terraform_data" "src" {}

output "known" {
  value = "k"
}

output "unknown" {
  value = terraform_data.src.id
}

output "secret" {
  value     = sensitive("s3cret")
  sensitive = true
}
