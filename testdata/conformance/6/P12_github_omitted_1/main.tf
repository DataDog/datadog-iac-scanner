# Omitted attributes that facts.json or facts_exceptions.json covers.

resource "github_organization_webhook" "w" {
  events = ["push"]
  configuration {
    url = "https://conf.example.com/hook"
  }
}
