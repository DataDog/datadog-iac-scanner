# Names written as templates around unknown variables: the unit knows their
# start, and the end a template writes last.
variable "api" {
  type = string
}

variable "stage" {
  type = string
}

resource "terraform_data" "exec" {
  input = "API-Gateway-Execution-Logs_${var.api}/${var.stage}"
}

resource "terraform_data" "suffixed" {
  input = "${var.api}-${var.stage}-logs"
}

resource "terraform_data" "middle" {
  input = "a-${var.api}-b-${var.stage}-c"
}

resource "terraform_data" "tail" {
  input = "${var.api}-${"mid"}-end"
}
