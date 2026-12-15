resource "terraform_data" "n" {
  input = {
    big     = 12345678901234567890123456789
    precise = 0.1
    small   = 1.5e-300
    list    = [1, "x", null, true]
  }
}
