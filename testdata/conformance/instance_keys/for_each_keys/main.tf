resource "terraform_data" "k" {
  for_each = {
    "a/b"   = 1
    "c.d"   = 2
    "e\"f"  = 3
    "g[h]"  = 4
    ""      = 5
    "i\\j"  = 6
    "k l"   = 7
    "m\nn"  = 8
    "o'p"   = 9
    "\\\""  = 10
    "é"     = 11
    "$${z}" = 12
    "%%{w}" = 13
  }
  input = each.value
}
