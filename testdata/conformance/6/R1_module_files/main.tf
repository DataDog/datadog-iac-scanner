# Terraform reads a relative path from the directory it runs in, the root's,
# in a module as in the root: path.module is the module's directory relative
# to it. The module holds a root.txt and a mod/m.json of its own, which a read
# from its directory would find.
module "m" {
  source = "./mod"
}

resource "terraform_data" "r" {
  input = {
    root   = file("root.txt")
    exists = fileexists("mod/m.json")
  }
}
