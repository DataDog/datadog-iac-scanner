resource "terraform_data" "m" {
  input = {
    module = file("${path.module}/m.json")
    root   = file("root.txt")
    exists = [fileexists("${path.module}/m.json"), fileexists("m.json"), fileexists("root.txt")]
    set    = fileset(path.module, "*.json")
    sha    = filesha256("root.txt")
    tmpl   = templatefile("${path.module}/t.tpl", { x = "y" })
  }
}
