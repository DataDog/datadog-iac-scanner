# aws 5.100.0 types excluded_column_names as a list, so the plan keeps the order
# written here. The embedded aws 6.75.0 schema types it as a set, whose order in
# the payload is sorted.
resource "aws_lakeformation_data_cells_filter" "x" {
  table_data {
    database_name    = "db"
    name             = "f"
    table_catalog_id = "123456789012"
    table_name       = "t"
    column_wildcard {
      excluded_column_names = ["zeta", "alpha", "mid"]
    }
    row_filter {
      all_rows_wildcard {}
    }
  }
}
