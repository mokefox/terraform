mock_provider "aws" {}

run "athena_duckdb_iceberg_plan" {
  command = plan

  variables {
    project     = "acme"
    environment = "dev"
  }

  assert {
    condition     = module.athena_duckdb_iceberg.duckdb_workgroup_name != "duckdb" && module.athena_duckdb_iceberg.duckdb_workgroup_name != "athena-duckdb"
    error_message = "DuckDB workgroup name must not be a reserved name."
  }

  assert {
    condition     = strcontains(module.athena_duckdb_iceberg.iceberg_table_fqdn, "s3tablescatalog/")
    error_message = "Iceberg table FQDN must reference s3tablescatalog."
  }

  assert {
    condition     = module.athena_duckdb_iceberg.firehose_iceberg_stream_arn != null
    error_message = "Firehose Iceberg delivery stream should be enabled by default."
  }
}
