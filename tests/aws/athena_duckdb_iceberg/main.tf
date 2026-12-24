terraform {
  required_version = ">= 1.10.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "= 6.44.0"
    }
  }
}

provider "aws" {
  region = "ap-northeast-1"
}

module "athena_duckdb_iceberg" {
  source = "../../../aws/modules/athena_duckdb_iceberg"

  project             = var.project
  environment         = var.environment
  region              = "ap-northeast-1"
  monthly_budget_usd  = 150
  budget_alert_emails = ["finops@example.com"]
}

variable "project" {
  type = string
}

variable "environment" {
  type = string
}
