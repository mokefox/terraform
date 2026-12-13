variable "aws_region" {
  description = "Target AWS region for the emulator"
  type        = string
  default     = "us-east-1"
}

variable "emulator_endpoint" {
  description = "AWS Emulator endpoint URL (leave empty if using AWS_ENDPOINT_URL env var)"
  type        = string
  default     = "https://127.0.0.1:9297"
}

variable "environment" {
  description = "Environment identifier (e.g. dev, ci-poc)"
  type        = string
  default     = "ci-poc"
}

variable "project_name" {
  description = "Project name prefix for resources"
  type        = string
  default     = "aws-emulator-test"
}
