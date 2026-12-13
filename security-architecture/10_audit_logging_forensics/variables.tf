# ==============================================================================
# Variables: Audit Logging, Tamper-Proof Preservation & Forensics
# ==============================================================================

variable "environment" {
  type        = string
  description = "Environment name (e.g. production, staging)"
  default     = "production"
}

variable "log_retention_years" {
  type        = number
  description = "Number of years to retain immutable audit logs in S3 Object Lock COMPLIANCE mode"
  default     = 3 # 法的・証跡保全要件（3年〜7年）
}

variable "forensic_analyst_role_arn" {
  type        = string
  description = "IAM Role ARN authorized to execute forensic Athena queries (SOC / CSIRT)"
  default     = "arn:aws:iam::123456789012:role/SecurityForensicAnalystRole"
}
