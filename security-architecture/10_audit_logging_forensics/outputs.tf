# ==============================================================================
# Outputs: Audit Logging, Preservation & Forensics
# ==============================================================================

output "audit_vault_bucket_arn" {
  description = "ARN of the WORM Tamper-Proof Audit Vault S3 Bucket (Object Lock Enabled)"
  value       = aws_s3_bucket.audit_log_vault.arn
}

output "audit_kms_key_arn" {
  description = "ARN of the dedicated Audit Logging KMS Customer Managed Key"
  value       = aws_kms_key.audit_log_key.arn
}

output "cloudtrail_arn" {
  description = "ARN of the enterprise multi-region CloudTrail with log validation enabled"
  value       = aws_cloudtrail.main_audit_trail.arn
}

output "athena_forensic_workgroup_name" {
  description = "Name of the dedicated Athena workgroup for incident investigations"
  value       = aws_athena_workgroup.forensic_workgroup.name
}

output "forensic_glue_database" {
  description = "Name of the Glue Catalog database hosting audit log tables"
  value       = aws_glue_catalog_database.forensic_catalog.name
}
