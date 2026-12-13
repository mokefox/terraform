# ==============================================================================
# Variables: Zero-Trust NDR (Network Detection and Response) & Isolation
# ==============================================================================

variable "vpc_id" {
  type        = string
  description = "Target VPC ID where internal servers are hosted"
  default     = "vpc-0123456789abcdef0"
}

variable "core_server_eni_id" {
  type        = string
  description = "ENI ID of the mission-critical core server (e.g. ALL.Net / Aime core backend)"
  default     = "eni-0123456789abcdef0"
}

variable "ndr_sensor_eni_id" {
  type        = string
  description = "ENI ID of the NDR sensor / packet inspection appliance (Zeek / Suricata)"
  default     = "eni-0fedcba9876543210"
}

variable "kms_key_arn" {
  type        = string
  description = "KMS Customer Managed Key ARN for log and secret encryption"
  default     = "arn:aws:kms:ap-northeast-1:123456789012:key/12345678-1234-1234-1234-123456789012"
}

variable "forensic_admin_cidr" {
  type        = string
  description = "Restricted CIDR block allowed for incident forensic investigation (SOC jump host)"
  default     = "10.100.250.0/28"
}
