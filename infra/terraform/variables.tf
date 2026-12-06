variable "name_prefix" {
  type    = string
  default = "acme-demo"
}

variable "model_id" {
  type        = string
  description = "Bedrock model or inference profile id"
}

variable "notify_email" {
  type        = string
  description = "Address that receives approval requests"
  default     = "approver@example.com"
}

variable "max_tokens" {
  type    = number
  default = 60000
}

variable "max_steps" {
  type    = number
  default = 40
}

variable "approval_timeout_seconds" {
  type    = number
  default = 86400
}

variable "github_repo" {
  type        = string
  default     = ""
  description = "owner/name that receives pull requests; empty disables PR delivery"
}

variable "github_secret_arn" {
  type        = string
  default     = ""
  description = "Secrets Manager secret holding a GitHub token with contents and pull-request write access"
}
