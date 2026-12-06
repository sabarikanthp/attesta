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
