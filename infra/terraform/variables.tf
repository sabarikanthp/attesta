variable "name_prefix" {
  type    = string
  default = "acme-demo"
}

variable "model_id" {
  type        = string
  description = "Bedrock model or inference profile id"
}

variable "admin_email" {
  type        = string
  description = "Email address of the first user; receives the sign-in invitation"
}
