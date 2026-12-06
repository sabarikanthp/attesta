# Deliberately misconfigured resources for exercising Attesta in a sandbox account.
# Do not deploy anywhere that matters. Destroy with `terraform destroy` when done.
terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = { source = "hashicorp/aws", version = ">= 5.0" }
  }
}

variable "name_prefix" {
  type    = string
  default = "attesta-testbed"
}

variable "region" {
  type    = string
  default = "us-east-2"
}

provider "aws" {
  region = var.region
  default_tags {
    tags = { Purpose = "attesta-testbed", Temporary = "true" }
  }
}

data "aws_caller_identity" "me" {}
data "aws_vpc" "default" { default = true }

# No encryption config, versioning, access logging, or public access block.
resource "aws_s3_bucket" "weak" {
  bucket        = "${var.name_prefix}-${data.aws_caller_identity.me.account_id}"
  force_destroy = true
}

# SSH open to the whole internet.
resource "aws_security_group" "open_ssh" {
  name        = "${var.name_prefix}-open-ssh"
  description = "Intentionally open SSH for testing"
  vpc_id      = data.aws_vpc.default.id
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# Unencrypted volume.
resource "aws_ebs_volume" "plain" {
  availability_zone = "${var.region}a"
  size              = 1
  encrypted         = false
}
