terraform {
  required_version = ">= 1.5"
  required_providers {
    aws     = { source = "hashicorp/aws", version = ">= 5.0" }
    archive = { source = "hashicorp/archive", version = ">= 2.4" }
  }
}

data "aws_caller_identity" "me" {}
data "aws_region" "here" {}

locals {
  handlers = ["collect", "triage", "fix", "request_approval", "deliver", "evidence", "report_failure"]
  # Only the delivery-side handlers may write; agents are read-only plus S3 reports.
  env = {
    ATTESTA_MODEL_ID  = var.model_id
    MAX_TOKENS        = tostring(var.max_tokens)
    MAX_STEPS         = tostring(var.max_steps)
    REPORT_BUCKET     = aws_s3_bucket.reports.id
    TOPIC_ARN         = aws_sns_topic.approvals.arn
    GUARDRAIL_ID      = aws_bedrock_guardrail.agents.guardrail_id
    GUARDRAIL_VERSION = aws_bedrock_guardrail_version.agents.version
  }
}

resource "aws_s3_bucket" "reports" {
  bucket        = "${var.name_prefix}-reports-${data.aws_caller_identity.me.account_id}"
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "reports" {
  bucket                  = aws_s3_bucket.reports.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "reports" {
  bucket = aws_s3_bucket.reports.id
  rule {
    apply_server_side_encryption_by_default { sse_algorithm = "AES256" }
  }
}

resource "aws_sns_topic" "approvals" {
  name = "${var.name_prefix}-approvals"
}

resource "aws_sns_topic_subscription" "email" {
  topic_arn = aws_sns_topic.approvals.arn
  protocol  = "email"
  endpoint  = var.notify_email
}

resource "aws_bedrock_guardrail" "agents" {
  name                      = "${var.name_prefix}-agents"
  blocked_input_messaging   = "Blocked by guardrail."
  blocked_outputs_messaging = "Blocked by guardrail."
  content_policy_config {
    filters_config {
      type            = "PROMPT_ATTACK"
      input_strength  = "HIGH"
      output_strength = "NONE"
    }
  }
}

resource "aws_bedrock_guardrail_version" "agents" {
  guardrail_arn = aws_bedrock_guardrail.agents.guardrail_arn
}

data "archive_file" "code" {
  type        = "zip"
  source_dir  = "${path.module}/../../src"
  output_path = "${path.module}/build/attesta.zip"
  excludes    = ["**/__pycache__/**"]
}

resource "aws_cloudwatch_log_group" "fn" {
  for_each          = toset(local.handlers)
  name              = "/aws/lambda/${var.name_prefix}-${each.key}"
  retention_in_days = 30
}

resource "aws_lambda_function" "fn" {
  for_each         = toset(local.handlers)
  function_name    = "${var.name_prefix}-${each.key}"
  role             = aws_iam_role.agent.arn
  runtime          = "python3.12"
  handler          = "attesta.handlers.${each.key}_handler"
  filename         = data.archive_file.code.output_path
  source_code_hash = data.archive_file.code.output_base64sha256
  timeout          = 300
  memory_size      = 256
  environment { variables = local.env }
  depends_on = [aws_cloudwatch_log_group.fn]
}

resource "aws_sfn_state_machine" "run" {
  name     = "${var.name_prefix}-run"
  role_arn = aws_iam_role.sfn.arn
  definition = templatefile("${path.module}/state_machine.asl.json.tftpl", {
    fn      = { for k, v in aws_lambda_function.fn : k => v.arn }
    timeout = var.approval_timeout_seconds
  })
}

output "state_machine_arn" { value = aws_sfn_state_machine.run.arn }
output "report_bucket" { value = aws_s3_bucket.reports.id }
