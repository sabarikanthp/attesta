data "aws_iam_policy_document" "lambda_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

locals {
  logs_arn = "arn:aws:logs:*:*:log-group:/aws/lambda/${var.name_prefix}-*:*"
}

# The web API and the scheduled scan never change AWS resources. They read findings,
# keep state in DynamoDB, call the model, and ask the "actions" function for anything else.
data "aws_iam_policy_document" "reader" {
  statement {
    actions = [
      "securityhub:GetFindings", "securityhub:DescribeHub", "securityhub:GetEnabledStandards", "securityhub:DescribeStandards",
      "config:DescribeConfigurationRecorderStatus",
      "s3:GetBucketPublicAccessBlock", "s3:GetBucketVersioning",
      "ec2:DescribeSecurityGroups", "iam:GetAccountPasswordPolicy",
    ]
    resources = ["*"]
  }
  statement {
    actions   = ["bedrock:InvokeModel", "bedrock:Converse", "bedrock:ApplyGuardrail"]
    resources = ["*"]
  }
  statement {
    actions   = ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:Query"]
    resources = [aws_dynamodb_table.state.arn]
  }
  statement {
    actions   = ["sns:Publish", "sns:Subscribe"]
    resources = [aws_sns_topic.alerts.arn]
  }
  statement {
    actions   = ["lambda:InvokeFunction"]
    resources = [local.fn_arn["actions"], local.fn_arn["scan"]]
  }
  statement {
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = [local.logs_arn]
  }
}

resource "aws_iam_role" "api" {
  name               = "${var.name_prefix}-api"
  assume_role_policy = data.aws_iam_policy_document.lambda_trust.json
}

resource "aws_iam_role_policy" "api" {
  role   = aws_iam_role.api.id
  policy = data.aws_iam_policy_document.reader.json
}

resource "aws_iam_role" "scan" {
  name               = "${var.name_prefix}-scan"
  assume_role_policy = data.aws_iam_policy_document.lambda_trust.json
}

resource "aws_iam_role_policy" "scan" {
  role   = aws_iam_role.scan.id
  policy = data.aws_iam_policy_document.reader.json
}

# The only role that can change anything. Each action is narrow and reviewed.
data "aws_iam_policy_document" "actions" {
  statement {
    sid       = "VettedFixes"
    actions   = ["s3:PutBucketPublicAccessBlock", "s3:PutBucketVersioning", "ec2:RevokeSecurityGroupIngress", "iam:UpdateAccountPasswordPolicy"]
    resources = ["*"]
  }
  statement {
    sid       = "ReadForFixes"
    actions   = ["s3:GetBucketPublicAccessBlock", "s3:GetBucketVersioning", "ec2:DescribeSecurityGroups", "iam:GetAccountPasswordPolicy"]
    resources = ["*"]
  }
  statement {
    sid       = "SecurityHubSetup"
    actions   = ["securityhub:EnableSecurityHub", "securityhub:DescribeHub", "securityhub:DescribeStandards", "securityhub:BatchEnableStandards"]
    resources = ["*"]
  }
  statement {
    sid = "ConfigSetup"
    actions = [
      "config:PutConfigurationRecorder", "config:PutDeliveryChannel", "config:StartConfigurationRecorder", "config:StartConfigRulesEvaluation",
      "iam:CreateServiceLinkedRole", "sts:GetCallerIdentity",
      "s3:CreateBucket", "s3:PutBucketPolicy", "s3:PutBucketPublicAccessBlock",
    ]
    resources = ["*"]
  }
  statement {
    sid       = "PassConfigRole"
    actions   = ["iam:PassRole"]
    resources = ["arn:aws:iam::${data.aws_caller_identity.me.account_id}:role/aws-service-role/config.amazonaws.com/AWSServiceRoleForConfig"]
    condition {
      test     = "StringEquals"
      variable = "iam:PassedToService"
      values   = ["config.amazonaws.com"]
    }
  }
  statement {
    sid       = "GitHubToken"
    actions   = ["secretsmanager:GetSecretValue", "secretsmanager:PutSecretValue"]
    resources = [aws_secretsmanager_secret.github.arn]
  }
  statement {
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = [local.logs_arn]
  }
}

resource "aws_iam_role" "actions" {
  name               = "${var.name_prefix}-actions"
  assume_role_policy = data.aws_iam_policy_document.lambda_trust.json
}

resource "aws_iam_role_policy" "actions" {
  role   = aws_iam_role.actions.id
  policy = data.aws_iam_policy_document.actions.json
}
