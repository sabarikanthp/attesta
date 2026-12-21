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
    resources = [local.fn_arn["actions"], local.fn_arn["scan"], local.fn_arn["scanner"]]
  }
  statement {
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = [local.logs_arn]
  }
}

# The scanner reads hostile content from the internet through third-party tools, so it gets the narrowest policy of all:
# discovery reads, the model, and writes limited to the outside-view item types. It cannot invoke "actions" or
# change settings, and it can only queue itself.
data "aws_iam_policy_document" "scanner" {
  statement {
    actions = [
      "route53:ListHostedZones", "route53:ListResourceRecordSets", "cloudfront:ListDistributions",
      "elasticloadbalancing:DescribeLoadBalancers", "ec2:DescribeAddresses", "ec2:DescribeNetworkInterfaces",
      "ec2:DescribeSecurityGroups", "rds:DescribeDBInstances", "s3:GetBucketWebsite", "s3:GetBucketLocation", "s3:ListAllMyBuckets",
    ]
    resources = ["*"]
  }
  statement {
    actions   = ["apigateway:GET"]
    resources = ["arn:aws:apigateway:*::/apis", "arn:aws:apigateway:*::/domainnames"]
  }
  statement {
    actions   = ["bedrock:InvokeModel", "bedrock:Converse", "bedrock:ApplyGuardrail"]
    resources = ["*"]
  }
  statement {
    actions   = ["dynamodb:GetItem", "dynamodb:Query"]
    resources = [aws_dynamodb_table.state.arn]
  }
  statement {
    actions   = ["dynamodb:PutItem"]
    resources = [aws_dynamodb_table.state.arn]
    condition {
      test     = "ForAllValues:StringEquals"
      variable = "dynamodb:LeadingKeys"
      values   = ["ASSET", "FINDING", "XSCAN", "TEMPLATES", "MATCH", "CVE"]
    }
  }
  statement {
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.alerts.arn]
  }
  statement {
    actions   = ["lambda:InvokeFunction"]
    resources = [local.fn_arn["scanner"]]
  }
  statement {
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = [local.logs_arn]
  }
}

# The hourly feed check does no discovery and touches no asset. It reads public feeds, asks the model, writes feed and
# match records, and can queue the scanner.
data "aws_iam_policy_document" "feeds" {
  statement {
    actions   = ["bedrock:InvokeModel", "bedrock:Converse", "bedrock:ApplyGuardrail"]
    resources = ["*"]
  }
  statement {
    actions   = ["dynamodb:GetItem", "dynamodb:Query"]
    resources = [aws_dynamodb_table.state.arn]
  }
  statement {
    actions   = ["dynamodb:PutItem"]
    resources = [aws_dynamodb_table.state.arn]
    condition {
      test     = "ForAllValues:StringEquals"
      variable = "dynamodb:LeadingKeys"
      values   = ["FEED", "CVE", "MATCH", "FINDING"]
    }
  }
  statement {
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.alerts.arn]
  }
  statement {
    actions   = ["lambda:InvokeFunction"]
    resources = [local.fn_arn["scanner"]]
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

# The hourly feed check and the exposure scanner are read-only toward AWS resources and have their own narrower policies.
resource "aws_iam_role" "feeds" {
  name               = "${var.name_prefix}-feeds"
  assume_role_policy = data.aws_iam_policy_document.lambda_trust.json
}

resource "aws_iam_role_policy" "feeds" {
  role   = aws_iam_role.feeds.id
  policy = data.aws_iam_policy_document.feeds.json
}

resource "aws_iam_role" "scanner" {
  count              = local.scanner_on ? 1 : 0
  name               = "${var.name_prefix}-scanner"
  assume_role_policy = data.aws_iam_policy_document.lambda_trust.json
}

resource "aws_iam_role_policy" "scanner" {
  count  = local.scanner_on ? 1 : 0
  role   = aws_iam_role.scanner[0].id
  policy = data.aws_iam_policy_document.scanner.json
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
