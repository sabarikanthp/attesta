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
  scanner_on = var.scanner_image_uri != ""
  acct       = data.aws_caller_identity.me.account_id
  region     = data.aws_region.here.name
  site_url   = "https://${aws_cloudfront_distribution.site.domain_name}"
  fn_arn     = { for k in ["api", "scan", "actions", "feeds", "scanner"] : k => "arn:aws:lambda:${data.aws_region.here.name}:${data.aws_caller_identity.me.account_id}:function:${var.name_prefix}-${k}" }
  mime       = { html = "text/html", js = "application/javascript", css = "text/css", json = "application/json", svg = "image/svg+xml" }
  site_files = fileset("${path.module}/../../web", "*")
  env = {
    ATTESTA_MODEL_ID  = var.model_id
    TABLE_NAME        = aws_dynamodb_table.state.name
    TOPIC_ARN         = aws_sns_topic.alerts.arn
    GITHUB_SECRET_ARN = aws_secretsmanager_secret.github.arn
    SCAN_FN           = local.fn_arn["scan"]
    ACTIONS_FN        = local.fn_arn["actions"]
    SCANNER_FN        = local.scanner_on ? local.fn_arn["scanner"] : ""
    GUARDRAIL_ID      = aws_bedrock_guardrail.agents.guardrail_id
    GUARDRAIL_VERSION = aws_bedrock_guardrail_version.agents.version
  }
  functions = {
    api     = { handler = "attesta.api.handler", role = aws_iam_role.api.arn, timeout = 29, memory = 512 }
    scan    = { handler = "attesta.jobs.scan_handler", role = aws_iam_role.scan.arn, timeout = 600, memory = 512 }
    actions = { handler = "attesta.actions.handler", role = aws_iam_role.actions.arn, timeout = 120, memory = 256 }
    feeds   = { handler = "attesta.jobs.feeds_handler", role = aws_iam_role.feeds.arn, timeout = 300, memory = 512 }
  }
}

# ---------- state ----------
resource "aws_dynamodb_table" "state" {
  name         = "${var.name_prefix}-state"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "pk"
  range_key    = "sk"
  attribute {
    name = "pk"
    type = "S"
  }
  attribute {
    name = "sk"
    type = "S"
  }
  point_in_time_recovery { enabled = true }
}

resource "aws_sns_topic" "alerts" {
  name = "${var.name_prefix}-alerts"
}

resource "aws_secretsmanager_secret" "github" {
  name                    = "${var.name_prefix}-github-token"
  recovery_window_in_days = 0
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

# ---------- web site ----------
resource "aws_s3_bucket" "site" {
  bucket        = "${var.name_prefix}-site-${local.acct}"
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "site" {
  bucket                  = aws_s3_bucket.site.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_cloudfront_origin_access_control" "site" {
  name                              = "${var.name_prefix}-site"
  origin_access_control_origin_type = "s3"
  signing_behavior                  = "always"
  signing_protocol                  = "sigv4"
}

resource "aws_cloudfront_response_headers_policy" "security" {
  name = "${var.name_prefix}-security"
  security_headers_config {
    strict_transport_security {
      access_control_max_age_sec = 31536000
      override                   = true
    }
    content_type_options { override = true }
    frame_options {
      frame_option = "DENY"
      override     = true
    }
    referrer_policy {
      referrer_policy = "same-origin"
      override        = true
    }
    content_security_policy {
      content_security_policy = "default-src 'self'; connect-src 'self' https://*.execute-api.${local.region}.amazonaws.com https://${var.name_prefix}-${local.acct}.auth.${local.region}.amazoncognito.com; img-src 'self' data:; style-src 'self'; script-src 'self'; frame-ancestors 'none'"
      override                = true
    }
  }
}

resource "aws_cloudfront_distribution" "site" {
  enabled             = true
  default_root_object = "index.html"
  price_class         = "PriceClass_100"
  origin {
    domain_name              = aws_s3_bucket.site.bucket_regional_domain_name
    origin_id                = "site"
    origin_access_control_id = aws_cloudfront_origin_access_control.site.id
  }
  default_cache_behavior {
    target_origin_id           = "site"
    viewer_protocol_policy     = "redirect-to-https"
    allowed_methods            = ["GET", "HEAD"]
    cached_methods             = ["GET", "HEAD"]
    compress                   = true
    cache_policy_id            = "658327ea-f89d-4fab-a63d-7e88639e58f6"
    response_headers_policy_id = aws_cloudfront_response_headers_policy.security.id
  }
  restrictions {
    geo_restriction { restriction_type = "none" }
  }
  viewer_certificate { cloudfront_default_certificate = true }
}

data "aws_iam_policy_document" "site" {
  statement {
    actions   = ["s3:GetObject"]
    resources = ["${aws_s3_bucket.site.arn}/*"]
    principals {
      type        = "Service"
      identifiers = ["cloudfront.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "AWS:SourceArn"
      values   = [aws_cloudfront_distribution.site.arn]
    }
  }
}

resource "aws_s3_bucket_policy" "site" {
  bucket = aws_s3_bucket.site.id
  policy = data.aws_iam_policy_document.site.json
}

resource "aws_s3_object" "web" {
  for_each      = local.site_files
  bucket        = aws_s3_bucket.site.id
  key           = each.value
  source        = "${path.module}/../../web/${each.value}"
  etag          = filemd5("${path.module}/../../web/${each.value}")
  content_type  = lookup(local.mime, reverse(split(".", each.value))[0], "application/octet-stream")
  cache_control = "no-cache"
}

resource "aws_s3_object" "config" {
  bucket        = aws_s3_bucket.site.id
  key           = "config.json"
  content_type  = "application/json"
  cache_control = "no-cache"
  content = jsonencode({
    apiUrl        = aws_apigatewayv2_api.api.api_endpoint
    clientId      = aws_cognito_user_pool_client.web.id
    cognitoDomain = "${aws_cognito_user_pool_domain.pool.domain}.auth.${local.region}.amazoncognito.com"
    region        = local.region
  })
}

# ---------- sign-in ----------
resource "aws_cognito_user_pool" "pool" {
  name                     = "${var.name_prefix}-users"
  username_attributes      = ["email"]
  auto_verified_attributes = ["email"]
  mfa_configuration        = "OPTIONAL"
  software_token_mfa_configuration { enabled = true }
  admin_create_user_config {
    allow_admin_create_user_only = true
    invite_message_template {
      email_subject = "Your Attesta invitation"
      email_message = "You have been invited to Attesta. Sign in with username {username} and temporary password {####}."
      sms_message   = "Attesta: {username} / {####}"
    }
  }
  password_policy {
    minimum_length    = 12
    require_lowercase = true
    require_uppercase = true
    require_numbers   = true
    require_symbols   = false
  }
}

resource "aws_cognito_user_pool_domain" "pool" {
  domain       = "${var.name_prefix}-${local.acct}"
  user_pool_id = aws_cognito_user_pool.pool.id
}

resource "aws_cognito_user_pool_client" "web" {
  name                                 = "${var.name_prefix}-web"
  user_pool_id                         = aws_cognito_user_pool.pool.id
  generate_secret                      = false
  allowed_oauth_flows_user_pool_client = true
  allowed_oauth_flows                  = ["code"]
  allowed_oauth_scopes                 = ["openid", "email"]
  supported_identity_providers         = ["COGNITO"]
  callback_urls                        = ["${local.site_url}/"]
  logout_urls                          = ["${local.site_url}/"]
  explicit_auth_flows                  = ["ALLOW_REFRESH_TOKEN_AUTH"]
  prevent_user_existence_errors        = "ENABLED"
  id_token_validity                    = 60
  refresh_token_validity               = 12
  token_validity_units {
    id_token      = "minutes"
    refresh_token = "hours"
  }
}

resource "aws_cognito_user" "admin" {
  user_pool_id = aws_cognito_user_pool.pool.id
  username     = var.admin_email
  attributes = {
    email          = var.admin_email
    email_verified = "true"
  }
  desired_delivery_mediums = ["EMAIL"]
}

# ---------- API ----------
resource "aws_apigatewayv2_api" "api" {
  name          = "${var.name_prefix}-api"
  protocol_type = "HTTP"
  cors_configuration {
    allow_origins = [local.site_url]
    allow_methods = ["GET", "POST", "PUT", "OPTIONS"]
    allow_headers = ["authorization", "content-type"]
    max_age       = 3600
  }
}

resource "aws_apigatewayv2_authorizer" "jwt" {
  api_id           = aws_apigatewayv2_api.api.id
  authorizer_type  = "JWT"
  identity_sources = ["$request.header.Authorization"]
  name             = "cognito"
  jwt_configuration {
    audience = [aws_cognito_user_pool_client.web.id]
    issuer   = "https://cognito-idp.${local.region}.amazonaws.com/${aws_cognito_user_pool.pool.id}"
  }
}

resource "aws_apigatewayv2_integration" "api" {
  api_id                 = aws_apigatewayv2_api.api.id
  integration_type       = "AWS_PROXY"
  integration_uri        = aws_lambda_function.fn["api"].invoke_arn
  payload_format_version = "2.0"
}

resource "aws_apigatewayv2_route" "api" {
  api_id             = aws_apigatewayv2_api.api.id
  route_key          = "ANY /api/{proxy+}"
  target             = "integrations/${aws_apigatewayv2_integration.api.id}"
  authorization_type = "JWT"
  authorizer_id      = aws_apigatewayv2_authorizer.jwt.id
}

# CORS preflight carries no token, so it must not hit the authorizer.
resource "aws_apigatewayv2_route" "preflight" {
  api_id             = aws_apigatewayv2_api.api.id
  route_key          = "OPTIONS /api/{proxy+}"
  target             = "integrations/${aws_apigatewayv2_integration.api.id}"
  authorization_type = "NONE"
}

resource "aws_apigatewayv2_stage" "default" {
  api_id      = aws_apigatewayv2_api.api.id
  name        = "$default"
  auto_deploy = true
  default_route_settings {
    throttling_burst_limit = 50
    throttling_rate_limit  = 25
  }
}

resource "aws_lambda_permission" "api" {
  statement_id  = "AllowApiGateway"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.fn["api"].function_name
  principal     = "apigateway.amazonaws.com"
  source_arn    = "${aws_apigatewayv2_api.api.execution_arn}/*/*"
}

# ---------- compute ----------
data "archive_file" "code" {
  type        = "zip"
  source_dir  = "${path.module}/../../src"
  output_path = "${path.module}/build/attesta.zip"
  excludes    = ["**/__pycache__/**", "**/*.egg-info/**"]
}

resource "aws_cloudwatch_log_group" "fn" {
  for_each          = local.functions
  name              = "/aws/lambda/${var.name_prefix}-${each.key}"
  retention_in_days = 30
}

resource "aws_lambda_function" "fn" {
  for_each         = local.functions
  function_name    = "${var.name_prefix}-${each.key}"
  role             = each.value.role
  runtime          = "python3.12"
  handler          = each.value.handler
  filename         = data.archive_file.code.output_path
  source_code_hash = data.archive_file.code.output_base64sha256
  timeout          = each.value.timeout
  memory_size      = each.value.memory
  environment { variables = local.env }
  depends_on = [aws_cloudwatch_log_group.fn]
}

# ---------- exposure scanner (optional: needs a container image, see infra/scanner) ----------
resource "aws_ecr_repository" "scanner" {
  name                 = "${var.name_prefix}-scanner"
  image_tag_mutability = "IMMUTABLE"
  image_scanning_configuration {
    scan_on_push = true
  }
}

resource "aws_cloudwatch_log_group" "scanner" {
  count             = local.scanner_on ? 1 : 0
  name              = "/aws/lambda/${var.name_prefix}-scanner"
  retention_in_days = 30
}

resource "aws_lambda_function" "scanner" {
  count         = local.scanner_on ? 1 : 0
  function_name = "${var.name_prefix}-scanner"
  role          = aws_iam_role.scanner[0].arn
  package_type  = "Image"
  image_uri     = var.scanner_image_uri
  timeout       = 900
  memory_size   = 1024
  environment { variables = merge(local.env, { TEMPLATES_DIR = "/opt/templates" }) }
  depends_on = [aws_cloudwatch_log_group.scanner]
}

resource "aws_cloudwatch_event_rule" "daily_scan" {
  count               = local.scanner_on ? 1 : 0
  name                = "${var.name_prefix}-daily-scan"
  schedule_expression = "cron(0 3 * * ? *)"
}

resource "aws_cloudwatch_event_target" "daily_scan" {
  count = local.scanner_on ? 1 : 0
  rule  = aws_cloudwatch_event_rule.daily_scan[0].name
  arn   = aws_lambda_function.scanner[0].arn
  input = "{\"mode\":\"daily\"}"
}

resource "aws_lambda_permission" "daily_scan" {
  count         = local.scanner_on ? 1 : 0
  statement_id  = "AllowEventBridge"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.scanner[0].function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.daily_scan[0].arn
}

resource "aws_cloudwatch_event_rule" "hourly" {
  name                = "${var.name_prefix}-hourly"
  schedule_expression = "rate(1 hour)"
}

resource "aws_cloudwatch_event_target" "scan" {
  rule = aws_cloudwatch_event_rule.hourly.name
  arn  = aws_lambda_function.fn["scan"].arn
}

resource "aws_cloudwatch_event_target" "feeds" {
  rule = aws_cloudwatch_event_rule.hourly.name
  arn  = aws_lambda_function.fn["feeds"].arn
}

resource "aws_lambda_permission" "feeds" {
  statement_id  = "AllowEventBridge"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.fn["feeds"].function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.hourly.arn
}

resource "aws_lambda_permission" "scan" {
  statement_id  = "AllowEventBridge"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.fn["scan"].function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.hourly.arn
}

output "site_url" { value = local.site_url }
output "scanner_repository_url" { value = aws_ecr_repository.scanner.repository_url }
output "sign_in_note" { value = "An invitation with a temporary password is emailed to the admin address." }
