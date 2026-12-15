# Omitted attributes that facts.json or facts_exceptions.json covers.

resource "aws_cloudtrail" "t" {
  name           = "conf"
  s3_bucket_name = "conf"
  event_selector {}
}

resource "aws_config_config_rule" "r" {
  name = "conf"
  source {
    owner = "CUSTOM_POLICY"
    custom_policy_details {
      policy_runtime = "guard-2.x.x"
      policy_text    = "rule conf {}"
    }
    source_detail {
      message_type = "ConfigurationItemChangeNotification"
    }
  }
}

resource "aws_config_configuration_aggregator" "account" {
  name = "conf-account"
  account_aggregation_source {
    account_ids = ["123456789012"]
    regions     = ["us-east-1"]
  }
}
