/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package tfeval

import (
	"encoding/json"
	"strings"

	"github.com/zclconf/go-cty/cty"
	"github.com/zclconf/go-cty/cty/convert"
)

const (
	providerVerAWS6          = "hashicorp/aws@6"
	providerVerGoogle6       = "hashicorp/google@6"
	providerVerAzureRM3      = "hashicorp/azurerm@3"
	providerVerAzureRM4      = "hashicorp/azurerm@4"
	providerVerDatabricks    = "databricks/databricks@1"
	providerVerAlicloud2     = "aliyun/alicloud@2"
	providerVerNifcloud1     = "nifcloud/nifcloud@1"
	providerVerTencentcloud1 = "tencentcloudstack/tencentcloud@1"
	providerVerKubernetes3   = "hashicorp/kubernetes@3"
	factAttrEncrypted        = "encrypted"
	factAttrMapPublicIP      = "map_public_ip_on_launch"
	factAttrHTTPSOnly        = "https_traffic_only_enabled"
	factAttrEnableHTTPS      = "enable_https_traffic_only"
	factBoolTrueStr          = "true"
	factBoolFalseStr         = "false"
	factSiteConfigMinTLS     = "site_config.min_tls_version"
	factSiteConfigCanonTL    = "site_config.minimum_tls_version"
	factSiteConfigHTTP2      = "site_config.http2_enabled"

	factAttrPublicNetworkAccess = "public_network_access_enabled"
	factAttrPubliclyAccessible  = "publicly_accessible"
)

// ProviderFactSpec defines versioned provider facts owned by the scanner
// rather than individual rules. Attribute types come from the provider
// schemas (provider_schemas.go); these are the facts a schema does not carry:
//   - BoolAttrs: booleans of attributes the embedded schemas no longer declare,
//     such as deprecated names that AttrAliases maps.
//   - AttrAliases: deprecated-to-canonical attribute renames within a resource or
//     nested block so rules only check the canonical name.
//   - Defaults: the value the provider plans for an omitted attribute, so HCL
//     reads like Plan JSON, which materializes it.
//   - UnknownWhenOmitted: attributes the provider decides at apply when they
//     are omitted (from account or source settings, or its API), so a Plan
//     shows them as unknown.
//   - ConditionalDefaults: defaults that depend on other attributes of the
//     same block (see ConditionalDefault).
//
// A Defaults or UnknownWhenOmitted key, and a ConditionalDefault Path, is a
// top-level attribute name ("encrypted") or a dotted path to an attribute of a
// nested block ("settings.metrics_enabled"). A nested one applies inside each
// written element of the block: it never creates a block, and it skips an
// element that is unknown. A block a dynamic block generates counts as written.
type ProviderFactSpec struct {
	ProviderVersion     string
	BoolAttrs           map[string]bool
	AttrAliases         map[string]string
	Defaults            map[string]any
	UnknownWhenOmitted  []string
	ConditionalDefaults []ConditionalDefault
}

// ConditionalDefault is a provider default that depends on other attributes
// of the block holding it: Value fills the omitted attribute at Path in each
// written element of the block where every condition of When holds.
//
// The entries apply after Defaults and UnknownWhenOmitted, in order, so a
// condition reads its attribute as written, or as Defaults or an earlier entry
// materialized it: an omitted attribute with a default of its own is tested
// at that default. When a condition cannot be known (its attribute is unknown),
// the omitted attribute is unknown; when one does not hold, it stays absent.
type ConditionalDefault struct {
	Path  string
	Value any
	When  []DefaultCondition
}

// DefaultCondition tests the attribute Attr of the block holding a
// conditional default.
type DefaultCondition struct {
	Attr  string
	Op    DefaultConditionOp
	Value any
}

// DefaultConditionOp is the test a DefaultCondition makes.
type DefaultConditionOp int

const (
	// ConditionEquals holds when the attribute is known and equals Value.
	ConditionEquals DefaultConditionOp = iota
	// ConditionAbsent holds when the attribute is omitted or null and has no
	// default.
	ConditionAbsent
)

var (
	azureFuncAppV3Facts = ProviderFactSpec{
		ProviderVersion: providerVerAzureRM3,
		AttrAliases:     map[string]string{factSiteConfigMinTLS: factSiteConfigCanonTL},
	}
	azureFuncAppV4Facts = ProviderFactSpec{
		ProviderVersion: providerVerAzureRM4,
		AttrAliases:     map[string]string{factSiteConfigMinTLS: factSiteConfigCanonTL},
	}
	azureMSSQLExtendedAuditingPolicyFacts = ProviderFactSpec{
		ProviderVersion: providerVerAzureRM4,
		Defaults:        map[string]any{"enabled": true},
	}
	// The function apps: the aliases of their slots, and the defaults verified
	// on the apps.
	// ftps_state is unknown in a Plan when omitted; the provider documents its
	// default, AllAllowed.
	azureFunctionAppFacts = ProviderFactSpec{
		ProviderVersion: providerVerAzureRM3,
		AttrAliases:     map[string]string{factSiteConfigMinTLS: factSiteConfigCanonTL},
		Defaults: map[string]any{
			factSiteConfigHTTP2:      false,
			"site_config.ftps_state": "AllAllowed",
		},
	}
	azureLinuxWindowsFunctionAppFacts = ProviderFactSpec{
		ProviderVersion: providerVerAzureRM4,
		AttrAliases:     map[string]string{factSiteConfigMinTLS: factSiteConfigCanonTL},
		Defaults: map[string]any{
			"client_certificate_mode": "Optional",
			factSiteConfigHTTP2:       false,
			"site_config.ftps_state":  "Disabled",
		},
	}
	azureWebAppFacts = ProviderFactSpec{
		ProviderVersion: providerVerAzureRM4,
		Defaults: map[string]any{
			"client_certificate_enabled": false,
			"https_only":                 false,
			factSiteConfigHTTP2:          false,
		},
	}
	// aws_alb_listener is the former name of aws_lb_listener.
	awsLBListenerFacts = ProviderFactSpec{
		ProviderVersion: providerVerAWS6,
		Defaults:        map[string]any{"default_action.redirect.protocol": "#{protocol}"},
	}
	// aws_alb is the former name of aws_lb: one implementation. internal is
	// unknown in a Plan when omitted, but the provider documents its default
	// (false: internet-facing) whatever else is set.
	awsLBFacts = ProviderFactSpec{
		ProviderVersion: providerVerAWS6,
		Defaults: map[string]any{
			"internal":                   false,
			"load_balancer_type":         "application",
			"drop_invalid_header_fields": false,
			"enable_deletion_protection": false,
		},
	}
)

// tencentNoServiceTemplate holds on a tencentcloud_security_group_rule_set
// rule without a service template.
var tencentNoServiceTemplate = []DefaultCondition{
	{Attr: "service_template_id", Op: ConditionAbsent},
	{Attr: "service_template_group", Op: ConditionAbsent},
}

// providerFacts holds versioned aliases and hand-written shared provider
// defaults, each checked against the provider's documentation or real plans.
// Attribute types, the schema-typed ones included, come from the provider
// schemas (provider_schemas.json.gz, written by gen_provider_facts.go).
var providerFacts = withKubernetesFacts(map[string]ProviderFactSpec{
	"aws_alb":              awsLBFacts,
	"aws_lb":               awsLBFacts,
	"aws_alb_listener":     awsLBListenerFacts,
	"aws_lb_listener":      awsLBListenerFacts,
	"aws_athena_workgroup": {ProviderVersion: providerVerAWS6},
	"aws_dynamodb_table":   {ProviderVersion: providerVerAWS6},
	"aws_elasticache_replication_group": {
		ProviderVersion: providerVerAWS6,
		// transit_encryption_enabled is unknown in a Plan when omitted; the
		// ElastiCache API documents its default, false.
		Defaults: map[string]any{
			"transit_encryption_enabled": false,
		},
		// engine and at_rest_encryption_enabled are unknown in a Plan when
		// omitted. The provider documents engine's default, redis, and creates
		// a group outside a global datastore with it (a member of one takes
		// the datastore's engine), and documents at_rest_encryption_enabled's,
		// false with redis and true with valkey. The schema types
		// at_rest_encryption_enabled as a string.
		ConditionalDefaults: []ConditionalDefault{
			{Path: "engine", Value: "redis", When: []DefaultCondition{
				{Attr: "global_replication_group_id", Op: ConditionAbsent},
			}},
			{Path: "at_rest_encryption_enabled", Value: factBoolFalseStr, When: []DefaultCondition{
				{Attr: "engine", Op: ConditionEquals, Value: "redis"},
			}},
			{Path: "at_rest_encryption_enabled", Value: factBoolTrueStr, When: []DefaultCondition{
				{Attr: "engine", Op: ConditionEquals, Value: "valkey"},
			}},
		},
	},
	"aws_elasticsearch_domain": {
		ProviderVersion: providerVerAWS6,
		Defaults: map[string]any{
			"log_publishing_options.enabled": true,
		},
	},
	"aws_instance": {
		ProviderVersion: providerVerAWS6,
		Defaults: map[string]any{
			"metadata_options.http_endpoint": "enabled",
		},
	},
	"aws_db_instance": {
		ProviderVersion: providerVerAWS6,
		Defaults:        map[string]any{"auto_minor_version_upgrade": true},
	},
	"aws_ebs_encryption_by_default": {
		ProviderVersion: providerVerAWS6,
		Defaults:        map[string]any{"enabled": true},
	},
	"aws_guardduty_detector": {
		ProviderVersion: providerVerAWS6,
		Defaults:        map[string]any{"enable": true},
	},
	"aws_organizations_organization": {
		ProviderVersion: providerVerAWS6,
		Defaults:        map[string]any{"feature_set": "ALL"},
	},
	"aws_neptune_cluster_instance": {
		ProviderVersion: providerVerAWS6,
		Defaults:        map[string]any{factAttrPubliclyAccessible: false},
	},
	// engine is unset when a replication group is given: the group decides it.
	"aws_elasticache_cluster": {
		ProviderVersion:    providerVerAWS6,
		UnknownWhenOmitted: []string{"engine"},
	},
	"aws_mq_broker": {
		ProviderVersion: providerVerAWS6,
		// aws@6 types logs.audit as a string. Terraform plans logs.general and
		// logs.audit null when omitted, so neither has a default.
		BoolAttrs: map[string]bool{"logs.audit": true},
	},
	"aws_opensearch_domain": {ProviderVersion: providerVerAWS6},
	"aws_subnet": {
		ProviderVersion: providerVerAWS6,
		Defaults:        map[string]any{factAttrMapPublicIP: false},
	},
	"aws_redshift_cluster": {
		// aws@6 types encrypted as a string. Its defaults changed in v6 (new
		// clusters are encrypted, and publicly_accessible is false) and the
		// scanner applies facts whatever the provider version, so both stay
		// absent when omitted, as in v5.
		ProviderVersion: providerVerAWS6,
		BoolAttrs:       map[string]bool{factAttrEncrypted: true},
		Defaults: map[string]any{
			"port": 5439,
		},
	},
	"aws_ebs_volume": {
		// Account encryption by default, or an encrypted source snapshot, decides.
		ProviderVersion:    providerVerAWS6,
		UnknownWhenOmitted: []string{factAttrEncrypted},
	},
	// A Plan leaves first_on_demand null when omitted; the provider documents
	// its default on AWS, 0, and the Clusters API its default on Azure, 1.
	"databricks_cluster": {
		ProviderVersion: providerVerDatabricks,
		Defaults: map[string]any{
			"aws_attributes.first_on_demand":   0,
			"azure_attributes.first_on_demand": 1,
		},
	},
	"google_compute_firewall": {
		// direction is unknown in a Plan when omitted; the provider documents its
		// default, INGRESS.
		ProviderVersion: providerVerGoogle6,
		Defaults:        map[string]any{"direction": "INGRESS"},
	},
	"google_compute_instance": {
		ProviderVersion: providerVerGoogle6,
		Defaults:        map[string]any{"can_ip_forward": false},
	},
	"google_compute_ssl_policy": {
		ProviderVersion: providerVerGoogle6,
		Defaults:        map[string]any{"min_tls_version": "TLS_1_0"},
	},
	"google_container_cluster": {
		ProviderVersion: providerVerGoogle6,
		Defaults:        map[string]any{"enable_shielded_nodes": true},
		// networking_mode is unknown in a Plan when omitted: the provider sets
		// VPC_NATIVE at create only without a cluster_ipv4_cidr, and the API decides
		// with one.
		UnknownWhenOmitted: []string{"networking_mode"},
	},
	"google_container_node_pool": {
		ProviderVersion: providerVerGoogle6,
		Defaults:        map[string]any{"management.auto_upgrade": true},
	},
	"google_project": {
		ProviderVersion: providerVerGoogle6,
		Defaults:        map[string]any{"auto_create_network": true},
	},
	// ssl_mode is unknown in a Plan when omitted; the Cloud SQL Admin API
	// documents its default, ALLOW_UNENCRYPTED_AND_ENCRYPTED.
	"google_sql_database_instance": {
		ProviderVersion: providerVerGoogle6,
		Defaults: map[string]any{
			"settings.ip_configuration.ipv4_enabled": true,
			"settings.ip_configuration.ssl_mode":     "ALLOW_UNENCRYPTED_AND_ENCRYPTED",
		},
	},
	"google_storage_bucket": {
		// The provider sends uniform_bucket_level_access = false for a bucket that
		// omits it; under the organization policy constraint
		// storage.uniformBucketLevelAccess that create fails, so an applied bucket
		// that omits it has it disabled.
		ProviderVersion: providerVerGoogle6,
		Defaults:        map[string]any{"force_destroy": false, "uniform_bucket_level_access": false},
	},
	"azurerm_storage_account": {
		ProviderVersion: providerVerAzureRM4,
		BoolAttrs:       map[string]bool{factAttrEnableHTTPS: true},
		AttrAliases:     map[string]string{factAttrEnableHTTPS: factAttrHTTPSOnly},
		Defaults: map[string]any{
			factAttrHTTPSOnly:           true,
			factAttrPublicNetworkAccess: true,
		},
	},
	"azurerm_function_app":              azureFunctionAppFacts,
	"azurerm_function_app_slot":         azureFuncAppV3Facts,
	"azurerm_linux_function_app":        azureLinuxWindowsFunctionAppFacts,
	"azurerm_linux_function_app_slot":   azureFuncAppV4Facts,
	"azurerm_windows_function_app":      azureLinuxWindowsFunctionAppFacts,
	"azurerm_windows_function_app_slot": azureFuncAppV4Facts,
	"aws_apigatewayv2_stage": {
		ProviderVersion: providerVerAWS6,
		// logging_level is unknown in a Plan when omitted; the provider documents
		// its default, OFF.
		Defaults: map[string]any{
			"default_route_settings.detailed_metrics_enabled": false,
			"default_route_settings.logging_level":            "OFF",
		},
	},
	"aws_cloudformation_stack_set_instance": {
		ProviderVersion: providerVerAWS6,
		Defaults: map[string]any{
			"retain_stack": false,
		},
	},
	"aws_cloudfront_distribution": {
		ProviderVersion: providerVerAWS6,
		Defaults: map[string]any{
			"viewer_certificate.minimum_protocol_version": "TLSv1",
		},
	},
	"aws_cloudtrail": {
		ProviderVersion: providerVerAWS6,
		Defaults: map[string]any{
			"enable_logging":                 true,
			"include_global_service_events":  true,
			"enable_log_file_validation":     false,
			"is_multi_region_trail":          false,
			"event_selector.read_write_type": "All",
		},
	},
	"aws_cognito_user_pool": {
		ProviderVersion: providerVerAWS6,
		Defaults: map[string]any{
			"mfa_configuration": "OFF",
		},
	},
	"aws_config_configuration_aggregator": {
		ProviderVersion: providerVerAWS6,
		Defaults: map[string]any{
			"account_aggregation_source.all_regions":      false,
			"organization_aggregation_source.all_regions": false,
		},
	},
	"aws_dax_cluster": {
		ProviderVersion: providerVerAWS6,
		Defaults: map[string]any{
			"server_side_encryption.enabled": false,
		},
	},
	"aws_dms_endpoint": {
		// ssl_mode is unknown in a Plan when omitted; the provider documents its
		// default, none.
		ProviderVersion: providerVerAWS6,
		Defaults: map[string]any{
			"ssl_mode": "none",
		},
	},
	"aws_ecr_repository": {
		ProviderVersion: providerVerAWS6,
		Defaults: map[string]any{
			"encryption_configuration.encryption_type": "AES256",
			"image_tag_mutability":                     "MUTABLE",
		},
	},
	"aws_ecs_task_definition": {
		ProviderVersion: providerVerAWS6,
		Defaults: map[string]any{
			"volume.efs_volume_configuration.transit_encryption": "",
		},
	},
	"aws_efs_file_system": {
		// The default of encrypted changed in v6 (new file systems are
		// encrypted). The scanner applies facts whatever the provider version,
		// so encrypted stays absent when omitted, as in v5.
		ProviderVersion: providerVerAWS6,
	},
	"aws_globalaccelerator_accelerator": {
		ProviderVersion: providerVerAWS6,
		Defaults: map[string]any{
			"attributes.flow_logs_enabled": false,
		},
	},
	"aws_glue_security_configuration": {
		ProviderVersion: providerVerAWS6,
		Defaults: map[string]any{
			"encryption_configuration.cloudwatch_encryption.cloudwatch_encryption_mode":       "DISABLED",
			"encryption_configuration.job_bookmarks_encryption.job_bookmarks_encryption_mode": "DISABLED",
			"encryption_configuration.s3_encryption.s3_encryption_mode":                       "DISABLED",
		},
	},
	"azurerm_mssql_database_extended_auditing_policy": azureMSSQLExtendedAuditingPolicyFacts,
	"azurerm_mssql_server_extended_auditing_policy":   azureMSSQLExtendedAuditingPolicyFacts,
	"azurerm_app_service": {
		ProviderVersion: providerVerAzureRM4,
		Defaults: map[string]any{
			"client_cert_enabled": false,
			"https_only":          false,
			factSiteConfigHTTP2:   false,
		},
	},
	"azurerm_linux_web_app":   azureWebAppFacts,
	"azurerm_windows_web_app": azureWebAppFacts,
	"azurerm_monitor_log_profile": {
		ProviderVersion: providerVerAzureRM3,
		Defaults: map[string]any{
			"retention_policy.days": 0,
		},
	},
	"azurerm_mssql_server": {
		ProviderVersion: providerVerAzureRM4,
		Defaults:        map[string]any{factAttrPublicNetworkAccess: true},
	},
	"azurerm_mssql_server_security_alert_policy": {
		ProviderVersion: providerVerAzureRM4,
		Defaults:        map[string]any{"email_account_admins": false},
	},
	"azurerm_mysql_server": {
		ProviderVersion: providerVerAzureRM3,
		Defaults:        map[string]any{factAttrPublicNetworkAccess: true},
	},
	// public_network_access is unknown in a Plan when omitted. The provider
	// documents that Azure enables it unless the server is VNet-integrated,
	// with a delegated_subnet_id. The VNet-integrated case, Disabled, is left
	// out: a delegated subnet is almost always a reference, unknown before
	// apply.
	"azurerm_mysql_flexible_server": {
		ProviderVersion: providerVerAzureRM4,
		ConditionalDefaults: []ConditionalDefault{
			{Path: "public_network_access", Value: "Enabled", When: []DefaultCondition{
				{Attr: "delegated_subnet_id", Op: ConditionAbsent},
			}},
		},
	},
	"azurerm_postgresql_server": {
		ProviderVersion: providerVerAzureRM4,
		Defaults:        map[string]any{"geo_redundant_backup_enabled": false},
	},
	"azurerm_search_service": {
		ProviderVersion: providerVerAzureRM4,
		Defaults:        map[string]any{factAttrPublicNetworkAccess: true},
	},
	"azurerm_kubernetes_cluster": {
		ProviderVersion: providerVerAzureRM4,
		Defaults: map[string]any{
			"default_node_pool.os_disk_type": "Managed",
			"private_cluster_enabled":        false,
		},
		// network_policy is unknown in a Plan when omitted. AKS documents that
		// the Cilium data plane enforces network policy itself, replacing any
		// other engine. With the azure data plane, the API leaves network
		// policy off ("none"), which the provider reads back as "": no fact.
		ConditionalDefaults: []ConditionalDefault{
			{Path: "network_profile.network_policy", Value: "cilium", When: []DefaultCondition{
				{Attr: "network_data_plane", Op: ConditionEquals, Value: "cilium"},
			}},
		},
	},
	"aws_s3_bucket_public_access_block": {
		ProviderVersion: providerVerAWS6,
		Defaults: map[string]any{
			"block_public_acls":       false,
			"block_public_policy":     false,
			"ignore_public_acls":      false,
			"restrict_public_buckets": false,
		},
	},
	"aws_sagemaker_notebook_instance": {
		ProviderVersion: providerVerAWS6,
		Defaults: map[string]any{
			"direct_internet_access": "Enabled",
		},
	},
	"aws_vpc_endpoint": {
		ProviderVersion: providerVerAWS6,
		Defaults: map[string]any{
			"vpc_endpoint_type": "Gateway",
		},
	},
	"aws_workspaces_workspace": {
		ProviderVersion: providerVerAWS6,
		Defaults: map[string]any{
			"root_volume_encryption_enabled": false,
			"user_volume_encryption_enabled": false,
		},
	},
	"aws_iam_account_password_policy": {
		// max_password_age and password_reuse_prevention are unknown in a Plan when
		// omitted, and so are require_lowercase_characters, require_numbers,
		// require_symbols and require_uppercase_characters: the IAM API documents
		// their defaults (UpdateAccountPasswordPolicy): passwords never expire (0),
		// no reuse prevention (0), and the provider sends false for each character
		// class that is omitted. minimum_password_length is planned as 6 when omitted.
		ProviderVersion: providerVerAWS6,
		Defaults: map[string]any{
			"allow_users_to_change_password": true,
			"max_password_age":               0,
			"minimum_password_length":        6,
			"password_reuse_prevention":      0,
			"require_lowercase_characters":   false,
			"require_numbers":                false,
			"require_symbols":                false,
			"require_uppercase_characters":   false,
		},
	},
	"data.aws_iam_policy_document": {
		ProviderVersion: providerVerAWS6,
		Defaults: map[string]any{
			"statement.effect": "Allow",
		},
	},
	"aws_kinesis_firehose_delivery_stream": {
		ProviderVersion: providerVerAWS6,
		Defaults: map[string]any{
			"server_side_encryption.enabled": false,
		},
	},
	"aws_kinesis_stream": {
		ProviderVersion: providerVerAWS6,
		Defaults: map[string]any{
			"encryption_type": "NONE",
		},
	},
	"aws_kms_key": {
		ProviderVersion: providerVerAWS6,
		Defaults: map[string]any{
			"customer_master_key_spec": "SYMMETRIC_DEFAULT",
			"enable_key_rotation":      false,
			"is_enabled":               true,
		},
	},
	"aws_launch_configuration": {
		// http_endpoint is unknown in a Plan when omitted; the Auto Scaling API
		// documents its default, enabled (InstanceMetadataOptions). Account EBS
		// encryption by default, or the AMI's encrypted snapshot, decides encrypted.
		ProviderVersion: providerVerAWS6,
		Defaults: map[string]any{
			"metadata_options.http_endpoint": "enabled",
		},
		UnknownWhenOmitted: []string{
			"ebs_block_device.encrypted",
			"root_block_device.encrypted",
		},
	},
	"aws_launch_template": {
		// http_endpoint is unknown in a Plan when omitted; the provider documents
		// its default, enabled.
		ProviderVersion: providerVerAWS6,
		Defaults: map[string]any{
			"metadata_options.http_endpoint": "enabled",
		},
	},
	"aws_neptune_cluster": {
		// iam_database_authentication_enabled is planned null when omitted, so it
		// has no default. storage_encrypted's default, false, is the Neptune API's
		// (CreateDBCluster).
		ProviderVersion: providerVerAWS6,
		Defaults: map[string]any{
			"storage_encrypted": false,
		},
	},
	"aws_rds_cluster": {
		// backup_retention_period is unknown in a Plan when omitted; the provider
		// and the RDS API document its default, 1 day.
		ProviderVersion: providerVerAWS6,
		Defaults: map[string]any{
			"backup_retention_period": 1,
			"engine_mode":             "provisioned",
		},
	},
	// A Plan leaves these unknown when omitted; the provider or the
	// ActionTrail API documents each default.
	"alicloud_ram_security_preference": {
		// The provider documents mfa_operation_for_login's default,
		// "independent": MFA only for users who enabled it.
		ProviderVersion: providerVerAlicloud2,
		Defaults:        map[string]any{"mfa_operation_for_login": "independent"},
	},
	"alicloud_actiontrail_trail": {
		ProviderVersion: providerVerAlicloud2,
		Defaults: map[string]any{
			"event_rw":     "All",
			"trail_region": "All",
		},
	},
	// A Plan leaves these unknown or null when omitted; the provider
	// documents each default.
	"alicloud_db_instance": {
		ProviderVersion: providerVerAlicloud2,
		Defaults: map[string]any{
			"sql_collector_status":       "Disabled",
			"sql_collector_config_value": 30,
		},
	},
	// automatic_rotation is unknown in a Plan when omitted; the provider
	// documents its default, Disabled.
	// key_state is the former name of status: the provider reads both from
	// the key's state. is_enabled is unknown in a Plan when omitted; the
	// provider reads it back as true for an Enabled key and false otherwise.
	// status's own default, Enabled (documented), is the is_enabled default
	// without a status: status is not materialized, since a written
	// is_enabled decides it.
	"alicloud_kms_key": {
		ProviderVersion: providerVerAlicloud2,
		AttrAliases:     map[string]string{"key_state": "status"},
		Defaults: map[string]any{
			"automatic_rotation": "Disabled",
		},
		ConditionalDefaults: []ConditionalDefault{
			{Path: "is_enabled", Value: true, When: []DefaultCondition{{Attr: "status", Op: ConditionAbsent}}},
			{Path: "is_enabled", Value: true, When: []DefaultCondition{{Attr: "status", Op: ConditionEquals, Value: "Enabled"}}},
			{Path: "is_enabled", Value: false, When: []DefaultCondition{{Attr: "status", Op: ConditionEquals, Value: "Disabled"}}},
			{Path: "is_enabled", Value: false, When: []DefaultCondition{{Attr: "status", Op: ConditionEquals, Value: "PendingDeletion"}}},
		},
	},
	// A Plan leaves data_disks.encrypted null when omitted; the provider
	// documents its default, false.
	"alicloud_launch_template": {
		ProviderVersion: providerVerAlicloud2,
		Defaults: map[string]any{
			"data_disks.encrypted": false,
		},
	},
	"alicloud_log_store": {
		ProviderVersion: providerVerAlicloud2,
		Defaults: map[string]any{
			"retention_period": 30,
		},
	},
	// encrypt_type is unknown in a Plan when omitted; the provider documents
	// its default, 0 (not encrypted).
	"alicloud_nas_file_system": {
		ProviderVersion: providerVerAlicloud2,
		Defaults: map[string]any{
			"encrypt_type": 0,
		},
	},
	"alicloud_ram_account_password_policy": {
		ProviderVersion: providerVerAlicloud2,
		// The require_* defaults are documented as true.
		Defaults: map[string]any{
			"require_numbers":              true,
			"require_symbols":              true,
			"require_lowercase_characters": true,
			"require_uppercase_characters": true,
			"max_password_age":             0,
			"minimum_password_length":      12,
			"password_reuse_prevention":    0,
		},
	},
	// A Plan leaves retain_stacks null when omitted; the provider documents
	// its default, false.
	"alicloud_ros_stack_instance": {
		ProviderVersion: providerVerAlicloud2,
		Defaults: map[string]any{
			"retain_stacks": false,
		},
	},
	// The provider documents the default of long_term_support, false.
	"data.databricks_spark_version": {
		ProviderVersion: providerVerDatabricks,
		Defaults: map[string]any{
			"long_term_support": false,
		},
	},
	"nifcloud_db_instance": {
		ProviderVersion: providerVerNifcloud1,
		Defaults: map[string]any{
			"publicly_accessible": true,
		},
	},
	// protocol and port of an ingress rule are unknown in a Plan when omitted;
	// the provider documents their defaults, all protocols and all ports,
	// for a rule without a service template, which replaces both.
	"tencentcloud_security_group_rule_set": {
		ProviderVersion: providerVerTencentcloud1,
		ConditionalDefaults: []ConditionalDefault{
			{Path: "ingress.protocol", Value: "ALL", When: tencentNoServiceTemplate},
			{Path: "ingress.port", Value: "ALL", When: tencentNoServiceTemplate},
		},
	},
	"tencentcloud_mysql_instance": {
		ProviderVersion: providerVerTencentcloud1,
		Defaults: map[string]any{
			"internet_service": 0,
			"intranet_port":    3306,
		},
	},
	// The provider documents allocate_public_ip's default, false, and its create
	// sends the monitor flag as the negation of disable_monitor_service.
	"tencentcloud_instance": {
		ProviderVersion: providerVerTencentcloud1,
		Defaults: map[string]any{
			"allocate_public_ip":      false,
			"disable_monitor_service": false,
		},
	},
})

// kubernetesNamespacedTypes are the Kubernetes types whose metadata.namespace
// the provider plans as "default" when it is omitted.
var kubernetesNamespacedTypes = []string{
	"kubernetes_config_map",
	"kubernetes_cron_job",
	"kubernetes_cron_job_v1",
	"kubernetes_daemon_set_v1",
	"kubernetes_daemonset",
	"kubernetes_deployment",
	"kubernetes_deployment_v1",
	"kubernetes_ingress",
	"kubernetes_job",
	"kubernetes_job_v1",
	"kubernetes_pod",
	"kubernetes_pod_v1",
	"kubernetes_replication_controller",
	"kubernetes_replication_controller_v1",
	"kubernetes_role",
	"kubernetes_role_binding",
	"kubernetes_secret",
	"kubernetes_service",
	"kubernetes_service_account",
	"kubernetes_stateful_set",
	"kubernetes_stateful_set_v1",
}

// KubernetesPodSpecPaths are the paths of the pod spec of each Kubernetes
// workload resource type.
var KubernetesPodSpecPaths = map[string][]any{
	"kubernetes_cron_job":                  {"spec", 0, "job_template", 0, "spec", 0, "template", 0, "spec", 0},
	"kubernetes_cron_job_v1":               {"spec", 0, "job_template", 0, "spec", 0, "template", 0, "spec", 0},
	"kubernetes_daemonset":                 {"spec", 0, "template", 0, "spec", 0},
	"kubernetes_daemon_set_v1":             {"spec", 0, "template", 0, "spec", 0},
	"kubernetes_deployment":                {"spec", 0, "template", 0, "spec", 0},
	"kubernetes_deployment_v1":             {"spec", 0, "template", 0, "spec", 0},
	"kubernetes_job":                       {"spec", 0, "template", 0, "spec", 0},
	"kubernetes_job_v1":                    {"spec", 0, "template", 0, "spec", 0},
	"kubernetes_pod":                       {"spec", 0},
	"kubernetes_pod_v1":                    {"spec", 0},
	"kubernetes_replication_controller":    {"spec", 0, "template", 0, "spec", 0},
	"kubernetes_replication_controller_v1": {"spec", 0, "template", 0, "spec", 0},
	"kubernetes_stateful_set":              {"spec", 0, "template", 0, "spec", 0},
	"kubernetes_stateful_set_v1":           {"spec", 0, "template", 0, "spec", 0},
}

// kubernetesPodSpecDefaults are the defaults of a pod spec, relative to it,
// that the provider plans or the Kubernetes API documents. host_ipc,
// host_network and host_pid are unknown in a Plan of a replication controller
// when omitted; the API documents their default, false.
var kubernetesPodSpecDefaults = map[string]any{
	"host_ipc":                        false,
	"host_network":                    false,
	"host_pid":                        false,
	"automount_service_account_token": true,
	"container.security_context.read_only_root_filesystem":      false,
	"init_container.security_context.read_only_root_filesystem": false,
	"container.volume_mount.read_only":                          false,
	"init_container.volume_mount.read_only":                     false,
}

// blockPathKey is the dotted Defaults key of a block path: its keys without
// the block indices.
func blockPathKey(path []any) string {
	keys := make([]string, 0, len(path))
	for _, seg := range path {
		if key, ok := seg.(string); ok {
			keys = append(keys, key)
		}
	}
	return strings.Join(keys, ".")
}

// withKubernetesFacts adds the Kubernetes facts to facts and returns it.
func withKubernetesFacts(facts map[string]ProviderFactSpec) map[string]ProviderFactSpec {
	for _, resType := range kubernetesNamespacedTypes {
		defaults := map[string]any{"metadata.namespace": "default"}
		if specPath, ok := KubernetesPodSpecPaths[resType]; ok {
			spec := blockPathKey(specPath)
			for attr, val := range kubernetesPodSpecDefaults {
				defaults[spec+"."+attr] = val
			}
		}
		if resType == "kubernetes_service_account" {
			defaults["automount_service_account_token"] = true
		}
		facts[resType] = ProviderFactSpec{ProviderVersion: providerVerKubernetes3, Defaults: defaults}
	}
	return facts
}

// IsProviderDefault reports whether a top-level attribute value in attrs
// matches a provider default materialized by ApplyProviderFacts for resType,
// conditional or not.
func IsProviderDefault(resType, attrName string, val any) bool {
	spec, ok := providerFacts[resType]
	if !ok {
		return false
	}
	return spec.hasDefaultValue(attrName, val)
}

// hasDefaultValue reports whether val is the default, or one of the
// conditional defaults, of the Defaults key key.
func (spec *ProviderFactSpec) hasDefaultValue(key string, val any) bool {
	if defVal, hasDef := spec.Defaults[key]; hasDef && factScalarEqual(val, defVal) {
		return true
	}
	for _, cd := range spec.ConditionalDefaults {
		if cd.Path == key && factScalarEqual(val, cd.Value) {
			return true
		}
	}
	return false
}

// IsProviderDefaultAt reports whether val at path, keys and block indices
// (["settings", 0, "level"]), matches a provider default ApplyProviderFacts
// materializes for resType, conditional or not: the Defaults key of path
// without its indices.
func IsProviderDefaultAt(resType string, path []any, val any) bool {
	spec, ok := providerFacts[resType]
	if !ok {
		return false
	}
	keys := make([]string, 0, len(path))
	for _, seg := range path {
		switch v := seg.(type) {
		case string:
			keys = append(keys, v)
		case int:
		default:
			return false
		}
	}
	return spec.hasDefaultValue(strings.Join(keys, "."), val)
}

// AllProviderFacts returns the hand-written provider facts, for parity tests
// and for checking that rules agree with the defaults.
func AllProviderFacts() map[string]ProviderFactSpec {
	out := make(map[string]ProviderFactSpec, len(providerFacts))
	for k, v := range providerFacts {
		out[k] = v
	}
	return out
}

// ApplyProviderFacts normalizes attrs (and aligns unknowns) for resType
// identically across HCL, .tf.json, CDKTF JSON, and Plan JSON. It returns
// unknowns, allocated when a fact marks an attribute unknown and unknowns was
// nil.
//
// A block a dynamic block with unknown for_each generates is evaluated as if it
// exists, so the facts apply to it as to any written block.
func ApplyProviderFacts(resType string, attrs, unknowns map[string]any) map[string]any {
	if attrs == nil {
		return unknowns
	}
	spec, ok := providerFacts[resType]
	if !ok {
		return unknowns
	}
	if len(spec.BoolAttrs) > 0 {
		coerceBoolAttrsInMap("", attrs, spec.BoolAttrs)
	}
	for depPath, canonPath := range spec.AttrAliases {
		mirrorProviderAlias(attrs, unknowns, strings.Split(depPath, "."), strings.Split(canonPath, "."))
	}
	for path, defVal := range spec.Defaults {
		unknowns = fillOmittedAttr(attrs, unknowns, path, func(at, unk map[string]any, name string) map[string]any {
			at[name] = defVal
			return unk
		})
	}
	for _, path := range spec.UnknownWhenOmitted {
		unknowns = fillOmittedAttr(attrs, unknowns, path, func(_, unk map[string]any, name string) map[string]any {
			return markUnknown(unk, name)
		})
	}
	for _, cd := range spec.ConditionalDefaults {
		unknowns = fillOmittedAttr(attrs, unknowns, cd.Path, func(at, unk map[string]any, name string) map[string]any {
			switch cd.state(at, unk) {
			case condTrue:
				at[name] = cd.Value
			case condUnknown:
				return markUnknown(unk, name)
			}
			return unk
		})
	}
	return unknowns
}

// markUnknown marks name unknown in unk, allocating it when nil.
func markUnknown(unk map[string]any, name string) map[string]any {
	if unk == nil {
		unk = make(map[string]any)
	}
	unk[name] = true
	return unk
}

// condState is the outcome of a condition, or of all the conditions of a
// ConditionalDefault, on one block.
type condState int

const (
	// condFalse: the default does not apply.
	condFalse condState = iota
	// condTrue: the default applies.
	condTrue
	// condUnknown: whether the default applies cannot be known.
	condUnknown
)

// state reports whether every condition of cd holds on the block attrs, whose
// unknowns are unknowns. One condition that does not hold makes the state
// false; otherwise a condition that cannot be known makes it unknown.
func (cd *ConditionalDefault) state(attrs, unknowns map[string]any) condState {
	result := condTrue
	for _, cond := range cd.When {
		switch cond.state(attrs, unknowns) {
		case condFalse:
			return condFalse
		case condUnknown:
			result = condUnknown
		}
	}
	return result
}

func (cond DefaultCondition) state(attrs, unknowns map[string]any) condState {
	if unknowns != nil && unknowns[cond.Attr] != nil {
		return condUnknown
	}
	val := attrs[cond.Attr]
	holds := false
	switch cond.Op {
	case ConditionEquals:
		holds = factScalarEqual(val, cond.Value)
	case ConditionAbsent:
		holds = val == nil
	}
	if holds {
		return condTrue
	}
	return condFalse
}

// factScalarEqual reports whether val is the string, bool or number want.
func factScalarEqual(val, want any) bool {
	if wantNum, ok := factNumber(want); ok {
		n, isNum := factNumber(val)
		return isNum && n == wantNum
	}
	switch val.(type) {
	case string, bool:
		return val == want
	default:
		return false
	}
}

// factNumber returns the number an attribute value holds: an int64 or a
// json.Number from HCL, a float64 or a json.Number from JSON.
func factNumber(val any) (float64, bool) {
	switch n := val.(type) {
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case float64:
		return n, true
	case json.Number:
		f, err := n.Float64()
		return f, err == nil
	default:
		return 0, false
	}
}

// omittedAttrFill sets an omitted attribute name in attrs, or marks it in
// unknowns, and returns unknowns, allocated when it was nil.
type omittedAttrFill func(attrs, unknowns map[string]any, name string) map[string]any

// fillOmittedAttr calls fill on each map of attrs that omits the attribute at
// the dotted path: attrs itself for a top-level name, else each written
// element of the nested block. It skips a value or element that is unknown. It
// returns unknowns, allocated when fill marks one and unknowns was nil.
func fillOmittedAttr(attrs, unknowns map[string]any, path string, fill omittedAttrFill) map[string]any {
	return fillOmittedAttrAt(attrs, unknowns, strings.Split(path, "."), fill)
}

func fillOmittedAttrAt(attrs, unknowns map[string]any, segs []string, fill omittedAttrFill) map[string]any {
	if attrs == nil || (unknowns != nil && unknowns[scopedUnknownBlockKey] == true) {
		return unknowns
	}
	name := segs[0]
	var unkChild any
	if unknowns != nil {
		unkChild = unknowns[name]
	}
	if len(segs) == 1 {
		if _, present := attrs[name]; present || unkChild != nil {
			return unknowns
		}
		return fill(attrs, unknowns, name)
	}
	if unkChild == true {
		return unknowns
	}
	var childUnk any
	switch child := attrs[name].(type) {
	case map[string]any:
		unkMap, _ := unkChild.(map[string]any)
		if filled := fillOmittedAttrAt(child, unkMap, segs[1:], fill); filled != nil {
			childUnk = filled
		}
	case []any:
		childUnk = fillOmittedAttrInElems(child, unkChild, segs[1:], fill)
	}
	if childUnk == nil {
		return unknowns
	}
	if unknowns == nil {
		unknowns = make(map[string]any)
	}
	unknowns[name] = childUnk
	return unknowns
}

// fillOmittedAttrInElems applies fillOmittedAttrAt to each known element of a
// block list and returns the list's unknowns: unkParent, or the list extended
// with the element unknowns fill allocated.
func fillOmittedAttrInElems(elems []any, unkParent any, segs []string, fill omittedAttrFill) any {
	unkSlice, _ := unkParent.([]any)
	for i, elem := range elems {
		elemMap, ok := elem.(map[string]any)
		if !ok {
			continue
		}
		var elemUnk any
		if i < len(unkSlice) {
			elemUnk = unkSlice[i]
		}
		if elemUnk == true {
			continue
		}
		elemUnkMap, _ := elemUnk.(map[string]any)
		filled := fillOmittedAttrAt(elemMap, elemUnkMap, segs, fill)
		if filled == nil || elemUnkMap != nil {
			continue
		}
		for len(unkSlice) < len(elems) {
			unkSlice = append(unkSlice, nil)
		}
		unkSlice[i] = filled
	}
	if unkSlice == nil {
		return unkParent
	}
	return unkSlice
}

func coerceBoolAttrsInMap(prefix string, m map[string]any, boolPaths map[string]bool) {
	for k, v := range m {
		full := k
		if prefix != "" {
			full = prefix + "." + k
		}
		if boolPaths[full] {
			if b, ok := coerceTerraformBool(v); ok {
				m[k] = b
				continue
			}
		}
		switch child := v.(type) {
		case map[string]any:
			coerceBoolAttrsInMap(full, child, boolPaths)
		case []any:
			for _, elem := range child {
				if elemMap, ok := elem.(map[string]any); ok {
					coerceBoolAttrsInMap(full, elemMap, boolPaths)
				}
			}
		}
	}
}

// coerceTerraformBool converts a string to a bool as Terraform converts it: the
// strings "true", "1", "false" and "0" only.
func coerceTerraformBool(v any) (val, ok bool) {
	s, isStr := v.(string)
	if !isStr {
		return false, false
	}
	b, err := convert.Convert(cty.StringVal(s), cty.Bool)
	if err != nil || !b.IsKnown() || b.IsNull() {
		return false, false
	}
	return b.True(), true
}

func mirrorProviderAlias(attrs, unknowns map[string]any, depSegs, canonSegs []string) {
	if len(depSegs) == 0 || len(depSegs) != len(canonSegs) {
		return
	}
	if len(depSegs) == 1 {
		mirrorProviderAliasLeaf(attrs, unknowns, depSegs[0], canonSegs[0])
		return
	}
	parentKey := depSegs[0]
	if parentKey != canonSegs[0] {
		return
	}
	var unkParent any
	if unknowns != nil {
		unkParent = unknowns[parentKey]
	}
	switch child := attrs[parentKey].(type) {
	case map[string]any:
		unkMap, _ := unkParent.(map[string]any)
		mirrorProviderAlias(child, unkMap, depSegs[1:], canonSegs[1:])
	case []any:
		mirrorProviderAliasSlice(child, unkParent, depSegs[1:], canonSegs[1:])
	}
}

func mirrorProviderAliasSlice(slice []any, unkParent any, depRest, canonRest []string) {
	unkSlice, _ := unkParent.([]any)
	for i, elem := range slice {
		elemMap, ok := elem.(map[string]any)
		if !ok {
			continue
		}
		var elemUnk map[string]any
		if i < len(unkSlice) {
			elemUnk, _ = unkSlice[i].(map[string]any)
		}
		mirrorProviderAlias(elemMap, elemUnk, depRest, canonRest)
	}
}

func mirrorProviderAliasLeaf(attrs, unknowns map[string]any, depKey, canonKey string) {
	if _, hasCanon := attrs[canonKey]; hasCanon {
		return
	}
	if unknowns != nil && unknowns[canonKey] != nil {
		return
	}
	if val, hasDep := attrs[depKey]; hasDep {
		attrs[canonKey] = val
	}
	if unknowns != nil && unknowns[depKey] != nil {
		unknowns[canonKey] = unknowns[depKey]
	}
}
