package config

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/test"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseHappyPath(t *testing.T) {
	cfg, err := ParseConfig([]byte(cfgFile))
	assert.NoError(t, err)
	assert.Equal(t, parsedCfgFile, *cfg)
}

func TestParseSchemaVersion(t *testing.T) {
	_, err := ParseConfig([]byte(`iac: {ignore-rules: ["abc"]}`))
	assert.Error(t, err, "Missing schema-version was expected to be rejected")

	_, err = ParseConfig([]byte("schema-version: v1\niac: {ignore-rules: [\"abc\"]}"))
	assert.Error(t, err, "Invalid schema-version was expected to be rejected")

	_, err = ParseConfig([]byte("schema-version: 1.1\niac: {ignore-rules: [\"abc\"]}"))
	assert.Error(t, err, "Invalid schema-version was expected to be rejected")

	cfg, err := ParseConfig([]byte("schema-version: v1.2\niac: {ignore-rules: [\"abc\"]}"))
	assert.NotNil(t, cfg, "The current schema-version should result in parsed IaC config")
	assert.NoError(t, err)

	cfg, err = ParseConfig([]byte("schema-version: v1.0\niac: {ignore-rules: [\"abc\"]}"))
	assert.NotNil(t, cfg, "An old v1.x schema-version should also result in parsed IaC config")
	assert.NoError(t, err)

	_, err = ParseConfig([]byte("schema-version: v1.3\niac: {ignore-rules: [\"abc\"]}"))
	assert.NotNil(t, cfg, "The schema-version with future minor number should result in parsed IaC config")
	assert.NoError(t, err)

	_, err = ParseConfig([]byte("schema-version: v2.1\niac: {ignore-rules: [\"abc\"]}"))
	assert.Error(t, err, "The schema-version with future major number was expected to be rejected")
}

func TestParseUnknownProduct(t *testing.T) {
	_, err := ParseConfig([]byte("schema-version: v1.1\nxinvalid:"))
	assert.Error(t, err, "The unknown product was expected to be rejected")

	_, err = ParseConfig([]byte("schema-version: v1.1\nsca:"))
	assert.NoError(t, err, "Missing iac product was expected to be accepted")

	_, err = ParseConfig([]byte("schema-version: v1.1\nsca:\n  foo: 1\n  bar: 2"))
	assert.NoError(t, err, "Values in another product configuration were expected to be accepted")
}

func TestParseUnknownField(t *testing.T) {
	_, err := ParseConfig([]byte("schema-version: v1.1\niac:\n  xinvalid: abc"))
	assert.Error(t, err, "The unknown field was expected to be rejected")

	_, err = ParseConfig([]byte("schema-version: v1.1\niac:\n  global-config:\n    xinvalid: abc"))
	assert.Error(t, err, "The unknown field was expected to be rejected")
}

func TestUnparseConfig(t *testing.T) {
	b, err := UnparseConfig(&parsedCfgFile)
	assert.NoError(t, err)
	assert.Equal(t, cfgFile, string(b))
}

func TestUnparseConfigV14Fields(t *testing.T) {
	t.Run("config with only-platforms serializes field", func(t *testing.T) {
		cfg := parsedCfgFile
		cfg.OnlyPlatforms = []string{"Terraform"}
		b, err := UnparseConfig(&cfg)
		require.NoError(t, err)
		assert.Contains(t, string(b), "schema-version: v1.4")
		assert.Contains(t, string(b), "only-platforms:")
	})

	t.Run("config with ignore-platforms serializes field", func(t *testing.T) {
		cfg := parsedCfgFile
		cfg.IgnorePlatforms = []string{"Dockerfile"}
		b, err := UnparseConfig(&cfg)
		require.NoError(t, err)
		assert.Contains(t, string(b), "ignore-platforms:")
	})

	t.Run("config with rule-configs serializes fields", func(t *testing.T) {
		sev := "low"
		cfg := parsedCfgFile
		cfg.RuleConfigs = map[string]IacRuleConfig{
			"my-rule": {IgnorePaths: []string{"test/"}, Severity: &sev},
		}
		b, err := UnparseConfig(&cfg)
		require.NoError(t, err)
		assert.Contains(t, string(b), "rule-configs:")
		assert.Contains(t, string(b), "my-rule:")
	})
}

func TestParseUnparseRoundTripV14(t *testing.T) {
	input := `schema-version: v1.4
iac:
  ignore-rules:
    - query1
  global-config:
    only-platforms:
      - Terraform
      - Kubernetes
    ignore-platforms:
      - Dockerfile
  rule-configs:
    terraform-aws-s3-unencrypted:
      ignore-paths:
        - test/
      severity: low
      arguments:
        required_tags:
          - Env
`
	cfg, err := ParseConfig([]byte(input))
	require.NoError(t, err)
	require.NotNil(t, cfg)

	assert.Equal(t, []string{"Terraform", "Kubernetes"}, cfg.OnlyPlatforms)
	assert.Equal(t, []string{"Dockerfile"}, cfg.IgnorePlatforms)
	require.Len(t, cfg.RuleConfigs, 1)
	rc := cfg.RuleConfigs["terraform-aws-s3-unencrypted"]
	assert.Equal(t, []string{"test/"}, rc.IgnorePaths)
	require.NotNil(t, rc.Severity)
	assert.Equal(t, "low", *rc.Severity)
	require.NotNil(t, rc.Arguments)
	assert.Equal(t, []interface {}([]interface {}{"Env"}), rc.Arguments["required_tags"])
}

func TestParsePlanScanning(t *testing.T) {
	t.Run("enabled is accepted", func(t *testing.T) {
		cfg, err := ParseConfig([]byte("schema-version: v1.4\niac:\n  global-config:\n    plan-scanning:\n      enabled: true\n"))
		require.NoError(t, err)
		assert.NotNil(t, cfg)
	})

	t.Run("section alone is accepted", func(t *testing.T) {
		cfg, err := ParseConfig([]byte("schema-version: v1.4\niac:\n  global-config:\n    plan-scanning: {}\n"))
		require.NoError(t, err)
		assert.NotNil(t, cfg)
	})

	t.Run("section does not change the scanner config", func(t *testing.T) {
		cfg, err := ParseConfig([]byte("schema-version: v1.4\niac:\n  ignore-rules: [abc]\n  global-config:\n    plan-scanning:\n      enabled: false\n"))
		require.NoError(t, err)
		assert.Equal(t, IacConfig{IgnoreRules: []string{"abc"}}, *cfg)
	})

	t.Run("unknown key is rejected", func(t *testing.T) {
		_, err := ParseConfig([]byte("schema-version: v1.4\niac:\n  global-config:\n    plan-scanning:\n      xinvalid: true\n"))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "field `xinvalid` is not valid in the `iac.global-config.plan-scanning` section")
	})

	t.Run("non-boolean value is rejected", func(t *testing.T) {
		_, err := ParseConfig([]byte("schema-version: v1.4\niac:\n  global-config:\n    plan-scanning:\n      enabled: sometimes\n"))
		require.Error(t, err)
	})
}

func TestDetectLegacyConfigFormat(t *testing.T) {
	if err := test.ChangeToRepoRoot(); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name    string
		arg     string
		want    string
		wantErr bool
	}{
		{"json", "test/fixtures/config_test/kics.json", "json", false},
		{"json_no_extension", "test/fixtures/config_test/kics.config_json", "json", false},
		{"yaml", "test/fixtures/config_test/kics.yaml", "yaml", false},
		{"yaml_no_extension", "test/fixtures/config_test/kics.config_yaml", "yaml", false},
		{"hcl", "test/fixtures/config_test/kics.hcl", "hcl", false},
		{"hcl_no_extension", "test/fixtures/config_test/kics.config_hcl", "hcl", false},
		{"toml", "test/fixtures/config_test/kics.toml", "toml", false},
		{"toml_no_extension", "test/fixtures/config_test/kics.config_toml", "toml", false},
		{"js_incorrect", "test/fixtures/config_test/kics.config_js", "", true},
		{"js_no_extension_incorrect", "test/fixtures/config_test/kics.js", "", true},
		{"js_wrong_extension", "test/fixtures/config_test/kics_wrong.js", "yaml", false},
		{"missing_file", filepath.FromSlash("test/fixtures/config_test/kicsNoFileExists.js"), "", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := detectLegacyConfigFormat(tt.arg)
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestParseIgnoreResources(t *testing.T) {
	const cfg = `schema-version: v1.9
iac:
  global-config:
    ignore-resources:
      terraform:
        - aws_s3_bucket.logs["prod"]
        - module.network
        - resource-id: aws_s3_bucket.*
          paths: ["infra/prod/**"]
        - "*.public"
  rule-configs:
    my-rule:
      ignore-resources:
        - aws_s3_bucket.public_assets
        - resource-id: data.aws_iam_policy_document.x
`
	parsed, err := ParseConfig([]byte(cfg))
	require.NoError(t, err)
	assert.Equal(t, []IacResourceEntry{
		{ResourceID: `aws_s3_bucket.logs["prod"]`},
		{ResourceID: "module.network"},
		{ResourceID: "aws_s3_bucket.*", Paths: []string{"infra/prod/**"}},
		{ResourceID: "*.public"},
	}, withoutPatterns(parsed.IgnoreResources.Terraform))
	assert.Equal(t, []IacResourceEntry{
		{ResourceID: "aws_s3_bucket.public_assets"},
		{ResourceID: "data.aws_iam_policy_document.x"},
	}, withoutPatterns(parsed.RuleConfigs["my-rule"].IgnoreResources))

}

func TestParseIgnoreResourcesRejects(t *testing.T) {
	for name, tc := range map[string]struct{ cfg, msg string }{
		"unknown platform": {
			"schema-version: v1.9\niac:\n  global-config:\n    ignore-resources:\n      kubernetes: [x]\n",
			"field `kubernetes` is not valid in the `iac.global-config.ignore-resources` section",
		},
		"flat global list": {
			"schema-version: v1.9\niac:\n  global-config:\n    ignore-resources: [aws_s3_bucket.logs]\n",
			"the content of the `iac.global-config.ignore-resources` section was expected",
		},
		"empty entry": {
			"schema-version: v1.9\niac:\n  global-config:\n    ignore-resources:\n      terraform: [\"\"]\n",
			"must have a non-empty `resource-id`",
		},
		"missing resource-id": {
			"schema-version: v1.9\niac:\n  global-config:\n    ignore-resources:\n      terraform:\n        - paths: [a]\n",
			"must have a non-empty `resource-id`",
		},
		"unknown entry field": {
			"schema-version: v1.9\niac:\n  global-config:\n    ignore-resources:\n      terraform:\n        - resource-id: a.b\n          pathz: [a]\n",
			"field `pathz` is not valid in a resource entry",
		},
		"list entry": {
			"schema-version: v1.9\niac:\n  global-config:\n    ignore-resources:\n      terraform:\n        - [a.b]\n",
			"must be a resource pattern or an object",
		},
		"paths not a list": {
			"schema-version: v1.9\niac:\n  global-config:\n    ignore-resources:\n      terraform:\n        - resource-id: a.b\n          paths: {x: 1}\n",
			"line 7",
		},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ParseConfig([]byte(tc.cfg))
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.msg)
		})
	}
}

// v1.9 is v1.8 plus ignore-resources: a v1.8 configuration stays valid.
func TestParseV19AcceptsV18Configuration(t *testing.T) {
	for _, version := range []string{"v1.8", "v1.9"} {
		cfg, err := ParseConfig([]byte("schema-version: " + version +
			"\niac:\n  ignore-rules: [abc]\n  global-config:\n    plan-scanning:\n      enabled: true\n"))
		require.NoError(t, err, version)
		assert.Equal(t, IacConfig{IgnoreRules: []string{"abc"}}, *cfg, version)
	}
}

func TestParseOnlyResources(t *testing.T) {
	const cfg = `schema-version: v1.9
iac:
  global-config:
    ignore-resources:
      terraform: [module.payments.aws_s3_bucket.tmp]
    only-resources:
      terraform:
        - module.payments
        - resource-id: aws_s3_bucket.*
          paths: ["infra/prod/**"]
  rule-configs:
    my-rule:
      only-resources:
        - aws_s3_bucket.public_assets
`
	parsed, err := ParseConfig([]byte(cfg))
	require.NoError(t, err)
	assert.Equal(t, []IacResourceEntry{
		{ResourceID: "module.payments"},
		{ResourceID: "aws_s3_bucket.*", Paths: []string{"infra/prod/**"}},
	}, withoutPatterns(parsed.OnlyResources.Terraform))
	assert.Equal(t, []IacResourceEntry{{ResourceID: "module.payments.aws_s3_bucket.tmp"}}, withoutPatterns(parsed.IgnoreResources.Terraform))
	assert.Equal(t, []IacResourceEntry{{ResourceID: "aws_s3_bucket.public_assets"}}, withoutPatterns(parsed.RuleConfigs["my-rule"].OnlyResources))

}

func TestParseOnlyResourcesRejects(t *testing.T) {
	for name, tc := range map[string]struct{ cfg, msg string }{
		"unknown platform": {
			"schema-version: v1.9\niac:\n  global-config:\n    only-resources:\n      kubernetes: [x]\n",
			"field `kubernetes` is not valid in the `iac.global-config.only-resources` section",
		},
		"unknown entry field": {
			"schema-version: v1.9\niac:\n  global-config:\n    only-resources:\n      terraform:\n        - resource-id: a.b\n          pathz: [a]\n",
			"field `pathz` is not valid in a resource entry",
		},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ParseConfig([]byte(tc.cfg))
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.msg)
		})
	}
}

// Like other settings, ignore-resources and only-resources are accepted under any supported
// schema version, though v1.9 introduced them.
func TestParseResourceSettingsUnderOlderSchemaVersion(t *testing.T) {
	for _, version := range []string{"v1.0", "v1.4", "v1.8"} {
		cfg, err := ParseConfig([]byte("schema-version: " + version + `
iac:
  global-config:
    ignore-resources:
      terraform: [aws_s3_bucket.logs]
    only-resources:
      terraform: [module.payments]
  rule-configs:
    r:
      ignore-resources: [aws_s3_bucket.a]
      only-resources: [aws_s3_bucket.b]
`))
		require.NoError(t, err, version)
		assert.Equal(t, []IacResourceEntry{{ResourceID: "aws_s3_bucket.logs"}}, withoutPatterns(cfg.IgnoreResources.Terraform), version)
		assert.Equal(t, []IacResourceEntry{{ResourceID: "module.payments"}}, withoutPatterns(cfg.OnlyResources.Terraform), version)
		assert.Equal(t, []IacResourceEntry{{ResourceID: "aws_s3_bucket.a"}}, withoutPatterns(cfg.RuleConfigs["r"].IgnoreResources), version)
		assert.Equal(t, []IacResourceEntry{{ResourceID: "aws_s3_bucket.b"}}, withoutPatterns(cfg.RuleConfigs["r"].OnlyResources), version)
	}
}

// Wildcard patterns are valid with their usual meaning: `*.*` covers the resources of the root module, `**`
// stands for module calls at any depth.
func TestParseWildcardResourceEntries(t *testing.T) {
	cfg, err := ParseConfig([]byte("schema-version: v1.9\niac:\n  global-config:\n    ignore-resources:\n      terraform: [\"*.*\"]\n" +
		"    only-resources:\n      terraform: [\"**.aws_s3_bucket.*\"]\n  rule-configs:\n    r:\n      only-resources: [\"*.*[*]\"]\n"))
	require.NoError(t, err)
	assert.Equal(t, []IacResourceEntry{{ResourceID: "*.*"}}, withoutPatterns(cfg.IgnoreResources.Terraform))
	assert.Equal(t, []IacResourceEntry{{ResourceID: "**.aws_s3_bucket.*"}}, withoutPatterns(cfg.OnlyResources.Terraform))
	assert.Equal(t, []IacResourceEntry{{ResourceID: "*.*[*]"}}, withoutPatterns(cfg.RuleConfigs["r"].OnlyResources))
}

// As an unusable path in ignore-paths, an entry whose pattern does not parse is left out with a warning naming it and
// where it is configured; the configuration stays valid. An only-resources list of such entries alone restricts
// nothing.
func TestParseInvalidResourcePatternsAreIgnored(t *testing.T) {
	var logs bytes.Buffer
	previous := log.Logger
	log.Logger = zerolog.New(&logs)
	t.Cleanup(func() { log.Logger = previous })

	cfg, err := ParseConfig([]byte(`schema-version: v1.9
iac:
  global-config:
    ignore-resources:
      terraform:
        - aws_s3_bucket
        - aws_s3_bucket.logs
    only-resources:
      terraform:
        - resource-id: aws_s3_bucket.logs[x]
          paths: [infra]
  rule-configs:
    r:
      only-resources: [module]
`))
	require.NoError(t, err)
	assert.Equal(t, []IacResourceEntry{{ResourceID: "aws_s3_bucket.logs"}}, withoutPatterns(cfg.IgnoreResources.Terraform))
	assert.Empty(t, cfg.OnlyResources.Terraform)
	assert.Empty(t, cfg.RuleConfigs["r"].OnlyResources)
	for _, warning := range []string{
		`Ignoring entry \"aws_s3_bucket\" of iac.global-config.ignore-resources.terraform (line 6)`,
		`Ignoring entry \"aws_s3_bucket.logs[x]\" of iac.global-config.only-resources.terraform (line 10)`,
		`Ignoring entry \"module\" of iac.rule-configs.r.only-resources (line 14)`,
	} {
		assert.Contains(t, logs.String(), warning)
	}
	assert.Equal(t, 3, strings.Count(logs.String(), "Ignoring entry"))
}

// withoutPatterns returns entries without their parsed patterns, checking that each was parsed from its resource ID.
func withoutPatterns(entries []IacResourceEntry) []IacResourceEntry {
	out := make([]IacResourceEntry, len(entries))
	for i, e := range entries {
		if e.Pattern == nil || e.Pattern.String() != e.ResourceID {
			panic("entry " + e.ResourceID + " was not parsed")
		}
		e.Pattern = nil
		out[i] = e
	}
	return out
}

// An entry whose paths are all empty is scoped to no path: it is left out with a warning rather than applied
// everywhere.
func TestParseResourceEntryWithEmptyPathsIsIgnored(t *testing.T) {
	var logs bytes.Buffer
	previous := log.Logger
	log.Logger = zerolog.New(&logs)
	t.Cleanup(func() { log.Logger = previous })

	cfg, err := ParseConfig([]byte(`schema-version: v1.9
iac:
  global-config:
    ignore-resources:
      terraform:
        - resource-id: "**"
          paths: [""]
        - resource-id: aws_s3_bucket.logs
          paths: ["", infra]
  rule-configs:
    r:
      only-resources:
        - resource-id: "**"
          paths: ["", ""]
`))
	require.NoError(t, err)
	assert.Equal(t, []IacResourceEntry{{ResourceID: "aws_s3_bucket.logs", Paths: []string{"", "infra"}}},
		withoutPatterns(cfg.IgnoreResources.Terraform))
	assert.Empty(t, cfg.RuleConfigs["r"].OnlyResources)
	assert.Contains(t, logs.String(), `Ignoring entry \"**\" of iac.global-config.ignore-resources.terraform (line 6): all of its paths are empty`)
	assert.Contains(t, logs.String(), `Ignoring entry \"**\" of iac.rule-configs.r.only-resources (line 13): all of its paths are empty`)
}
