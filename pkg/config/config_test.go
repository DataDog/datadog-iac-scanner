package config

import (
	"path/filepath"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/test"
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
