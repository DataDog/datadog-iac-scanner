package config

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"github.com/BurntSushi/toml"
	"github.com/hashicorp/hcl"
	"github.com/rs/zerolog/log"
	"github.com/spf13/viper"
	"gopkg.in/yaml.v3"
)

func readLegacyConfiguration(ctx context.Context, rootPath string) (*IacConfig, error) {
	configParams := &IacConfig{}

	v := viper.New()
	v.SetEnvPrefix("KICS")
	v.AutomaticEnv()

	configPath := filepath.Join(rootPath, LegacyConfigFileName)
	v.SetConfigName(LegacyConfigFileName)
	v.AddConfigPath(rootPath)
	ext, err := detectLegacyConfigFormat(configPath)
	if err != nil {
		log.Ctx(ctx).Debug().Msgf("Error analyzing config file %s", configPath)
		return configParams, err
	}
	v.SetConfigType(ext)
	if err := v.ReadInConfig(); err != nil {
		log.Ctx(ctx).Debug().Msgf("Error reading config file %s", configPath)
		return configParams, err
	}

	if v.Get("include-queries") != nil {
		// In the legacy configuration, the `include-queries` field causes all other `exclude-*` fields to be ignored.
		// So populate the field and return early to skip the rest.
		configParams.OnlyRules = v.GetStringSlice("include-queries")
		return configParams, nil
	}

	if v.Get("exclude-categories") != nil {
		configParams.IgnoreCategories = v.GetStringSlice("exclude-categories")
	}
	if v.Get("exclude-paths") != nil {
		configParams.IgnorePaths = v.GetStringSlice("exclude-paths")
	}
	if v.Get("exclude-queries") != nil {
		configParams.IgnoreRules = v.GetStringSlice("exclude-queries")
	}
	if v.Get("exclude-severities") != nil {
		configParams.IgnoreSeverities = v.GetStringSlice("exclude-severities")
	}

	return configParams, nil
}

// detectLegacyConfigFormat determines the format of a legacy config file by its content.
func detectLegacyConfigFormat(path string) (string, error) {
	rc, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return "", err
	}
	var temp map[string]interface{}

	if err := json.Unmarshal(rc, &temp); err == nil {
		return "json", nil
	}
	if err := yaml.Unmarshal(rc, &temp); err == nil {
		return "yaml", nil
	}
	if _, err := toml.Decode(string(rc), &temp); err == nil {
		return "toml", nil
	}
	if c, err := hcl.Parse(string(rc)); err == nil {
		if err = hcl.DecodeObject(&temp, c); err == nil {
			return "hcl", nil
		}
	}

	return "", errors.New("invalid configuration file format")
}
