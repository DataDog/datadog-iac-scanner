package config

import "github.com/DataDog/datadog-iac-scanner/pkg/terraform/addrpattern"

type IacConfig struct {
	IgnoreRules      []string
	OnlyRules        []string
	IgnorePaths      []string
	OnlyPaths        []string
	IgnoreSeverities []string
	OnlySeverities   []string
	IgnoreCategories []string
	OnlyCategories   []string

	RuleConfigs     map[string]IacRuleConfig
	IgnorePlatforms []string
	OnlyPlatforms   []string

	// IgnoreResources lists, by platform, the resources whose findings are not reported.
	IgnoreResources IacPlatformResources
	// OnlyResources lists, by platform, the only resources whose findings are reported.
	OnlyResources IacPlatformResources
}

// IacPlatformResources lists resource entries for each platform.
type IacPlatformResources struct {
	Terraform []IacResourceEntry
}

// IacResourceEntry is one ignore-resources or only-resources entry: a resource pattern in the platform's syntax and,
// when Paths is set, the paths it is restricted to.
type IacResourceEntry struct {
	ResourceID string
	Paths      []string
	// Pattern is ResourceID parsed, see NewIacResourceEntry.
	Pattern *addrpattern.Pattern
}

// NewIacResourceEntry returns the entry of a Terraform resource pattern, an error when the pattern does not parse.
func NewIacResourceEntry(resourceID string, paths ...string) (IacResourceEntry, error) {
	pattern, err := addrpattern.Parse(resourceID)
	if err != nil {
		return IacResourceEntry{}, err
	}
	return IacResourceEntry{ResourceID: resourceID, Paths: paths, Pattern: pattern}, nil
}

// IacRuleConfig holds per-rule overrides: path scoping and severity override.
// nil slices mean "no restriction". A nil Severity means "no override".
type IacRuleConfig struct {
	IgnorePaths []string
	OnlyPaths   []string
	Arguments   map[string]any `yaml:"arguments,omitempty"`
	Severity    *string
	// IgnoreResources lists the resources whose findings of this rule are not reported, in the rule's
	// platform syntax.
	IgnoreResources []IacResourceEntry
	// OnlyResources lists the only resources whose findings of this rule are reported, in the rule's
	// platform syntax.
	OnlyResources []IacResourceEntry
}

// HasResourceEntries reports whether the configuration sets ignore-resources or only-resources entries, globally or
// for a rule.
func (c *IacConfig) HasResourceEntries() bool {
	if len(c.IgnoreResources.Terraform) > 0 || len(c.OnlyResources.Terraform) > 0 {
		return true
	}
	for ruleID := range c.RuleConfigs {
		if rc := c.RuleConfigs[ruleID]; len(rc.IgnoreResources) > 0 || len(rc.OnlyResources) > 0 {
			return true
		}
	}
	return false
}
