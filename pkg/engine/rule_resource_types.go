/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package engine

import (
	"regexp"
	"sort"
	"strings"

	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/open-policy-agent/opa/v1/ast"
)

// QueryInputFormat identifies which input contract a parsed Rego rule reads.
type QueryInputFormat int

const (
	// InputFormatDocument is the legacy per-file input.document[] contract
	// (entrypoint `DatadogPolicy`).
	InputFormatDocument QueryInputFormat = iota
	// InputFormatResources is the scoped per-unit input.resources.<type> contract
	// (entrypoint `results`).
	InputFormatResources
)

const scopedRuleHead = "results"

// RuleInputFormat reports whether mod uses the scoped `results` contract or the
// legacy `DatadogPolicy` contract. Legacy rules defining `DatadogPolicy` always
// stay on InputFormatDocument even if they also declare a helper named `results`.
func RuleInputFormat(mod *ast.Module) QueryInputFormat {
	if mod == nil {
		return InputFormatDocument
	}
	hasScoped := false
	for _, r := range mod.Rules {
		if r.Head == nil || len(r.Head.Args) > 0 {
			continue
		}
		if r.Head.Name == policyRuleName {
			return InputFormatDocument
		}
		if r.Head.Name == scopedRuleHead {
			hasScoped = true
		}
	}
	if hasScoped {
		return InputFormatResources
	}
	return InputFormatDocument
}

// A rule names the resource and data types it can match, either by reading
// them off a document (`input.document[i].resource.aws_s3_bucket[name]`,
// `input.document[i].data.aws_ami[name]`) or by passing
// them to a library helper (`module_equivalent_key("aws", source,
// "aws_s3_bucket", key)`). Both forms are picked up here.
var (
	resourceFieldPattern = regexp.MustCompile(`\.resource\.([a-z][a-z0-9_]*)`)
	resourceIndexPattern = regexp.MustCompile(`\.resource\[\s*"([^"\s]+)"\s*\]`)
	// Rego imports and data documents (`data.generic.terraform`) share the
	// data. prefix; Terraform type names always hold an underscore.
	dataFieldPattern   = regexp.MustCompile(`\bdata\.([a-z][a-z0-9]*_[a-z0-9_]*)`)
	dataIndexPattern   = regexp.MustCompile(`\bdata\[\s*"([a-z][a-z0-9]*_[a-z0-9_]*)"\s*\]`)
	typeLiteralPattern = regexp.MustCompile(`"([a-z][a-z0-9]*(?:_[a-z0-9]+)+)"`)
	// Rules that apply to a whole provider select it by prefix, as in
	// `startswith(resource_type, "aws_")`.
	typePrefixPattern = regexp.MustCompile(`startswith\([^,]+,\s*"([a-z][a-z0-9]*_)"\s*\)`)
	// Rules that iterate over all resource types dynamically without narrowing
	// by a provider prefix can match any Terraform resource type.
	dynamicResourcePattern = regexp.MustCompile(`\bin\s+[a-zA-Z0-9_.\[\]]+\.resource(?:[^.\[\w]|$)`)
	// Explicit Terraform resource/data type literals inside a rule or its data.json.
	explicitTypeLiteralPattern = regexp.MustCompile(`"([a-z][a-z0-9]*_[a-z0-9_]+)"`)
	// Anchored document resource/data accesses used for provider-prefix inference.
	anchoredDocTypePattern = regexp.MustCompile(`\.(?:resource|data)(?:\.([a-z][a-z0-9]*_[a-z0-9_]+)|\[\s*"([a-z][a-z0-9]*_[a-z0-9_]+)"\s*\])`)
	// Terraform platform library helper call (e.g. `tf_lib.get_spec_info`, `terraform.supports_tags`).
	tfLibRefPattern = regexp.MustCompile(`\bdata\.generic\.terraform\b`)
)

// dynamicRuleProviderPrefix infers a single provider prefix (e.g. "aws_") when a
// rule with a dynamic resource access names concrete Terraform resource types of
// one provider (in query content or InputData). Returns ("", false) for
// provider-agnostic wildcard rules, which must fail open.
func dynamicRuleProviderPrefix(source, inputData string) (string, bool) {
	prefix := ""
	check := func(typ string) bool {
		if !hasKnownTerraformProviderPrefix(typ) {
			return true
		}
		p, _, ok := strings.Cut(typ, "_")
		if !ok || p == "" {
			return true
		}
		cand := p + "_"
		if prefix == "" {
			prefix = cand
			return true
		}
		return prefix == cand
	}
	for _, m := range anchoredDocTypePattern.FindAllStringSubmatch(source, -1) {
		typ := m[1]
		if typ == "" {
			typ = m[2]
		}
		if !check(typ) {
			return "", false
		}
	}
	for _, text := range [...]string{source, inputData} {
		for _, m := range explicitTypeLiteralPattern.FindAllStringSubmatch(text, -1) {
			if !check(m[1]) {
				return "", false
			}
		}
	}
	return prefix, prefix != ""
}

func hasKnownTerraformProviderPrefix(typ string) bool {
	for _, p := range [...]string{
		"aws_", "azurerm_", "azuread_", "google_", "kubernetes_", "alicloud_",
		"oci_", "digitalocean_", "tencentcloud_", "nifcloud_", "helm_",
		"vault_", "datadog_", "cloudflare_", "github_", "gitlab_",
	} {
		if strings.HasPrefix(typ, p) {
			return true
		}
	}
	return false
}

// ruleTargets decides whether a resource type can be matched by name by any of
// the loaded rules.
type RuleTargets struct {
	types    map[string]bool
	prefixes []string
}

// matches reports whether some rule names this resource type, directly or
// through the provider prefix it belongs to.
func (t *RuleTargets) Matches(resourceType string) bool {
	if t == nil {
		return true
	}
	if t.types[resourceType] {
		return true
	}
	for _, prefix := range t.prefixes {
		if strings.HasPrefix(resourceType, prefix) {
			return true
		}
	}
	return false
}

// ruleTargetedResourceTypes collects every Terraform resource type the given
// rules can match by name, either individually or by provider prefix.
//
// Resolving a module's variables only changes a finding if some rule reads the
// resource whose values were resolved, so this is what decides which resources
// are worth instantiating. Skipping a resource never removes it from the scan:
// it keeps being read where it is written, with the same unresolved values it
// has today. The cost of missing a type is therefore a finding this feature
// could have improved, not one the scanner used to report — but the collection
// still errs towards including too much, since a wrongly included type only
// costs a little work. Most of what it over-collects (helper names, attribute
// names) never matches a resource type anyway.
//
// Returns nil when nothing could be collected, which turns the filter off
// rather than silently narrowing a scan.
func RuleTargetedResourceTypes(queries []model.QueryMetadata, libraries ...string) *RuleTargets {
	targets := RuleTargets{types: make(map[string]bool)}
	prefixes := make(map[string]bool)
	collect := func(source string) {
		for _, pattern := range []*regexp.Regexp{
			resourceFieldPattern, resourceIndexPattern, dataFieldPattern, dataIndexPattern, typeLiteralPattern,
		} {
			for _, m := range pattern.FindAllStringSubmatch(source, -1) {
				targets.types[m[1]] = true
			}
		}
		for _, m := range typePrefixPattern.FindAllStringSubmatch(source, -1) {
			prefixes[m[1]] = true
		}
	}
	for i := range queries {
		if dynamicResourcePattern.MatchString(queries[i].Content) &&
			!typePrefixPattern.MatchString(queries[i].Content) {
			if p, ok := dynamicRuleProviderPrefix(queries[i].Content, queries[i].InputData); ok {
				prefixes[p] = true
			} else if !tfLibRefPattern.MatchString(queries[i].Content) {
				return nil
			}
		}
		collect(queries[i].Content)
		collect(queries[i].InputData)
	}
	for _, library := range libraries {
		collect(library)
	}
	if len(targets.types) == 0 {
		return nil
	}
	for prefix := range prefixes {
		targets.prefixes = append(targets.prefixes, prefix)
	}
	sort.Strings(targets.prefixes)
	return &targets
}

// platformRuleLibraries returns the Rego library for a platform so type names
// spelled only in shared platform helpers are seen too. The cross-platform
// common library is excluded because it accesses generic fields (such as
// `resource.labels`) rather than Terraform resource types.
func (c *Inspector) platformRuleLibraries(platform string) []string {
	var libs []string
	if c.QueryLoader.commonLibrary.LibraryCode != "" {
		libs = append(libs, c.QueryLoader.commonLibrary.LibraryCode)
	}
	if lib, ok := c.QueryLoader.platformLibraries[strings.ToLower(platform)]; ok && lib.LibraryCode != "" {
		libs = append(libs, lib.LibraryCode)
	}
	return libs
}
