package datadog

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"

	"github.com/DataDog/jsonapi"
)

const (
	DefaultRulesetName = "default-ruleset"
	CustomRulesetName  = "custom-ruleset"
)

type Client interface {
	// GetDefaultRuleset returns the content of the default ruleset.
	GetDefaultRuleset(ctx context.Context) (*Ruleset, error)
	// GetDefaultRulesetWithTests returns the default ruleset with per-rule test fixtures included.
	GetDefaultRulesetWithTests(ctx context.Context) (*Ruleset, error)
	// GetCustomRuleset returns the org's published custom IaC ruleset.
	// When the org has no custom rules, the feature is disabled, or the caller
	// lacks org-scoped auth, the backend returns 404 and this method returns an
	// empty ruleset without error.
	GetCustomRuleset(ctx context.Context) (*Ruleset, error)
	// GetCustomRulesetWithTests returns the org's custom ruleset with test fixtures included.
	GetCustomRulesetWithTests(ctx context.Context) (*Ruleset, error)
	// GetRemoteConfig applies server-side changes to the local configuration.
	GetRemoteConfig(ctx context.Context, repoUrl string, localConfig []byte) ([]byte, error)
	// GetLibraries returns all Rego library modules from the backend, keyed by module name.
	GetLibraries(ctx context.Context) (map[string]Library, error)
}

// NewDatadogClient creates a DatadogSource with the given options.
func NewDatadogClient(options ...DatadogClientOption) Client {
	out := &datadogClient{
		httpClient: http.DefaultClient,
	}
	for _, option := range options {
		option(out)
	}
	if out.hostname == "" {
		WithHostnameFromEnv()(out)
	}
	if out.hostname == "" {
		WithSiteFromEnv()(out)
	}
	if out.apiKey == "" {
		WithApiKeyFromEnv()(out)
	}
	if out.appKey == "" {
		WithAppKeyFromEnv()(out)
	}
	if out.jwtToken == "" {
		WithJwtTokenFromEnv()(out)
	}
	return out
}

// WithSite lets you specify a Datadog site to use.
// If unspecified, the Datadog site will be fetched from the environment using WithSiteFromEnv.
func WithSite(site string) DatadogClientOption {
	return WithHostname("api." + site)
}

// WithSiteFromEnv uses the Datadog site specified in the DD_SITE or DATADOG_SITE environment variable.
// If neither variable exists, "datadoghq.com" will be used.
func WithSiteFromEnv() DatadogClientOption {
	site := getDdEnvvar("SITE")
	if site == "" {
		site = "datadoghq.com"
	}
	return WithSite(site)
}

// WithApiKey lets you specify a Datadog API key.
// If unspecified, the API key will be fetched from the environment using WithApiKeyFromEnv.
func WithApiKey(apiKey string) DatadogClientOption {
	return func(ds *datadogClient) {
		ds.apiKey = apiKey
	}
}

// WithAppKey lets you specify a Datadog application key.
// If unspecified, the application key will be fetched from the environment using WithAppKeyFromEnv.
func WithAppKey(appKey string) DatadogClientOption {
	return func(ds *datadogClient) {
		ds.appKey = appKey
	}
}

// WithApiKeyFromEnv uses the API key specified in the DD_API_KEY or DATADOG_API_KEY environment variable.
// If neither variable exists, an empty API key will be used.
func WithApiKeyFromEnv() DatadogClientOption {
	return WithApiKey(getDdEnvvar("API_KEY"))
}

// WithAppKeyFromEnv uses the application key specified in the DD_APP_KEY or DATADOG_APP_KEY environment variable.
// If neither variable exists, an empty application key will be used.
func WithAppKeyFromEnv() DatadogClientOption {
	return WithAppKey(getDdEnvvar("APP_KEY"))
}

// WithJwtToken lets you specify a Datadog auth JWT, sent as the `dd-auth-jwt` request header.
// If unspecified, the JWT will be fetched from the environment using WithJwtTokenFromEnv.
func WithJwtToken(jwtToken string) DatadogClientOption {
	return func(ds *datadogClient) {
		ds.jwtToken = jwtToken
	}
}

// WithJwtTokenFromEnv uses the JWT specified in the DD_JWT_TOKEN or DATADOG_JWT_TOKEN environment variable.
// If neither variable exists, an empty JWT will be used.
func WithJwtTokenFromEnv() DatadogClientOption {
	return WithJwtToken(getDdEnvvar("JWT_TOKEN"))
}

// WithHttpClient lets you specify an http.Client instance to use.
// If unspecified, the [http.DefaultClient] will be used.
func WithHttpClient(client *http.Client) DatadogClientOption {
	return func(ds *datadogClient) {
		ds.httpClient = client
	}
}

// WithHostname lets you specify the hostname to use for Datadog API requests.
// The value may include an http:// or https:// scheme; when omitted, https:// is used.
func WithHostname(hostname string) DatadogClientOption {
	return func(ds *datadogClient) {
		ds.hostname = hostname
	}
}

// WithHostnameFromEnv uses the hostname specified in the DD_HOSTNAME or DATADOG_HOSTNAME environment variable.
// When set, it takes precedence over DD_SITE. If neither variable exists, an empty hostname will be used.
func WithHostnameFromEnv() DatadogClientOption {
	return WithHostname(getDdEnvvar("HOSTNAME"))
}

type DatadogClientOption func(source *datadogClient)

// DatadogSource is a QueriesSource that reads queries from the Datadog API.
// Libraries are fetched via another QueriesSource.
type datadogClient struct {
	hostname   string
	apiKey     string
	appKey     string
	jwtToken   string
	httpClient *http.Client
}

// GetDefaultRuleset returns the content of the default ruleset.
func (s *datadogClient) GetDefaultRuleset(ctx context.Context) (*Ruleset, error) {
	return s.fetchRuleset(ctx, DefaultRulesetName, false)
}

// GetDefaultRulesetWithTests returns the default ruleset with per-rule test fixtures included.
func (s *datadogClient) GetDefaultRulesetWithTests(ctx context.Context) (*Ruleset, error) {
	return s.fetchRuleset(ctx, DefaultRulesetName, true)
}

// GetCustomRuleset returns the org's published custom IaC ruleset.
func (s *datadogClient) GetCustomRuleset(ctx context.Context) (*Ruleset, error) {
	return s.fetchRuleset(ctx, CustomRulesetName, false)
}

// GetCustomRulesetWithTests returns the org's custom ruleset with test fixtures included.
func (s *datadogClient) GetCustomRulesetWithTests(ctx context.Context) (*Ruleset, error) {
	return s.fetchRuleset(ctx, CustomRulesetName, true)
}

// MergeRulesets appends custom rules onto a copy of the default ruleset.
func MergeRulesets(defaultRuleset, customRuleset *Ruleset) *Ruleset {
	if customRuleset == nil || len(customRuleset.Rules) == 0 {
		return defaultRuleset
	}
	if defaultRuleset == nil {
		return customRuleset
	}
	merged := *defaultRuleset
	merged.Rules = append(slices.Clone(defaultRuleset.Rules), customRuleset.Rules...)
	return &merged
}

func (s *datadogClient) fetchRuleset(ctx context.Context, rulesetName string, includeTests bool) (*Ruleset, error) {
	path := fmt.Sprintf("iac/rulesets/%s?include_tests=%t&include_testing_rules=true", rulesetName, includeTests)
	response, err := s.sendRequest(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close() // nolint:errcheck
	if response.StatusCode == http.StatusNotFound && rulesetName == CustomRulesetName {
		return &Ruleset{
			ID:   CustomRulesetName,
			Name: CustomRulesetName,
		}, nil
	}
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the Datadog API returned status %d", response.StatusCode)
	}

	var ruleset *Ruleset
	b, err := io.ReadAll(response.Body)
	if err != nil {
		return nil, err
	}
	if err := jsonapi.Unmarshal(b, &ruleset); err != nil {
		return nil, err
	}
	if ruleset != nil {
		for _, rule := range ruleset.Rules {
			rule.ValidatedBy = ""
		}
	}
	return ruleset, nil
}

// GetRemoteConfig applies server-side changes to the local configuration.
func (s *datadogClient) GetRemoteConfig(ctx context.Context, repoUrl string, localConfig []byte) ([]byte, error) {
	if s.apiKey == "" && s.appKey == "" && s.jwtToken == "" {
		// Without credentials, do not send the request; echo the local configuration instead
		return localConfig, nil
	}

	path := "config/client?schema_version=v1"

	request := remoteConfigRequest{
		ID:         "config-request",
		Repository: repoUrl,
		Config:     localConfig,
	}
	body, err := jsonapi.Marshal(request)
	if err != nil {
		return nil, err
	}
	response, err := s.sendRequest(ctx, http.MethodPost, path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}

	defer response.Body.Close() // nolint:errcheck
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the Datadog API returned status %d", response.StatusCode)
	}

	b, err := io.ReadAll(response.Body)
	if err != nil {
		return nil, err
	}
	var data remoteConfigResponse
	if err := jsonapi.Unmarshal(b, &data); err != nil {
		return nil, err
	}

	return data.Config, nil
}

// sendRequest sends a Datadog API request
func (s *datadogClient) sendRequest(ctx context.Context, method, path string, requestBody io.Reader) (*http.Response, error) {
	url := fmt.Sprintf("%s/api/v2/static-analysis/%s", s.baseURL(), path)
	req, err := http.NewRequestWithContext(ctx, method, url, requestBody)
	if err != nil {
		return nil, fmt.Errorf("error building %s %s request: %w", method, url, err)
	}
	req.Header.Add("content-type", "application/json")
	if s.apiKey != "" {
		req.Header.Add("dd-api-key", s.apiKey)
	}
	if s.appKey != "" {
		req.Header.Add("dd-application-key", s.appKey)
	}
	if s.jwtToken != "" {
		req.Header.Add("dd-auth-jwt", s.jwtToken)
	}
	return s.httpClient.Do(req)
}

// baseURL returns the API base URL, defaulting to https:// when the hostname has no scheme.
func (s *datadogClient) baseURL() string {
	if strings.HasPrefix(s.hostname, "http://") || strings.HasPrefix(s.hostname, "https://") {
		return s.hostname
	}
	return "https://" + s.hostname
}

// getDdEnvvar returns the value of the DD_<name> environment variable, falling back to DATADOG_<name>.
// An explicitly empty value is treated as absent so callers fall through to the next candidate.
func getDdEnvvar(name string) string {
	for _, prefix := range []string{"DD_", "DATADOG_"} {
		if v, ok := os.LookupEnv(prefix + name); ok && v != "" {
			return v
		}
	}
	return ""
}

// Ruleset defines a collection of rules.
type Ruleset struct {
	ID               string  `jsonapi:"primary,iac_ruleset" json:"id"`
	Name             string  `jsonapi:"attribute" json:"name"`
	ShortDescription string  `jsonapi:"attribute" json:"short_description"`
	Description      string  `jsonapi:"attribute" json:"description"`
	Rules            []*Rule `jsonapi:"attribute" json:"rules"`
}

// Rule defines the structure of a rule that's stored in Datadog.
type Rule struct {
	ID string `jsonapi:"primary,iac_rule" json:"id"`
	// DefaultRuleID identifies the canonical CSPM concept implemented by this
	// IaC rule. It is separate from ID, which remains the scanner rule identity.
	DefaultRuleID     string         `jsonapi:"attribute" json:"default_rule_id,omitempty"`
	Name              string         `jsonapi:"attribute" json:"name"`
	LegacyId          *string        `jsonapi:"attribute" json:"legacy_id,omitempty"`
	LegacyIds         []string       `jsonapi:"attribute" json:"legacy_ids,omitempty"`
	ShortDescription  string         `jsonapi:"attribute" json:"short_description"`
	Description       string         `jsonapi:"attribute" json:"description"`
	DescriptionId     *string        `jsonapi:"attribute" json:"description_id,omitempty"`
	Platform          string         `jsonapi:"attribute" json:"platform"`
	Type              string         `jsonapi:"attribute" json:"type"`
	RegoQuery         []byte         `jsonapi:"attribute" json:"rego_query"`
	Severity          string         `jsonapi:"attribute" json:"severity"`
	Category          string         `jsonapi:"attribute" json:"category"`
	Provider          *string        `jsonapi:"attribute" json:"provider,omitempty"`
	Cwe               *string        `jsonapi:"attribute" json:"cwe,omitempty"`
	Arguments         []RuleArgument `jsonapi:"attribute" json:"arguments,omitempty"`
	DocumentationUrl  *string        `jsonapi:"attribute" json:"documentation_url,omitempty"`
	ProviderUrl       *string        `jsonapi:"attribute" json:"provider_url,omitempty"`
	Aggregation       *int           `jsonapi:"attribute" json:"aggregation,omitempty"`
	Overrides         []RuleOverride `jsonapi:"attribute" json:"overrides,omitempty"`
	DefaultFrameworks []Framework    `jsonapi:"attribute" json:"default_frameworks,omitempty"`
	CustomFrameworks  []Framework    `jsonapi:"attribute" json:"custom_frameworks,omitempty"`

	// ComplianceFrameworks contains the origin-tagged framework tuples returned by the unified API field.
	ComplianceFrameworks []ComplianceFramework `jsonapi:"attribute" json:"compliance_frameworks,omitempty"`

	Tests       *RuleTests `jsonapi:"attribute" json:"tests,omitempty"`
	IsTesting   bool       `jsonapi:"attribute" json:"is_testing"`
	IsPublished bool       `jsonapi:"attribute" json:"is_published"`
	// ValidatedBy is the proof that fetch-bundle's scoped contract accepted the
	// rule's content, which the offline bundle keeps: a scan by a build with the
	// same contract does not validate the rule again. The client of the API
	// clears it: the API proves nothing about this build's contract. A proof
	// is a digest, not a signature: whoever writes the bundle is trusted with
	// it, as with the rules themselves.
	ValidatedBy string `json:"validated_by,omitempty"`
}

// RuleArgument describes one configurable argument exposed by a rule.
type RuleArgument struct {
	Name        string `jsonapi:"attribute" json:"name"`
	Description string `jsonapi:"attribute" json:"description"`
}

// RuleTests holds the test suite stored alongside a rule in the backend.
type RuleTests struct {
	// Files contains all fixture files (positive*, negative*, and any support files).
	Files []TestFile `jsonapi:"attribute" json:"files,omitempty"`
	// Expected contains the expected findings produced by scanning the positive* files.
	Expected []TestFinding `jsonapi:"attribute" json:"expected,omitempty"`
}

// TestFile is one fixture file stored in the backend alongside a rule.
type TestFile struct {
	FileName string `jsonapi:"attribute" json:"name"`
	Content  []byte `jsonapi:"attribute" json:"content"`
}

// TestFinding is one expected finding in a rule's test suite.
type TestFinding struct {
	ShortDescription string `jsonapi:"attribute" json:"short_description"`
	// FileName is the base name of the positive file; empty means any file.
	FileName string `jsonapi:"attribute" json:"file_name,omitempty"`
	Line     int    `jsonapi:"attribute" json:"line"`
	Severity string `jsonapi:"attribute" json:"severity"`
}

// RuleOverride contains a set of keyed changes for the rule configuration
type RuleOverride struct {
	Key              string  `jsonapi:"primary,iac_rule_override" json:"key"`
	ID               *string `jsonapi:"attribute" json:"id,omitempty"`
	ShortDescription *string `jsonapi:"attribute" json:"short_description,omitempty"`
	Description      *string `jsonapi:"attribute" json:"description,omitempty"`
	DescriptionId    *string `jsonapi:"attribute" json:"description_id,omitempty"`
	Platform         *string `jsonapi:"attribute" json:"platform,omitempty"`
	Severity         *string `jsonapi:"attribute" json:"severity,omitempty"`
	Category         *string `jsonapi:"attribute" json:"category,omitempty"`
	Provider         *string `jsonapi:"attribute" json:"provider,omitempty"`
	Cwe              *string `jsonapi:"attribute" json:"cwe,omitempty"`
	DocumentationUrl *string `jsonapi:"attribute" json:"documentation_url,omitempty"`
	ProviderUrl      *string `jsonapi:"attribute" json:"provider_url,omitempty"`
}

// Framework defines a compliance framework
type Framework struct {
	Framework   string `jsonapi:"attribute" json:"framework"`
	Version     string `jsonapi:"attribute" json:"version"`
	Requirement string `jsonapi:"attribute" json:"requirement"`
	Control     string `jsonapi:"attribute" json:"control"`
}

// ComplianceFramework is a framework tuple with its default or custom origin.
type ComplianceFramework struct {
	Framework   string `jsonapi:"attribute" json:"framework"`
	Version     string `jsonapi:"attribute" json:"version"`
	Requirement string `jsonapi:"attribute" json:"requirement"`
	Control     string `jsonapi:"attribute" json:"control"`
	IsDefault   bool   `jsonapi:"attribute" json:"is_default"`
}

type remoteConfigRequest struct {
	ID         string `jsonapi:"primary,config" json:"id"`
	Repository string `jsonapi:"attribute" json:"repository"`
	Config     []byte `jsonapi:"attribute" json:"config_base64"`
}

type remoteConfigResponse struct {
	ID     string `jsonapi:"primary,config" json:"id"`
	Config []byte `jsonapi:"attribute" json:"config_base64"`
}

// Library holds the Rego code and optional JSON input data for one library module.
type Library struct {
	ID        string `jsonapi:"primary,iac_library" json:"id"`
	RegoCode  string `jsonapi:"attribute" json:"rego_code"`
	InputData string `jsonapi:"attribute" json:"input_data,omitempty"`
	// ValidatedBy is the proof that fetch-bundle's scoped contract accepted the
	// library's code, as on Rule. The client of the API clears it.
	ValidatedBy string `json:"validated_by,omitempty"`
}

func (s *datadogClient) GetLibraries(ctx context.Context) (map[string]Library, error) {
	response, err := s.sendRequest(ctx, http.MethodGet, "iac/libraries", nil)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close() // nolint:errcheck
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the Datadog API returned status %d", response.StatusCode)
	}
	b, err := io.ReadAll(response.Body)
	if err != nil {
		return nil, err
	}
	var libraries []*Library
	if err := jsonapi.Unmarshal(b, &libraries); err != nil {
		return nil, err
	}
	out := make(map[string]Library, len(libraries))
	for _, lib := range libraries {
		lib.ValidatedBy = ""
		out[lib.ID] = *lib
	}
	return out, nil
}
