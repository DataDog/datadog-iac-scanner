/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package model

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"

	"github.com/DataDog/datadog-iac-scanner/internal/constants"
	"github.com/DataDog/datadog-iac-scanner/pkg/logger"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	remediationsHelper "github.com/DataDog/datadog-iac-scanner/pkg/report/remediations"
)

// SeverityLevelEquivalence maps a finding severity to its SARIF result level.
var SeverityLevelEquivalence = map[model.Severity]string{
	"INFO":     "none",
	"LOW":      "none",
	"MEDIUM":   "note",
	"HIGH":     "warning",
	"CRITICAL": "error",
}

type sarifProperties map[string]interface{}

type ruleMetadata struct {
	legacyQueryID    string
	queryID          string
	defaultRuleID    string
	queryName        string
	queryDescription string
	queryURI         string
	queryCategory    string
	queryCwe         string
	queryPlatform    string
	queryProvider    string
	severity         model.Severity
	frameworks       []model.Framework
}

type sarifMessage struct {
	Text              string          `json:"text"`
	MessageProperties sarifProperties `json:"properties,omitempty"`
}

type sarifComponentReference struct {
	ComponentReferenceName  string `json:"name,omitempty"`
	ComponentReferenceGUID  string `json:"guid,omitempty"`
	ComponentReferenceIndex int    `json:"index,omitempty"`
}

type sarifDescriptorReference struct {
	ReferenceID    string                  `json:"id,omitempty"`
	ReferenceGUID  string                  `json:"guid,omitempty"`
	ReferenceIndex int                     `json:"index,omitempty"`
	ToolComponent  sarifComponentReference `json:"toolComponent,omitempty"`
}

type sarifConfiguration struct {
	Level string `json:"level"`
}

type sarifRelationship struct {
	Relationship sarifDescriptorReference `json:"target,omitempty"`
}

type sarifRule struct {
	RuleID               string              `json:"id"`
	RuleName             string              `json:"name"`
	RuleShortDescription sarifMessage        `json:"shortDescription"`
	RuleFullDescription  sarifMessage        `json:"fullDescription"`
	DefaultConfiguration sarifConfiguration  `json:"defaultConfiguration"`
	HelpURI              string              `json:"helpUri"`
	Relationships        []sarifRelationship `json:"relationships,omitempty"`
	RuleProperties       sarifProperties     `json:"properties,omitempty"`
}

type sarifDriver struct {
	ToolName     string              `json:"name"`
	ToolVersion  string              `json:"version"`
	ToolFullName string              `json:"fullName"`
	ToolURI      string              `json:"informationUri"`
	Properties   sarifToolProperties `json:"properties"`
	Rules        []sarifRule         `json:"rules"`
}

type sarifToolProperties struct {
	Tags []string `json:"tags"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifArtifactLocation struct {
	ArtifactURI string `json:"uri"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           model.SarifRegion     `json:"region"`
}

type SarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifResult struct {
	ResultRuleID        string                   `json:"ruleId"`
	ResultRuleIndex     int                      `json:"ruleIndex"`
	ResultKind          string                   `json:"kind,omitempty"`
	ResultMessage       sarifMessage             `json:"message"`
	ResultLocations     []SarifLocation          `json:"locations"`
	PartialFingerprints SarifPartialFingerprints `json:"partialFingerprints,omitempty"`
	ResultLevel         string                   `json:"level"`
	ResultProperties    sarifProperties          `json:"properties,omitempty"`
	ResultFixes         []model.SarifFix         `json:"fixes,omitempty"`
	// Suppressions follows SARIF 2.1.0 `result.suppressions`; omitted when empty.
	Suppressions []sarifSuppression `json:"suppressions,omitempty"`
}

// sarifSuppression is the SARIF 2.1.0 suppression object trimmed to the
// fields this scanner sets; optional `guid` and `location` are skipped
// to avoid emitting JSON `null` values.
type sarifSuppression struct {
	Kind          string `json:"kind"`
	Status        string `json:"status,omitempty"`
	Justification string `json:"justification,omitempty"`
}

const sarifSuppressionStatusAccepted = "accepted"

type SarifPartialFingerprints struct {
	Sha                string `json:"SHA,omitempty"`
	DatadogFingerprint string `json:"DATADOG_FINGERPRINT,omitempty"`
	CommitSha          string `json:"commitSha,omitempty"`
	Email              string `json:"email,omitempty"`
	Author             string `json:"author,omitempty"`
	Date               string `json:"date,omitempty"`
	CommitMessage      string `json:"commitMessage,omitempty"`
}

type sarifNotification struct {
	Level   string       `json:"level"`
	Message sarifMessage `json:"message"`
}
type sarifInvocation struct {
	ExecutionSuccessful bool                `json:"executionSuccessful"`
	Notifications       []sarifNotification `json:"toolExecutionNotifications"`
}

// SarifRun - sarifRun is a component of the SARIF report
type SarifRun struct {
	Invocations []sarifInvocation `json:"invocations,omitempty"`

	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

// SarifReport represents a usable sarif report reference
type SarifReport interface {
	BuildSarifIssue(ctx context.Context, issue *model.QueryResult, sciInfo model.SCIInfo) error
	AddTags(ctx context.Context, summary *model.Summary, diffAware *model.DiffAware) error
	SortResults()
}

type sarifReport struct {
	Schema       string     `json:"$schema"`
	SarifVersion string     `json:"version"`
	Runs         []SarifRun `json:"runs"`
}

const (
	diffAwareConfigDigestTag = "DATADOG_DIFF_AWARE_CONFIG_DIGEST:%s"
	diffAwareEnabledTag      = "DATADOG_DIFF_AWARE_ENABLED:%v"
	diffAwareBaseShaTag      = "DATADOG_DIFF_AWARE_BASE_SHA:%s"
	diffAwareFileTag         = "DATADOG_DIFF_AWARE_FILE:%s"
	executionTimeTag         = "DATADOG_EXECUTION_TIME_SECS:%v"
	ruleTypeProperty         = "DATADOG_RULE_TYPE:IAC_SCANNING"
	categoryTag              = "DATADOG_CATEGORY:%s"
	severityTag              = "DATADOG_SEVERITY:%s"
	platformTag              = "DATADOG_PLATFORM:%s"
	providerTag              = "DATADOG_PROVIDER:%s"
	scannedFileCountTag      = "DATADOG_SCANNED_FILE_COUNT:%d"
	terraformPlanCountTag    = "DATADOG_TERRAFORM_PLAN_COUNT:%d"
	// terraformSourceTag reports which document(s) produced a Terraform finding
	// (Vulnerability.TerraformSource: TFPLAN, HCL, or TFPLAN_HCL), regardless of whether a TFPlan
	// finding is now reported against the resolved HCL file (see pkg/terraform/planmap)
	// or the plan file itself.
	terraformSourceTag = "DATADOG_TERRAFORM_SOURCE:%s"

	DOCKERFILE = "Dockerfile"
)

func initSarifTool() sarifTool {
	return sarifTool{
		Driver: sarifDriver{
			// DO NOT CHANGE THIS VALUE. This value is needed for downstream mappings that rely on this value being "Datadog IaC Scanning"
			ToolName:     "Datadog IaC Scanning",
			ToolVersion:  constants.Version,
			ToolFullName: constants.Fullname,
			ToolURI:      constants.URL,
			Rules:        make([]sarifRule, 0),
		},
	}
}

func initSarifRun() []SarifRun {
	return []SarifRun{
		{
			Tool:    initSarifTool(),
			Results: make([]sarifResult, 0),
		},
	}
}

// NewSarifReport creates and start a new sarif report with default values respecting SARIF schema 2.1.0
func NewSarifReport() SarifReport {
	return &sarifReport{
		Schema:       "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json",
		SarifVersion: "2.1.0",
		Runs:         initSarifRun(),
	}
}

// SortResults orders results by the primary location written to the report.
func (sr *sarifReport) SortResults() {
	for i := range sr.Runs {
		results := sr.Runs[i].Results
		slices.SortStableFunc(results, func(a, b sarifResult) int {
			al, bl := a.ResultLocations[0].PhysicalLocation, b.ResultLocations[0].PhysicalLocation
			return cmp.Or(
				cmp.Compare(al.ArtifactLocation.ArtifactURI, bl.ArtifactLocation.ArtifactURI),
				cmp.Compare(al.Region.StartLine, bl.Region.StartLine),
				cmp.Compare(a.ResultRuleID, b.ResultRuleID),
				cmp.Compare(a.PartialFingerprints.DatadogFingerprint, b.PartialFingerprints.DatadogFingerprint),
			)
		})
	}
}

func (sr *sarifReport) findSarifRuleIndex(ruleID string) int {
	for idx := range sr.Runs[0].Tool.Driver.Rules {
		if sr.Runs[0].Tool.Driver.Rules[idx].RuleID == ruleID {
			return idx
		}
	}
	return -1
}

func (sr *sarifReport) buildSarifRule(queryMetadata *ruleMetadata) int {
	index := sr.findSarifRuleIndex(queryMetadata.queryID)

	if index < 0 {
		helpURI := "https://docs.datadoghq.com/security/code_security/iac_security/"
		if queryMetadata.queryURI != "" {
			helpURI = queryMetadata.queryURI
		}

		tags := []string{ruleTypeProperty}
		cwe := queryMetadata.queryCwe
		if cwe != "" {
			cweTag := GetCWETag(cwe)
			tags = append(tags, cweTag)
		}

		categoryTag := GetCategoryTag(queryMetadata.queryCategory)
		kicsRuleIDTag := GetKICSRuleIDTag(queryMetadata.queryID)
		platformTag := GetPlatformTag(queryMetadata.queryPlatform)
		providerTag := GetProviderTag(queryMetadata.queryProvider)
		tags = append(tags, categoryTag, kicsRuleIDTag, platformTag, providerTag)

		rule := sarifRule{
			RuleID:               queryMetadata.queryName,
			RuleName:             queryMetadata.queryName,
			RuleShortDescription: sarifMessage{Text: queryMetadata.queryName},
			RuleFullDescription:  sarifMessage{Text: queryMetadata.queryDescription},
			DefaultConfiguration: sarifConfiguration{Level: SeverityLevelEquivalence[queryMetadata.severity]},
			HelpURI:              helpURI,
			RuleProperties: sarifProperties{
				"tags":           tags,
				"iac-frameworks": queryMetadata.frameworks,
			},
		}
		if queryMetadata.defaultRuleID != "" {
			rule.RuleProperties["defaultRuleId"] = queryMetadata.defaultRuleID
		}

		sr.Runs[0].Tool.Driver.Rules = append(sr.Runs[0].Tool.Driver.Rules, rule)
		index = len(sr.Runs[0].Tool.Driver.Rules) - 1
	}
	return index
}

// ErrNoReportLocation and ErrNonRepositoryPath say why a finding has no place
// in a report.
var (
	ErrNoReportLocation  = errors.New("finding without a repository report location")
	ErrNonRepositoryPath = errors.New("finding with a non-repository artifact URI")
)

// ReportedPlace returns the repository file the finding v is reported in, as a
// slash path, and the location there when routing moved the finding (a
// Terraform module caller, a Kustomize call site). Every report format places
// a finding through it, so that they all report it at the same place.
//
// Routing owns the reported location: a module finding without a resolved
// location is rejected rather than reported at its fetched body path. Only the
// finding's own file is renamed by planDir; a routed location keeps its path.
func ReportedPlace(v *model.VulnerableFile, planDir *model.PlanDir) (string, *model.SourceLocation, error) {
	artifactPath := v.FileName
	if artifactPath == "." {
		artifactPath = ""
	}
	location := v.ReportLocation
	if (v.ModuleAttribution != nil && location == nil) ||
		(location != nil && !model.IsRepositoryFile(location.Filename)) {
		return "", nil, ErrNoReportLocation
	}
	file := artifactPath
	if location != nil {
		file = location.Filename
	}
	file = filepath.ToSlash(file)
	if file == filepath.ToSlash(artifactPath) {
		file = planDir.ReportedPath(file)
	}
	if file != "" && !model.IsRepositoryFile(file) {
		return "", nil, ErrNonRepositoryPath
	}
	return file, location, nil
}

// BuildSarifIssue creates a new entries in Results (one for each file) and new entry in Rules and Taxonomy if necessary
// nolint:gocritic,gocyclo
func (sr *sarifReport) BuildSarifIssue(ctx context.Context, issue *model.QueryResult, sciInfo model.SCIInfo) error {
	contextLogger := logger.FromContext(ctx)
	if len(issue.Files) > 0 {
		metadata := ruleMetadata{
			queryID:          issue.QueryID,
			defaultRuleID:    issue.DefaultRuleID,
			legacyQueryID:    issue.LegacyQueryID,
			queryName:        issue.QueryName,
			queryDescription: issue.Description,
			queryURI:         issue.QueryURI,
			queryCategory:    issue.Category,
			queryCwe:         issue.CWE,
			queryPlatform:    issue.Platform,
			queryProvider:    issue.CloudProvider,
			severity:         issue.Severity,
			frameworks:       issue.Frameworks,
		}
		ruleIndex := sr.buildSarifRule(&metadata)

		categoryTag := GetCategoryTag(issue.Category)
		severityTag := GetSeverityTag(issue.Severity)
		tags := []string{categoryTag, severityTag}
		cwe := issue.CWE
		if cwe != "" {
			cweTag := GetCWETag(cwe)
			tags = append(tags, cweTag)
		}

		for idx := range issue.Files {
			vulnerability := issue.Files[idx]

			resourceType := vulnerability.ResourceType
			resourceName := vulnerability.ResourceName
			resourceTypeTag := GetResourceTypeTag(resourceType)
			resourceNameTag := GetResourceNameTag(resourceName)

			// nolint:gocritic
			resultTags := slices.Concat(tags, []string{resourceTypeTag, resourceNameTag})
			if vulnerability.TerraformSource != "" {
				resultTags = append(resultTags, fmt.Sprintf(terraformSourceTag, vulnerability.TerraformSource))
			}

			resourceLocation := vulnerability.ResourceLocation

			if resourceLocation.Start.Line < 1 || resourceLocation.End.Line < 1 {
				contextLogger.Error().
					Str("file", vulnerability.FileName).
					Str("query_name", issue.QueryName).
					Str("resource_type", resourceType).
					Str("resource_name", resourceName).
					Str("platform", issue.Platform).
					Msg("Invalid resource location for file")
				continue
			}

			if resourceLocation.Start.Col < 1 {
				resourceLocation.Start.Col = 1
			}
			if resourceLocation.End.Col < 1 {
				resourceLocation.End.Col = resourceLocation.Start.Col
			}

			resourceStartLocation := model.SarifResourceLocation{
				Line: resourceLocation.Start.Line,
				Col:  resourceLocation.Start.Col,
			}
			resourceEndLocation := model.SarifResourceLocation{
				Line: resourceLocation.End.Line,
				Col:  resourceLocation.End.Col,
			}

			remediationLocation := vulnerability.RemediationLocation
			remediationStartLocation := model.SarifResourceLocation{
				Line: remediationLocation.Start.Line,
				Col:  remediationLocation.Start.Col,
			}
			remediationEndLocation := model.SarifResourceLocation{
				Line: remediationLocation.End.Line,
				Col:  remediationLocation.End.Col,
			}

			if resourceStartLocation.Col < 1 {
				resourceStartLocation.Col = 1
			}

			// Always narrow the SARIF region to the remediation location when it falls
			// within the resource block. The remediation location holds the precise
			// attribute-level line even when no remediation
			// string is present. Do NOT gate change this,
			// that would cause rules without a fix to fall back to the full block range.
			if remediationStartLocation.Line >= resourceStartLocation.Line &&
				remediationEndLocation.Line <= resourceEndLocation.Line {
				resourceStartLocation = remediationStartLocation
				resourceEndLocation = remediationEndLocation
			}

			logVulnerabilityLineEmpty(
				ctx,
				vulnerability.LineWithVulnerability,
				issue.Platform,
				issue.QueryName,
				vulnerability.FileName,
				vulnerability.Line,
			)

			primaryURI, location, err := ReportedPlace(&vulnerability, sciInfo.PlanDir)
			if err != nil {
				contextLogger.Error().Str("query_name", issue.QueryName).Msg("Skipping " + err.Error())
				continue
			}
			primaryStart := resourceStartLocation
			primaryEnd := resourceEndLocation
			resultProperties := sarifProperties{"tags": resultTags}
			if location != nil {
				primaryStart = model.SarifResourceLocation{Line: location.LineStart, Col: location.ColumnStart}
				primaryEnd = model.SarifResourceLocation{Line: location.LineEnd, Col: location.ColumnEnd}
			}
			moduleAttribution := vulnerability.ModuleAttribution
			if modulePayload := model.ModuleAttributionForSARIF(moduleAttribution); modulePayload != nil {
				resultProperties["module"] = modulePayload
			}
			if resourcePayload := model.IaCResourceForSARIF(
				vulnerability.ChangeAction, vulnerability.ChangeImporting, vulnerability.TerraformSource,
			); resourcePayload != nil {
				resultProperties["iac_resource"] = resourcePayload
			}

			result := sarifResult{
				ResultRuleID:    issue.QueryName,
				ResultRuleIndex: ruleIndex,
				ResultLevel:     SeverityLevelEquivalence[issue.Severity],
				ResultMessage: sarifMessage{
					Text: issue.QueryName,
				},
				ResultLocations: []SarifLocation{
					{
						PhysicalLocation: sarifPhysicalLocation{
							ArtifactLocation: sarifArtifactLocation{ArtifactURI: primaryURI},
							Region: model.SarifRegion{
								StartLine:   primaryStart.Line,
								EndLine:     primaryEnd.Line,
								StartColumn: primaryStart.Col,
								EndColumn:   primaryEnd.Col,
							},
						},
					},
				},
				ResultProperties: resultProperties,
				PartialFingerprints: SarifPartialFingerprints{
					DatadogFingerprint: vulnerability.Fingerprint,
				},
				Suppressions: buildSarifSuppressions(ctx, &vulnerability),
			}
			// A fix rewriting the module body changes the value for every
			// caller, so it is only offered for a value the module sets itself.
			remediationAllowed := moduleAttribution == nil ||
				(moduleAttribution.ModuleCodeOwned &&
					moduleAttribution.ArgumentControl == model.ArgumentControlModule)
			if vulnerability.Remediation != "" && vulnerability.RemediationType != "" && remediationAllowed &&
				remediationStartLocation.Line >= 1 {
				sarifFix, err := remediationsHelper.TransformToSarifFix(
					ctx,
					vulnerability,
					remediationStartLocation,
					remediationEndLocation,
				)
				if err == nil {
					if location == nil {
						// we want the location displayed in the UI to properly highlight the remediation
						result.ResultLocations[0].PhysicalLocation.Region.StartLine = remediationStartLocation.Line
						result.ResultLocations[0].PhysicalLocation.Region.EndLine = remediationEndLocation.Line
					}
					result.ResultFixes = append(result.ResultFixes, sarifFix)
				}
			}
			sr.Runs[0].Results = append(sr.Runs[0].Results, result)
		}
	}
	return nil
}

// buildSarifSuppressions returns the SARIF `suppressions` array for a
// suppressed file, or nil otherwise. The SARIF 2.1.0 spec only allows
// `inSource` or `external` for `suppression.kind`, so if a caller ever
// forgets to set it we keep emitting valid SARIF by defaulting to
// `inSource` and log a warning to make the regression visible.
func buildSarifSuppressions(ctx context.Context, file *model.VulnerableFile) []sarifSuppression {
	if file == nil || !file.IsSuppressed {
		return nil
	}
	kind := file.SuppressionKind
	if kind == "" {
		contextLogger := logger.FromContext(ctx)
		contextLogger.Warn().
			Str("file", file.FileName).
			Int("line", file.Line).
			Msg("suppressed VulnerableFile has empty SuppressionKind; defaulting to inSource")
		kind = model.SuppressionKindInSource
	}
	return []sarifSuppression{
		{
			Kind:          kind,
			Status:        sarifSuppressionStatusAccepted,
			Justification: file.SuppressionJustification,
		},
	}
}

func (sr *sarifReport) AddTags(ctx context.Context, summary *model.Summary, diffAware *model.DiffAware) error {
	contextLogger := logger.FromContext(ctx)
	if len(sr.Runs) != 1 {
		return errors.New("sarifReport must have exactly one run")
	}
	if len(summary.ParseDiagnostics) > 0 {
		invocation := sarifInvocation{ExecutionSuccessful: false}
		for _, diagnostic := range summary.ParseDiagnostics {
			invocation.Notifications = append(invocation.Notifications, sarifNotification{
				Level: "warning", Message: sarifMessage{Text: fmt.Sprintf("%s:%d: %s", diagnostic.FilePath, diagnostic.Line, diagnostic.Message)},
			})
		}
		sr.Runs[0].Invocations = []sarifInvocation{invocation}
	}
	tagsToAppend := []string{}
	executionTimeTag := GetScanDurationTag(*summary)
	scannedFileCountTag := GetScannedFilesCountTag(summary.ScannedFiles)
	diffAwareEnabledTag := GetDiffAwareEnabledTag(*diffAware)

	tagsToAppend = append(tagsToAppend, executionTimeTag, scannedFileCountTag, diffAwareEnabledTag)

	if summary.TerraformPlans > 0 {
		tagsToAppend = append(tagsToAppend, GetTerraformPlanCountTag(summary.TerraformPlans))
	}

	if diffAware.Enabled {
		if diffAware.BaseSha == "" || diffAware.Files == "" || diffAware.ConfigDigest == "" {
			err := fmt.Errorf(
				"diffAware enabled but base sha %s, files %s, config digest %s provided",
				diffAware.BaseSha,
				diffAware.Files,
				diffAware.ConfigDigest,
			)
			contextLogger.Error().Msg(err.Error())
			return err
		}
		diffAwareConfigDigestTag := GetDiffAwareConfigDigestTag(*diffAware)
		diffAwareBaseShaTag := GetDiffAwareBaseShaTag(*diffAware)
		diffAwareFileTag := GetDiffAwareFilesTag(*diffAware)

		tagsToAppend = append(tagsToAppend, diffAwareConfigDigestTag, diffAwareBaseShaTag, diffAwareFileTag)
	}

	sarifToolProperties := &sr.Runs[0].Tool.Driver.Properties
	sarifToolProperties.Tags = append(
		sarifToolProperties.Tags,
		tagsToAppend...,
	)

	return nil
}

func logVulnerabilityLineEmpty(ctx context.Context, lineWithVulnerability, platform, queryName, fileName string, line int) {
	if platform == DOCKERFILE && lineWithVulnerability == "" {
		modifiedLogger := logger.FromContext(ctx).With().
			Str("platform", platform).
			Str("query", queryName).
			Str("filename", fileName).
			Int("line", line).Logger()
		modifiedLogger.Warn().
			Msgf("Could not retrieve vulnerability line for platform %s and issue %s, filename: %s on line %d",
				platform,
				queryName,
				fileName,
				line,
			)
	}
}
