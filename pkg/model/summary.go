/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package model

import (
	"context"
	"errors"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/DataDog/datadog-iac-scanner/pkg/logger"
)

// SeveritySummary contains scans' result numbers, how many vulnerabilities of each severity was detected
type SeveritySummary struct {
	ScanID           string           `json:"scan_id"`
	SeverityCounters map[Severity]int `json:"severity_counters"`
	TotalCounter     int              `json:"total_counter"`
}

// VulnerableFile contains information of a vulnerable file and where the vulnerability was found
type VulnerableFile struct {
	FileName              string           `json:"file_name"`
	Fingerprint           string           `json:"fingerprint,omitempty"`
	Line                  int              `json:"line"`
	ResourceLocation      ResourceLocation `json:"resource_location"`
	VulnLines             *[]CodeLine      `json:"-"`
	ResourceType          string           `json:"resource_type,omitempty"`
	ResourceName          string           `json:"resource_name,omitempty"`
	SearchKey             string           `json:"search_key"`
	SearchLine            int              `json:"search_line"`
	SearchValue           string           `json:"search_value"`
	Value                 *string          `json:"value,omitempty"`
	Remediation           string           `json:"remediation,omitempty"`
	RemediationType       string           `json:"remediation_type,omitempty"`
	RemediationLocation   ResourceLocation `json:"remediation_location,omitempty"`
	LineWithVulnerability string           `json:"line_content,omitempty"`
	ResourceSource        string           `json:"resource_source,omitempty"`
	FileSource            []string         `json:"file_source,omitempty"`
	BlockLocation         ResourceLocation `json:"block_location,omitempty"`
	// Suppression metadata; see Vulnerability.IsSuppressed.
	IsSuppressed             bool   `json:"is_suppressed,omitempty"`
	SuppressionKind          string `json:"suppression_kind,omitempty"`
	SuppressionJustification string `json:"suppression_justification,omitempty"`
	// ModuleCallChain: local-module call path; empty for root; included in fingerprint.
	ModuleCallChain string `json:"module_call_chain,omitempty"`
	// TerraformSource mirrors Vulnerability.TerraformSource.
	TerraformSource string `json:"terraform_source,omitempty"`
	// ChangeAction mirrors Vulnerability.ChangeAction.
	ChangeAction string `json:"-"`
	// ChangeImporting mirrors Vulnerability.ChangeImporting.
	ChangeImporting bool `json:"-"`
	// ModuleAttribution: declaration and body locations for instantiated module findings.
	ModuleAttribution *ModuleAttribution `json:"-"`
	// ReportLocation is the resolved location, copied from the finding.
	ReportLocation *SourceLocation `json:"-"`
	// FileID is the document the finding was raised on (Vulnerability.FileID).
	FileID string `json:"-"`
	// ResourceOccurrences carries the declarations the reported finding represents.
	ResourceOccurrences []*ResourceOccurrence `json:"-"`
}

// QueryResult contains a query that tested positive ID, name, severity and a list of files that tested vulnerable
type QueryResult struct {
	QueryName     string           `json:"query_name"`
	QueryID       string           `json:"query_id"`
	DefaultRuleID string           `json:"default_rule_id,omitempty"`
	LegacyQueryID string           `json:"legacy_query_id"`
	QueryURI      string           `json:"query_url"`
	Severity      Severity         `json:"severity"`
	Platform      string           `json:"platform"`
	CWE           string           `json:"cwe,omitempty"`
	CloudProvider string           `json:"cloud_provider,omitempty"`
	Category      string           `json:"category"`
	Experimental  bool             `json:"experimental"`
	Description   string           `json:"description"`
	DescriptionID string           `json:"description_id"`
	Frameworks    []Framework      `json:"frameworks,omitempty"`
	Files         []VulnerableFile `json:"files"`
}

// QueryResultSlice is a slice of QueryResult
type QueryResultSlice []QueryResult

// Counters hold information about how many files were scanned, parsed, failed to be scaned, the total of queries
// and how many queries failed to execute
type Counters struct {
	ScannedFiles           int `json:"files_scanned"`
	ScannedFilesLines      int `json:"lines_scanned"`
	ParsedFiles            int `json:"files_parsed"`
	ParsedFilesLines       int `json:"lines_parsed"`
	IgnoredFilesLines      int `json:"lines_ignored"`
	FailedToScanFiles      int `json:"files_failed_to_scan"`
	TotalQueries           int `json:"queries_total"`
	FailedToExecuteQueries int `json:"queries_failed_to_execute"`
	FoundResources         int `json:"resources_found"`
	TerraformPlans         int `json:"-"`
}

// Times represents an object that contains the start and end time of the scan
type Times struct {
	Start time.Time `json:"start"`
	End   time.Time `json:"end"`
}

// Summary is a report of a single scan
type Summary struct {
	ParseDiagnostics []ParseDiagnostic `json:"parse_diagnostics,omitempty"`
	Version          string            `json:"kics_version,omitempty"`
	Counters
	SeveritySummary
	Times
	ScannedPaths []string          `json:"paths"`
	Queries      QueryResultSlice  `json:"queries"`
	FilePaths    map[string]string `json:"-"`
}

// PathParameters - structure wraps the required fields for temporary path translation
type PathParameters struct {
	ScannedPaths      []string
	PathExtractionMap map[string]ExtractedPathObject
}

var (
	// urlAuthRedactRegex captures the scheme of any URL carrying embedded
	// userinfo, so RedactURLCredentials can drop the userinfo and keep the
	// rest. Both halves are deliberately shaped after RFC 3986:
	//
	//   - The scheme is matched generically (`ALPHA *( ALPHA / DIGIT / "+" /
	//     "-" / "." )`) rather than from a fixed list of schemes. A list has
	//     to be exhaustive to be safe, and it never is: it misses
	//     driver-qualified schemes (postgresql+psycopg2, mysql+pymysql) and
	//     every database or broker not yet enumerated (clickhouse, sqlserver,
	//     cassandra, kafka, …). `user:password@` in an authority is a
	//     credential whatever the scheme, and there is no scheme for which we
	//     would want to keep it, so matching all of them is both simpler and
	//     strictly safer.
	//
	//   - Userinfo is `[^\s/?#]+`, i.e. confined to the authority. Anything
	//     matching `\S+@` instead would swallow the host and path up to an
	//     unrelated later `@` and corrupt credential-free URLs:
	//     `postgres://db.internal/app@tenant` would collapse to
	//     `postgres://tenant`.
	//
	// A malformed authority holding several `@` is redacted up to the last of
	// them, which over-redacts rather than leaking.
	urlAuthRedactRegex = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)[^\s/?#]+@`)
)

// countNotSuppressed returns the number of non-suppressed files.
func countNotSuppressed(files []VulnerableFile) int {
	count := 0
	for i := range files {
		if !files[i].IsSuppressed {
			count++
		}
	}
	return count
}

// WithoutSuppressed returns a shallow copy of the Summary with suppressed
// VulnerableFile entries removed from Queries and Bom; QueryResult entries
// whose Files become empty after filtering are dropped entirely.
//
// SARIF reporting must continue to use the original Summary so suppressed
// findings can be emitted under the SARIF `suppressions` array. Every other
// report format (json, csv, gitlab_sast, sonarqube, asff, junit, pdf, html,
// cyclonedx, code_climate) has no notion of suppressions and would otherwise
// expose ignored findings that the CLI counters already filtered out.
func (s *Summary) WithoutSuppressed() *Summary {
	out := *s
	out.Queries = filterSuppressedQueries(s.Queries)
	return &out
}

func filterSuppressedQueries(qs QueryResultSlice) QueryResultSlice {
	if len(qs) == 0 {
		return qs
	}
	out := make(QueryResultSlice, 0, len(qs))
	for i := range qs {
		active := make([]VulnerableFile, 0, len(qs[i].Files))
		for j := range qs[i].Files {
			if qs[i].Files[j].IsSuppressed {
				continue
			}
			active = append(active, qs[i].Files[j])
		}
		if len(active) == 0 {
			continue
		}
		q := qs[i]
		q.Files = active
		out = append(out, q)
	}
	return out
}

func getRelativePath(basePath, filePath string) string {
	var returnPath string
	relativePath, err := filepath.Rel(basePath, filePath)
	if err != nil {
		returnPath = filePath
	} else {
		returnPath = relativePath
	}

	return returnPath
}

// canonicalExtractedName names a file inside an extracted directory after
// where that directory came from. Extracted directories can nest, a module
// package and a module within it, so the innermost one containing the file
// names it whatever order the map yields. It reports false for a file outside
// every directory the map knows.
func canonicalExtractedName(filePath string, pathExtractionMap map[string]ExtractedPathObject) (string, bool) {
	dir := extractedSourceDir(filePath, pathExtractionMap)
	if dir == "" {
		return "", false
	}
	rest := filePath[len(dir):]
	origin := pathExtractionMap[dir]
	source := removeURLCredentials(origin.Path)
	// Query parameters such as ?ref=v1.2.3 are not part of the file's location.
	source, _, _ = strings.Cut(source, "?")
	return filepath.FromSlash(source + rest), true
}

func extractedSourceDir(filePath string, pathExtractionMap map[string]ExtractedPathObject) string {
	var dir string
	for candidate := range pathExtractionMap {
		if len(candidate) > len(dir) && pathWithinDir(filePath, candidate) {
			dir = candidate
		}
	}
	return dir
}

func pathWithinDir(path, dir string) bool {
	rest, ok := strings.CutPrefix(path, dir)
	return ok && (rest == "" || rest[0] == filepath.Separator || strings.HasSuffix(dir, string(filepath.Separator)))
}

func removeAllURLCredentials(pathExtractionMap map[string]ExtractedPathObject) []string {
	sanitizedScannedPaths := make([]string, 0, len(pathExtractionMap))
	for _, val := range pathExtractionMap {
		sanitizedScannedPaths = append(sanitizedScannedPaths, removeURLCredentials(val.Path))
	}
	return sanitizedScannedPaths
}

// RedactURLCredentials strips embedded userinfo (`user`, `user:password`,
// `:password`) from the authority of every URL in s, whatever its scheme,
// leaving the rest of the string — scheme, host, port, path and query —
// untouched. An `@` outside the authority (`.../repo@ref`, `?user=a@b`) is not
// userinfo and is preserved. It is safe to call on arbitrary text such as error
// messages, not just on bare URLs.
func RedactURLCredentials(s string) string {
	if s == "" {
		return ""
	}
	return urlAuthRedactRegex.ReplaceAllString(s, "${1}")
}

func removeURLCredentials(url string) string {
	return RedactURLCredentials(url)
}

// ErrNoReportLocation and ErrNonRepositoryPath say why a finding has no place
// in a report.
var (
	ErrNoReportLocation  = errors.New("finding without a repository report location")
	ErrNonRepositoryPath = errors.New("finding with a non-repository artifact URI")
)

// ReportedPlace returns the repository file a finding is reported in, as a
// slash path, and the location there when routing moved the finding (a
// Terraform module caller, a Kustomize call site). Every report format places
// a finding through it, so that they all report it at the same place.
//
// Routing owns the reported location: a module finding without a resolved
// location is rejected rather than reported at its fetched body path. Only the
// finding's own file is renamed by planDir; a routed location keeps its path.
func (v *VulnerableFile) ReportedPlace(planDir *PlanDir) (string, *SourceLocation, error) {
	artifactPath := v.FileName
	if artifactPath == "." {
		artifactPath = ""
	}
	location := v.ReportLocation
	if (v.ModuleAttribution != nil && location == nil) ||
		(location != nil && !IsRepositoryFile(location.Filename)) {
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
	if file != "" && !IsRepositoryFile(file) {
		return "", nil, ErrNonRepositoryPath
	}
	return file, location, nil
}

func cloneModuleAttributionSummary(attr *ModuleAttribution) *ModuleAttribution {
	if attr == nil {
		return nil
	}
	clone := *attr
	if len(attr.ModulePath) > 0 {
		clone.ModulePath = append([]ModulePathHop(nil), attr.ModulePath...)
	}
	return &clone
}

// CanonicalReportedPath names a file inside a fetched or extracted directory
// after where that directory came from: the checkout directory itself is
// per-scan and must never decide how findings are ordered. A path no
// extracted directory contains is none of the map's business and comes back
// untouched, byte for byte — pushed paths round-trip exactly as they arrived.
func CanonicalReportedPath(filePath string, pathExtractionMap map[string]ExtractedPathObject) string {
	// The lookup runs in native form, the same normalization resolvePath
	// applies, so a slash-form detected path finds its directory on every
	// platform. A path no extracted directory contains comes back untouched,
	// byte for byte — pushed paths round-trip exactly as they arrived.
	if name, ok := canonicalExtractedName(filepath.FromSlash(filePath), pathExtractionMap); ok {
		return name
	}
	return filePath
}

// ReportPath names a scanned file as the reports do: a file of an extracted
// source, such as a fetched module, after where that source came from, and
// any other file relative to repoDir.
func ReportPath(filePath string, pathExtractionMap map[string]ExtractedPathObject, repoDir string) string {
	return resolvePath(filePath, pathExtractionMap, repoDir)
}

func resolvePath(filePath string, pathExtractionMap map[string]ExtractedPathObject, repoDir string) string {
	filePath = filepath.FromSlash(filePath)
	if source, extracted := canonicalExtractedName(filePath, pathExtractionMap); extracted {
		// Extracted names are already report locations (possibly remote
		// addresses), not filesystem paths to relativize against the checkout.
		return source
	}
	if repoDir != "" && !filepath.IsAbs(repoDir) {
		// Relative filesystem inputs share the process working directory.
		// Normalize both sides together; an empty root keeps content-push paths.
		if root, err := filepath.Abs(repoDir); err == nil {
			repoDir = root
			if absolute, err := filepath.Abs(filePath); err == nil {
				filePath = absolute
			}
		}
	}
	return getRelativePath(repoDir, filePath)
}

// CreateSummary creates a report for a single scan, based on its scanID
//
//nolint:gocritic
func CreateSummary(ctx context.Context, counters Counters, vulnerabilities []Vulnerability,
	scanID string, pathExtractionMap map[string]ExtractedPathObject, repoDir string, sciInfo SCIInfo) Summary {
	contextLogger := logger.FromContext(ctx)
	contextLogger.Debug().Msg("model.CreateSummary()")
	q := make(map[string]QueryResult, len(vulnerabilities))
	severitySummary := SeveritySummary{
		ScanID: scanID,
	}
	filePaths := make(map[string]string)

	// The findings arrive in CompareFindings order from storage; sorting again
	// with the same comparator is a no-op then, and keeps the report ordered
	// for callers that pass findings in another order.
	SortFindings(vulnerabilities)

	for i := range vulnerabilities {
		item := vulnerabilities[i]
		if _, ok := q[item.QueryID]; !ok {
			q[item.QueryID] = QueryResult{
				QueryName:     item.QueryName,
				QueryID:       item.QueryID,
				DefaultRuleID: item.DefaultRuleID,
				LegacyQueryID: item.LegacyQueryID,
				Severity:      item.Severity,
				QueryURI:      item.QueryURI,
				Platform:      item.Platform,
				CWE:           item.CWE,
				Experimental:  item.Experimental,
				CloudProvider: strings.ToUpper(item.CloudProvider),
				Category:      item.Category,
				Description:   item.Description,
				DescriptionID: item.DescriptionID,
				Frameworks:    item.Frameworks,
			}
		}

		resolvedPath := resolvePath(item.FileName, pathExtractionMap, repoDir)

		// Stamp the fingerprint here so every report format reads one shared value.
		identityFile, identityLine, identityName, ruleID := fingerprintFields(&item)
		fingerprintPath := resolvedPath
		if identityFile != item.FileName {
			fingerprintPath = resolvePath(identityFile, pathExtractionMap, repoDir)
		}
		if fingerprintPath == "." {
			fingerprintPath = ""
		}
		fingerprintPath = sciInfo.PlanDir.FingerprintPath(fingerprintPath)
		fingerprint := GetDatadogFingerprintHash(
			sciInfo,
			fingerprintPath,
			item.Platform,
			item.ResourceType,
			identityName,
			ruleID,
			identityLine,
			item.ModuleCallChain,
			vulnerabilityKustomizeIdentity(&item),
		)

		var reportLocation *SourceLocation
		if item.ReportLocation != nil {
			location := *item.ReportLocation
			reportLocation = &location
		}
		qItem := q[item.QueryID]
		qItem.Files = append(qItem.Files, VulnerableFile{
			FileName:                 resolvedPath,
			Fingerprint:              fingerprint,
			Line:                     item.Line,
			VulnLines:                item.VulnLines,
			ResourceType:             item.ResourceType,
			ResourceName:             item.ResourceName,
			SearchKey:                item.SearchKey,
			SearchValue:              item.SearchValue,
			SearchLine:               item.SearchLine,
			Value:                    item.Value,
			Remediation:              item.Remediation,
			RemediationType:          item.RemediationType,
			ResourceLocation:         item.VulnerabilityLocation,
			LineWithVulnerability:    item.LineWithVulnerability,
			RemediationLocation:      item.RemediationLocation,
			ResourceSource:           item.ResourceSource,
			FileSource:               item.FileSource,
			BlockLocation:            item.BlockLocation,
			IsSuppressed:             item.IsSuppressed,
			SuppressionKind:          item.SuppressionKind,
			SuppressionJustification: item.SuppressionJustification,
			ModuleCallChain:          item.ModuleCallChain,
			TerraformSource:          item.TerraformSource,
			ChangeAction:             item.ChangeAction,
			ChangeImporting:          item.ChangeImporting,
			ModuleAttribution:        cloneModuleAttributionSummary(item.ModuleAttribution),
			ReportLocation:           reportLocation,
			FileID:                   item.FileID,
			ResourceOccurrences:      item.ResourceOccurrences,
		})

		filePaths[resolvedPath] = item.FileName

		q[item.QueryID] = qItem
	}

	queries := make([]QueryResult, 0, len(q))
	sevs := map[Severity]int{SeverityTrace: 0, SeverityInfo: 0, SeverityLow: 0, SeverityMedium: 0, SeverityHigh: 0, SeverityCritical: 0}
	for idx := range q {
		// Suppressed files stay in the query result for SARIF, but they
		// must not inflate severity counters or CLI exit-code thresholds.
		activeCount := countNotSuppressed(q[idx].Files)
		sevs[q[idx].Severity] += activeCount

		if q[idx].Severity == SeverityTrace {
			continue
		}
		queries = append(queries, q[idx])

		severitySummary.TotalCounter += activeCount
	}

	severityOrder := map[Severity]int{
		SeverityTrace:    5,
		SeverityInfo:     4,
		SeverityLow:      3,
		SeverityMedium:   2,
		SeverityHigh:     1,
		SeverityCritical: 0,
	}
	sort.Slice(queries, func(i, j int) bool {
		if severityOrder[queries[i].Severity] == severityOrder[queries[j].Severity] {
			if queries[i].QueryName != queries[j].QueryName {
				return queries[i].QueryName < queries[j].QueryName
			}
			return queries[i].QueryID < queries[j].QueryID
		}
		return severityOrder[queries[i].Severity] < severityOrder[queries[j].Severity]
	})

	severitySummary.SeverityCounters = sevs

	return Summary{
		Counters:        counters,
		Queries:         queries,
		SeveritySummary: severitySummary,
		ScannedPaths:    removeAllURLCredentials(pathExtractionMap),
		FilePaths:       filePaths,
	}
}
