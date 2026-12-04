/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package scan

import (
	"context"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/DataDog/datadog-iac-scanner/internal/memwatch"
	"github.com/DataDog/datadog-iac-scanner/pkg/engine/provider"
	"github.com/DataDog/datadog-iac-scanner/pkg/logger"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	consolePrinter "github.com/DataDog/datadog-iac-scanner/pkg/printer"
	"github.com/DataDog/datadog-iac-scanner/pkg/report"
	"github.com/DataDog/datadog-iac-scanner/pkg/utils"
)

func (c *Client) getSummary(ctx context.Context, results []model.Vulnerability,
	end time.Time, pathParameters model.PathParameters) model.Summary {
	counters := model.Counters{
		ScannedFiles:           c.Tracker.FoundFiles,
		ScannedFilesLines:      c.Tracker.FoundCountLines,
		ParsedFilesLines:       c.Tracker.ParsedCountLines,
		ParsedFiles:            c.Tracker.ParsedFiles,
		IgnoredFilesLines:      c.Tracker.IgnoreCountLines,
		TotalQueries:           c.Tracker.LoadedQueries,
		FailedToExecuteQueries: c.Tracker.ExecutingQueries - c.Tracker.ExecutedQueries,
		FoundResources:         c.Tracker.FoundResources,
		TerraformPlans:         c.Tracker.ParsedTerraformPlans,
	}

	summary := model.CreateSummary(
		ctx,
		counters,
		results,
		c.ScanParams.ScanID,
		pathParameters.PathExtractionMap,
		c.ScanParams.RepoPath,
		c.sciInfo(),
	)
	if len(pathParameters.ScannedPaths) > 0 {
		summary.ScannedPaths = append(slices.Clone(pathParameters.ScannedPaths), summary.ScannedPaths...)
	}
	summary.Times = model.Times{
		Start: c.ScanStartTime,
		End:   end,
	}

	return summary
}

func (c *Client) resolveOutputs(
	ctx context.Context,
	summary *model.Summary,
	documents model.Documents,
	printer *consolePrinter.Printer,
) error {
	contextLogger := logger.FromContext(ctx)
	contextLogger.Debug().Msg("scan.resolveOutputs()")

	if err := consolePrinter.PrintResult(ctx, summary, printer, c.ScanParams.SCIInfo); err != nil {
		return err
	}
	if c.ScanParams.PayloadPath != "" {
		if err := report.ExportJSONReport(
			ctx,
			filepath.Dir(c.ScanParams.PayloadPath),
			filepath.Base(c.ScanParams.PayloadPath),
			documents,
		); err != nil {
			return err
		}
	}

	sciInfo := c.sciInfo()
	return printOutput(
		ctx,
		c.ScanParams.OutputPath,
		c.ScanParams.OutputName,
		summary, c.ScanParams.ReportFormats,
		&sciInfo,
	)
}

// sciInfo is ScanParams.SCIInfo with the plan directory the summary and reports need.
func (c *Client) sciInfo() model.SCIInfo {
	sciInfo := c.ScanParams.SCIInfo
	sciInfo.PlanDir = repoRelativeDir(c.ScanParams.RepoPath, c.ScanParams.PlanDir)
	return sciInfo
}

// repoRelativeDir returns dir as a slash path relative to repoDir, or "" when unset or outside it.
func repoRelativeDir(repoDir, dir string) string {
	if dir == "" {
		return ""
	}
	absRepo, err := filepath.Abs(repoDir)
	if err != nil {
		return ""
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return ""
	}
	rel, err := filepath.Rel(absRepo, absDir)
	if err != nil || !filepath.IsLocal(rel) {
		return ""
	}
	return filepath.ToSlash(rel)
}

func printOutput(ctx context.Context, outputPath, filename string, summary *model.Summary, formats []string, sciInfo *model.SCIInfo) error {
	contextLogger := logger.FromContext(ctx)
	contextLogger.Debug().Msg("scan.printOutput()")
	if outputPath == "" {
		return nil
	}
	if len(formats) == 0 {
		formats = []string{report.FormatSarif}
	}

	contextLogger.Debug().Msgf("Output formats provided [%v]", strings.Join(formats, ","))
	contextLogger.Debug().Msgf("SCIInfo: %v", sciInfo)
	return report.GenerateReport(ctx, outputPath, filename, summary, formats, sciInfo)
}

// postScan is responsible for the output results
func (c *Client) postScan(ctx context.Context, scanResults *Results) (ScanMetadata, error) {
	contextLogger := logger.FromContext(ctx)
	metadata := ScanMetadata{}
	if scanResults == nil {
		contextLogger.Info().Msg("No files were scanned")
		scanResults = &Results{
			Results:        []model.Vulnerability{},
			ExtractedPaths: provider.ExtractedPath{},
			Files:          model.FileMetadatas{},
			FailedQueries:  map[string]error{},
		}
	}

	sort.Strings(c.ScanParams.Path)
	summary := c.getSummary(ctx, scanResults.Results, time.Now(), model.PathParameters{
		ScannedPaths:      c.ScanParams.Path,
		PathExtractionMap: scanResults.ExtractedPaths.ExtractionMap,
	})

	// Documents from one source share an immutable diagnostic slice. Visit it
	// once rather than once per document in a multi-document YAML file.
	type diagnosticSet struct {
		first  *model.ParseDiagnostic
		length int
	}
	seenSets := make(map[diagnosticSet]bool)
	seenDiagnostics := make(map[model.ParseDiagnostic]bool)
	for _, file := range scanResults.Files {
		if len(file.ParseDiagnostics) == 0 {
			continue
		}
		set := diagnosticSet{first: &file.ParseDiagnostics[0], length: len(file.ParseDiagnostics)}
		if seenSets[set] {
			continue
		}
		seenSets[set] = true
		for _, diagnostic := range file.ParseDiagnostics {
			if !seenDiagnostics[diagnostic] {
				seenDiagnostics[diagnostic] = true
				diagnostic.FilePath = model.RedactURLCredentials(diagnostic.FilePath)
				summary.ParseDiagnostics = append(summary.ParseDiagnostics, diagnostic)
			}
		}
	}
	sort.Slice(summary.ParseDiagnostics, func(i, j int) bool {
		left, right := summary.ParseDiagnostics[i], summary.ParseDiagnostics[j]
		if left.FilePath != right.FilePath {
			return left.FilePath < right.FilePath
		}
		return left.Line < right.Line
	})
	if err := c.resolveOutputs(
		ctx,
		&summary,
		scanResults.Files.Combine(ctx, c.ScanParams.LineInfoPayload),
		c.Printer); err != nil {
		contextLogger.Err(err).Msgf("failed to resolve outputs %v", err)
		memwatch.Sample(ctx, memwatch.PhaseGenerateReport)
		return metadata, err
	}
	// After the reports, so the inventory can neither delay nor change them.
	inventoryStatus := c.finishInventory(ctx, scanResults, &summary)

	endTime := time.Now()
	scanDuration := endTime.Sub(c.ScanStartTime)
	consolePrinter.PrintScanDuration(ctx, scanDuration)

	// generate metadata payload
	metadata = c.generateMetadata(scanResults, c.ScanStartTime, endTime)
	metadata.Inventory = inventoryStatus
	memwatch.Sample(ctx, memwatch.PhaseGenerateReport)

	return metadata, nil
}

func (c *Client) generateMetadata(scanResults *Results, startTime, endTime time.Time) ScanMetadata {
	stats := c.generateStats(scanResults, endTime.Sub(startTime))
	ruleStats := c.generateRuleStats(scanResults)

	metadata := ScanMetadata{
		StartTime:          startTime,
		EndTime:            endTime,
		CoresAvailable:     utils.AvailableCPUs(),
		DiffAware:          c.ScanParams.SCIInfo.DiffAware.Enabled,
		Stats:              stats,
		RuleStats:          ruleStats,
		Incomplete:         scanResults.Incomplete(),
		KustomizeSafetyNet: scanResults.kustomizeSafetyNet,
	}

	return metadata
}

func (c *Client) generateStats(scanResults *Results, scanDuration time.Duration) ScanStats {
	violationBreakdowns := make(map[string]map[string]int)
	severitySet := make(map[model.Severity]bool)
	for _, sev := range model.AllSeverities {
		severitySet[sev] = true
	}

	violations := 0
	// nolint:gocritic
	for _, vuln := range scanResults.Results {
		// Suppressed vulnerabilities are kept in scanResults so they can be
		// emitted as SARIF `suppressions`, but they must not count toward
		// metadata stats or per-rule breakdowns that feed CLI exit codes.
		if vuln.IsSuppressed {
			continue
		}
		if !severitySet[vuln.Severity] {
			continue
		}

		if _, exists := violationBreakdowns[string(vuln.Severity)]; !exists {
			violationBreakdowns[string(vuln.Severity)] = make(map[string]int)
		}

		violationBreakdowns[string(vuln.Severity)][vuln.QueryID]++
		violations++
	}

	return ScanStats{
		Violations:           violations,
		Files:                c.Tracker.FoundFiles,
		Rules:                c.Tracker.ExecutedQueries,
		Duration:             scanDuration,
		ViolationBreakdowns:  violationBreakdowns,
		ResourcesScanned:     c.Tracker.FoundResources,
		DuplicateDocumentIDs: scanResults.DuplicateDocumentIDs,
	}
}

func (c *Client) generateRuleStats(scanResults *Results) RuleStats {
	failedQueries := make([]string, 0, len(scanResults.FailedQueries))
	longest := getLongestRunningQuery(scanResults.Results)

	return RuleStats{
		TimedOut:          failedQueries,
		MostExpensiveRule: longest,
		SlowestRule:       longest,
	}
}

func getLongestRunningQuery(vulns []model.Vulnerability) RuleTiming {
	longestQuery := ""
	longestQueryTime := time.Duration(0)
	// nolint:gocritic
	for _, vuln := range vulns {
		if vuln.QueryDuration > longestQueryTime {
			longestQueryTime = vuln.QueryDuration
			longestQuery = vuln.QueryName
		}
	}
	return RuleTiming{
		Name: longestQuery,
		Time: longestQueryTime,
	}
}
