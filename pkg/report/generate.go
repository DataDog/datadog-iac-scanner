/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package report

import (
	"context"
	"strings"

	"github.com/DataDog/datadog-iac-scanner/internal/metrics"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/rs/zerolog/log"
)

const (
	formatSarif      = "sarif"
	formatSimpleJSON = "simple-json"
)

var reportGenerators = map[string]func(ctx context.Context, path, filename string, body interface{}, sciInfo *model.SCIInfo) error{
	"json":           PrintJSONReport,
	formatSarif:      PrintSarifReport,
	"html":           PrintHTMLReport,
	"glsast":         PrintGitlabSASTReport,
	"pdf":            PrintPdfReport,
	"sonarqube":      PrintSonarQubeReport,
	"cyclonedx":      PrintCycloneDxReport,
	"junit":          PrintJUnitReport,
	"asff":           PrintASFFReport,
	"csv":            PrintCSVReport,
	"codeclimate":    PrintCodeClimateReport,
	formatSimpleJSON: PrintSimpleJSONReport,
}

// GetSupportedReportFormats returns the CLI-supported report formats.
func GetSupportedReportFormats() []string {
	return []string{formatSarif, formatSimpleJSON}
}

// GenerateReport executes each requested report generator.
//
// Suppressed findings are kept in the Summary so SARIF can emit them under
// `suppressions[]`; every other report format gets a filtered copy that drops
// them, matching the CLI counters and avoiding leaks into json/csv/gitlab/etc.
func GenerateReport(ctx context.Context, path, filename string, body interface{}, formats []string, sciInfo *model.SCIInfo) error {
	log.Debug().Msgf("report.GenerateReport()")
	metrics.Metric.Start("generate_report")
	defer metrics.Metric.Stop()

	// The filtered copy holds every reported finding again, so it is built
	// only once a format that reads it is reached.
	nonSarifBody := body
	filtered := false

	var err error
	for _, format := range formats {
		format = strings.ToLower(format)
		target := body
		if format != formatSarif {
			if summary, ok := body.(*model.Summary); ok && !filtered {
				nonSarifBody, filtered = summary.WithoutSuppressed(), true
			}
			target = nonSarifBody
		}
		if err = reportGenerators[format](ctx, path, filename, target, sciInfo); err != nil {
			log.Error().Msgf("Failed to generate %s report", format)
			break
		}
	}
	return err
}
