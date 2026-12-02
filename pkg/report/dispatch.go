/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package report

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/DataDog/datadog-iac-scanner/internal/metrics"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/rs/zerolog/log"
)

const (
	// FormatSarif is the SARIF report format identifier.
	FormatSarif      = "sarif"
	formatSimpleJSON = "simple-json"
)

var reportGenerators = map[string]func(ctx context.Context, path, filename string, summary *model.Summary, sciInfo *model.SCIInfo) error{
	FormatSarif:      printSarifReport,
	formatSimpleJSON: printSimpleJSONReport,
}

// GetSupportedReportFormats returns the CLI-supported report output formats.
func GetSupportedReportFormats() []string {
	return slices.Sorted(maps.Keys(reportGenerators))
}

// GenerateReport executes each requested report generator.
//
// Suppressed findings are kept in the Summary so SARIF can emit them under
// `suppressions[]`; every other report format gets a filtered copy that drops
// them, matching the CLI counters and avoiding leaks into non-SARIF outputs.
func GenerateReport(ctx context.Context, path, filename string, summary *model.Summary, formats []string, sciInfo *model.SCIInfo) error {
	log.Debug().Msgf("report.GenerateReport()")
	metrics.Metric.Start("generate_report")
	defer metrics.Metric.Stop()

	// The filtered copy holds every reported finding again, so it is built
	// only once a format that reads it is reached.
	var nonSarifSummary *model.Summary

	var err error
	for _, format := range formats {
		format = strings.ToLower(format)
		target := summary
		if format != FormatSarif && summary != nil {
			if nonSarifSummary == nil {
				nonSarifSummary = summary.WithoutSuppressed()
			}
			target = nonSarifSummary
		}
		generator, ok := reportGenerators[format]
		if !ok {
			err = fmt.Errorf("unsupported report format: %s", format)
			log.Error().Msgf("Failed to generate %s report: %v", format, err)
			break
		}
		if err = generator(ctx, path, filename, target, sciInfo); err != nil {
			log.Error().Msgf("Failed to generate %s report", format)
			break
		}
	}
	return err
}
