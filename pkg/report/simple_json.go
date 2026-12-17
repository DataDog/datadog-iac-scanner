/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package report

import (
	"context"
	"strings"

	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	reportModel "github.com/DataDog/datadog-iac-scanner/pkg/report/model"
)

// SimpleJSONFinding represents one finding in the simple-json report.
type SimpleJSONFinding struct {
	QueryID     string `json:"queryID"`
	QueryName   string `json:"queryName"`
	Severity    string `json:"severity"`
	Platform    string `json:"platform"`
	Line        int    `json:"line"`
	FileName    string `json:"fileName"`
	FingerPrint string `json:"fingerPrint"`
}

// printSimpleJSONReport prints a flat JSON array of findings, one entry per (query × file) pair,
// each at the place SARIF reports it.
func printSimpleJSONReport(ctx context.Context, path, filename string, summary *model.Summary, sciInfo *model.SCIInfo) error {
	if !strings.HasSuffix(filename, ".simple.json") {
		filename += ".simple.json"
	}

	var planDir *model.PlanDir
	if sciInfo != nil {
		planDir = sciInfo.PlanDir
	}
	findings := []SimpleJSONFinding{}
	if summary != nil {
		for i := range summary.Queries {
			q := &summary.Queries[i]
			for j := range q.Files {
				// The finding is placed as in SARIF; SARIF logs the ones it skips.
				fileName, location, err := reportModel.ReportedPlace(&q.Files[j], planDir)
				if err != nil {
					continue
				}
				line := q.Files[j].Line
				if location != nil {
					line = location.LineStart
				}
				findings = append(findings, SimpleJSONFinding{
					QueryID:     q.QueryID,
					QueryName:   q.QueryName,
					Severity:    string(q.Severity),
					Platform:    q.Platform,
					Line:        line,
					FileName:    fileName,
					FingerPrint: q.Files[j].Fingerprint,
				})
			}
		}
	}

	return ExportJSONReport(ctx, path, filename, findings)
}
