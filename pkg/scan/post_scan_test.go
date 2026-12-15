package scan

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DataDog/datadog-iac-scanner/internal/tracker"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/printer"
	"github.com/DataDog/datadog-iac-scanner/pkg/utils"
	"github.com/stretchr/testify/require"
)

func Test_GetSummary(t *testing.T) {
	tests := []struct {
		name           string
		scanStartTime  time.Time
		endTime        time.Time
		scanParameters Parameters
		tracker        tracker.CITracker
		results        []model.Vulnerability
		pathParameters model.PathParameters
		expectedResult model.Summary
	}{
		{
			name: "test valid getSummary",
			tracker: tracker.CITracker{
				FoundFiles:       1,
				FoundCountLines:  1,
				ParsedCountLines: 1,
				IgnoreCountLines: 0,
				ParsedFiles:      1,
				LoadedQueries:    2,
				ExecutingQueries: 1,
				ExecutedQueries:  1,

				ParsedTerraformPlans: 2,
			},
			scanParameters: Parameters{},
			results: []model.Vulnerability{
				{
					ScanID:    "console",
					FileID:    "ac0e0a60afa5543f6b26b90cecbf38da3341f44161289c172c91ea1a49652620",
					FileName:  "/assets/queries/terraform/alicloud/action_trail_logging_all_regions_disabled/test/positive2.tf",
					QueryID:   "c065b98e-1515-4991-9dca-b602bd6a2fbb",
					QueryName: "Action Trail Logging For All Regions Disabled",
				},
			},
			endTime: time.Time{},
			pathParameters: model.PathParameters{
				ScannedPaths: []string{
					"./assets/queries/terraform/alicloud/action_trail_logging_all_regions_disabled",
					"./assets/queries/terraform/alicloud/actiontrail_trail_oss_bucket_is_publicly_accessible",
				},
				PathExtractionMap: map[string]model.ExtractedPathObject{
					"/tmp/remote-module-cache/vpc": {
						Path: "https://user:secret@github.com/org/vpc.git?ref=v1.0.0",
					},
				},
			},
			expectedResult: model.Summary{
				Version: "",
				Counters: model.Counters{
					ScannedFiles:           1,
					ScannedFilesLines:      1,
					ParsedFiles:            1,
					ParsedFilesLines:       1,
					FailedToScanFiles:      0,
					TotalQueries:           2,
					FailedToExecuteQueries: 0,
					TerraformPlans:         2,
				},
				SeveritySummary: model.SeveritySummary{
					ScanID: "",
					SeverityCounters: map[model.Severity]int{
						"TRACE":    0,
						"INFO":     0,
						"LOW":      0,
						"MEDIUM":   0,
						"HIGH":     0,
						"CRITICAL": 0,
						"":         1,
					},
					TotalCounter: 1,
				},
				ScannedPaths: []string{
					"./assets/queries/terraform/alicloud/action_trail_logging_all_regions_disabled",
					"./assets/queries/terraform/alicloud/actiontrail_trail_oss_bucket_is_publicly_accessible",
					"https://github.com/org/vpc.git?ref=v1.0.0",
				},
			},
		},
	}

	ctx := context.Background()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := Client{}
			c.Tracker = &tt.tracker
			c.ScanParams = &tt.scanParameters

			v := c.getSummary(ctx, tt.results, tt.endTime, tt.pathParameters)

			require.Equal(t, tt.expectedResult.Counters, v.Counters)
			require.Equal(t, tt.expectedResult.SeveritySummary, v.SeveritySummary)
			require.ElementsMatch(t, tt.expectedResult.ScannedPaths, v.ScannedPaths)
		})
	}
}

func Test_PrintOutput(t *testing.T) {

	tests := []struct {
		name       string
		outputPath string
		filename   string
		body       model.Summary
		formats    []string
	}{
		{
			name:       "print result without output file",
			outputPath: "",
			filename:   "results",
			body: model.Summary{
				Version: "",
				Counters: model.Counters{
					ScannedFiles:           10,
					ScannedFilesLines:      76,
					ParsedFiles:            10,
					ParsedFilesLines:       76,
					FailedToScanFiles:      0,
					TotalQueries:           1040,
					FailedToExecuteQueries: 0,
				},
				SeveritySummary: model.SeveritySummary{
					ScanID:            "console",
					SeverityCounters:  map[model.Severity]int{},
					TotalCounter:      14,
				},
				Times: model.Times{},
				ScannedPaths: []string{
					"./assets/queries/terraform/alicloud/action_trail_logging_all_regions_disabled",
				},
				Queries: model.QueryResultSlice{},
				FilePaths: map[string]string{
					"assets/queries/terraform/alicloud/action_trail_logging_all_regions_disabled/test/positive7.tf": "/home/miguel/cx/kics/assets/queries/terraform/alicloud/action_trail_logging_all_regions_disabled/test/positive7.tf",
					"assets/queries/terraform/alicloud/action_trail_logging_all_regions_disabled/test/positive5.tf": "/home/miguel/cx/kics/assets/queries/terraform/alicloud/action_trail_logging_all_regions_disabled/test/positive5.tf",
					"assets/queries/terraform/alicloud/action_trail_logging_all_regions_disabled/test/positive6.tf": "/home/miguel/cx/kics/assets/queries/terraform/alicloud/action_trail_logging_all_regions_disabled/test/positive6.tf",
					"assets/queries/terraform/alicloud/action_trail_logging_all_regions_disabled/test/positive3.tf": "/home/miguel/cx/kics/assets/queries/terraform/alicloud/action_trail_logging_all_regions_disabled/test/positive3.tf",
					"assets/queries/terraform/alicloud/action_trail_logging_all_regions_disabled/test/positive8.tf": "/home/miguel/cx/kics/assets/queries/terraform/alicloud/action_trail_logging_all_regions_disabled/test/positive8.tf",
					"assets/queries/terraform/alicloud/action_trail_logging_all_regions_disabled/test/positive1.tf": "/home/miguel/cx/kics/assets/queries/terraform/alicloud/action_trail_logging_all_regions_disabled/test/positive1.tf",
					"assets/queries/terraform/alicloud/action_trail_logging_all_regions_disabled/test/positive4.tf": "/home/miguel/cx/kics/assets/queries/terraform/alicloud/action_trail_logging_all_regions_disabled/test/positive4.tf",
					"assets/queries/terraform/alicloud/action_trail_logging_all_regions_disabled/test/positive2.tf": "/home/miguel/cx/kics/assets/queries/terraform/alicloud/action_trail_logging_all_regions_disabled/test/positive2.tf",
					"assets/queries/terraform/alicloud/action_trail_logging_all_regions_disabled/test/positive9.tf": "/home/miguel/cx/kics/assets/queries/terraform/alicloud/action_trail_logging_all_regions_disabled/test/positive9.tf",
				},
			},
			formats: []string{
				"sarif",
			},
		},
		{
			name:       "print with output path",
			outputPath: filepath.Join("..", ".."),
			filename:   "results",
			body: model.Summary{
				Version: "",
				Counters: model.Counters{
					ScannedFiles:           10,
					ScannedFilesLines:      76,
					ParsedFiles:            10,
					ParsedFilesLines:       76,
					FailedToScanFiles:      0,
					TotalQueries:           1040,
					FailedToExecuteQueries: 0,
				},
				SeveritySummary: model.SeveritySummary{
					ScanID:            "console",
					SeverityCounters:  map[model.Severity]int{},
					TotalCounter:      14,
				},
				Times: model.Times{},
				ScannedPaths: []string{
					"./assets/queries/terraform/alicloud/action_trail_logging_all_regions_disabled",
				},
				Queries: model.QueryResultSlice{},
				FilePaths: map[string]string{
					"assets/queries/terraform/alicloud/action_trail_logging_all_regions_disabled/test/positive7.tf": "/home/miguel/cx/kics/assets/queries/terraform/alicloud/action_trail_logging_all_regions_disabled/test/positive7.tf",
					"assets/queries/terraform/alicloud/action_trail_logging_all_regions_disabled/test/positive5.tf": "/home/miguel/cx/kics/assets/queries/terraform/alicloud/action_trail_logging_all_regions_disabled/test/positive5.tf",
					"assets/queries/terraform/alicloud/action_trail_logging_all_regions_disabled/test/positive6.tf": "/home/miguel/cx/kics/assets/queries/terraform/alicloud/action_trail_logging_all_regions_disabled/test/positive6.tf",
					"assets/queries/terraform/alicloud/action_trail_logging_all_regions_disabled/test/positive3.tf": "/home/miguel/cx/kics/assets/queries/terraform/alicloud/action_trail_logging_all_regions_disabled/test/positive3.tf",
					"assets/queries/terraform/alicloud/action_trail_logging_all_regions_disabled/test/positive8.tf": "/home/miguel/cx/kics/assets/queries/terraform/alicloud/action_trail_logging_all_regions_disabled/test/positive8.tf",
					"assets/queries/terraform/alicloud/action_trail_logging_all_regions_disabled/test/positive1.tf": "/home/miguel/cx/kics/assets/queries/terraform/alicloud/action_trail_logging_all_regions_disabled/test/positive1.tf",
					"assets/queries/terraform/alicloud/action_trail_logging_all_regions_disabled/test/positive4.tf": "/home/miguel/cx/kics/assets/queries/terraform/alicloud/action_trail_logging_all_regions_disabled/test/positive4.tf",
					"assets/queries/terraform/alicloud/action_trail_logging_all_regions_disabled/test/positive2.tf": "/home/miguel/cx/kics/assets/queries/terraform/alicloud/action_trail_logging_all_regions_disabled/test/positive2.tf",
					"assets/queries/terraform/alicloud/action_trail_logging_all_regions_disabled/test/positive9.tf": "/home/miguel/cx/kics/assets/queries/terraform/alicloud/action_trail_logging_all_regions_disabled/test/positive9.tf",
				},
			},
			formats: []string{
				"sarif",
			},
		},
		{
			name:       "print with empty formats",
			outputPath: filepath.Join("..", ".."),
			filename:   "results",
			body: model.Summary{
				Version: "",
				Counters: model.Counters{
					ScannedFiles:           10,
					ScannedFilesLines:      76,
					ParsedFiles:            10,
					ParsedFilesLines:       76,
					FailedToScanFiles:      0,
					TotalQueries:           1040,
					FailedToExecuteQueries: 0,
				},
				SeveritySummary: model.SeveritySummary{
					ScanID:            "console",
					SeverityCounters:  map[model.Severity]int{},
					TotalCounter:      14,
				},
				Times: model.Times{},
				ScannedPaths: []string{
					"./assets/queries/terraform/alicloud/action_trail_logging_all_regions_disabled",
				},
				Queries: model.QueryResultSlice{},
				FilePaths: map[string]string{
					"assets/queries/terraform/alicloud/action_trail_logging_all_regions_disabled/test/positive7.tf": "/home/miguel/cx/kics/assets/queries/terraform/alicloud/action_trail_logging_all_regions_disabled/test/positive7.tf",
					"assets/queries/terraform/alicloud/action_trail_logging_all_regions_disabled/test/positive5.tf": "/home/miguel/cx/kics/assets/queries/terraform/alicloud/action_trail_logging_all_regions_disabled/test/positive5.tf",
					"assets/queries/terraform/alicloud/action_trail_logging_all_regions_disabled/test/positive6.tf": "/home/miguel/cx/kics/assets/queries/terraform/alicloud/action_trail_logging_all_regions_disabled/test/positive6.tf",
					"assets/queries/terraform/alicloud/action_trail_logging_all_regions_disabled/test/positive3.tf": "/home/miguel/cx/kics/assets/queries/terraform/alicloud/action_trail_logging_all_regions_disabled/test/positive3.tf",
					"assets/queries/terraform/alicloud/action_trail_logging_all_regions_disabled/test/positive8.tf": "/home/miguel/cx/kics/assets/queries/terraform/alicloud/action_trail_logging_all_regions_disabled/test/positive8.tf",
					"assets/queries/terraform/alicloud/action_trail_logging_all_regions_disabled/test/positive1.tf": "/home/miguel/cx/kics/assets/queries/terraform/alicloud/action_trail_logging_all_regions_disabled/test/positive1.tf",
					"assets/queries/terraform/alicloud/action_trail_logging_all_regions_disabled/test/positive4.tf": "/home/miguel/cx/kics/assets/queries/terraform/alicloud/action_trail_logging_all_regions_disabled/test/positive4.tf",
					"assets/queries/terraform/alicloud/action_trail_logging_all_regions_disabled/test/positive2.tf": "/home/miguel/cx/kics/assets/queries/terraform/alicloud/action_trail_logging_all_regions_disabled/test/positive2.tf",
					"assets/queries/terraform/alicloud/action_trail_logging_all_regions_disabled/test/positive9.tf": "/home/miguel/cx/kics/assets/queries/terraform/alicloud/action_trail_logging_all_regions_disabled/test/positive9.tf",
				},
			},
			formats: []string{},
		},
	}

	ctx := context.Background()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			outputPath := tt.outputPath
			if outputPath != "" {
				outputPath = t.TempDir()
			}
			err := printOutput(ctx, outputPath, tt.filename, &tt.body, tt.formats, &model.SCIInfo{})
			require.NoError(t, err)
		})
	}

}

func Test_resolveOutputs(t *testing.T) {
	tests := []struct {
		name        string
		scanResults *Results
		scanParams  Parameters
		tracker     tracker.CITracker
		sevSummary  model.SeveritySummary
	}{
		{
			name:        "empty results",
			scanResults: nil,
			scanParams: Parameters{
				Path: []string{
					filepath.Join("..", "..", "lib"),
				},
			},
			tracker: tracker.CITracker{
				ExecutingQueries: 0,
				ExecutedQueries:  0,
				FoundFiles:       0,
				LoadedQueries:    0,
				ParsedFiles:      0,
				FoundCountLines:  0,
				ParsedCountLines: 0,
			},
		},
	}

	ctx := context.Background()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := Client{}
			c.Tracker = &tt.tracker
			c.ScanParams = &tt.scanParams
			c.Printer = printer.NewPrinter()
			md, err := c.postScan(ctx, tt.scanResults)
			require.NotNil(t, md)
			require.NoError(t, err)
		})
	}
}

func Test_GetScanMetadata(t *testing.T) {
	tests := []struct {
		name             string
		tracker          tracker.CITracker
		scanStartTime    time.Time
		endTime          time.Time
		results          *Results
		expectedMetadata ScanMetadata
	}{
		{
			name: "test valid getScanMetadata",
			tracker: tracker.CITracker{
				FoundFiles:       1,
				FoundCountLines:  1,
				ParsedCountLines: 1,
				IgnoreCountLines: 0,
				ParsedFiles:      1,
				LoadedQueries:    2,
				ExecutingQueries: 1,
				ExecutedQueries:  1,
			},
			results: &Results{
				Files: model.FileMetadatas{
					&model.FileMetadata{
						ScanID:            "Test2",
						ID:                "Test2",
						Kind:              model.KindTerraform,
						OriginalData:      "",
						LinesOriginalData: utils.SplitLines(""),
					},
				},
				Results: []model.Vulnerability{
					{
						ScanID:    "console",
						FileID:    "ac0e0a60afa5543f6b26b90cecbf38da3341f44161289c172c91ea1a49652620",
						FileName:  "/assets/queries/terraform/alicloud/action_trail_logging_all_regions_disabled/test/positive2.tf",
						QueryID:   "c065b98e-1515-4991-9dca-b602bd6a2fbb",
						QueryName: "Action Trail Logging For All Regions Disabled",
						Severity:  "MEDIUM",
					},
				},
			},
			scanStartTime: time.Time{},
			endTime:       time.Time{}.Add(time.Minute),
			expectedMetadata: ScanMetadata{
				StartTime:      time.Time{},
				EndTime:        time.Time{}.Add(time.Minute),
				CoresAvailable: 1,
				DiffAware:      false,
				Stats: ScanStats{
					Violations: 1,
					Files:      1,
					Rules:      1,
					Duration:   time.Minute,
					ViolationBreakdowns: map[string]map[string]int{
						"MEDIUM": {"c065b98e-1515-4991-9dca-b602bd6a2fbb": 1},
					},
				},
				RuleStats: RuleStats{
					TimedOut: nil,
					MostExpensiveRule: RuleTiming{
						Name: "Action Trail Logging For All Regions Disabled",
						Time: time.Minute,
					},
					SlowestRule: RuleTiming{
						Name: "Action Trail Logging For All Regions Disabled",
						Time: time.Minute,
					},
				},
			},
		},
		{
			// Suppressed findings must be carried in the SARIF output but must
			// not inflate Violations or ViolationBreakdowns (those drive CLI
			// exit codes and downstream metadata).
			name: "suppressed vulnerabilities are excluded from stats",
			tracker: tracker.CITracker{
				FoundFiles:       1,
				ExecutedQueries:  1,
				ExecutingQueries: 1,
				LoadedQueries:    1,
			},
			results: &Results{
				Files: model.FileMetadatas{
					&model.FileMetadata{
						ScanID:            "test",
						ID:                "test",
						Kind:              model.KindTerraform,
						OriginalData:      "",
						LinesOriginalData: utils.SplitLines(""),
					},
				},
				Results: []model.Vulnerability{
					{
						ScanID:    "console",
						QueryID:   "q-active",
						QueryName: "Active",
						Severity:  model.SeverityMedium,
					},
					{
						ScanID:                   "console",
						QueryID:                  "q-suppressed",
						QueryName:                "Suppressed",
						Severity:                 model.SeverityHigh,
						IsSuppressed:             true,
						SuppressionKind:          model.SuppressionKindInSource,
						SuppressionJustification: model.SuppressionJustificationIgnoreComment,
					},
				},
			},
			scanStartTime: time.Time{},
			endTime:       time.Time{}.Add(time.Minute),
			expectedMetadata: ScanMetadata{
				StartTime:      time.Time{},
				EndTime:        time.Time{}.Add(time.Minute),
				CoresAvailable: 1,
				DiffAware:      false,
				Stats: ScanStats{
					Violations: 1,
					Files:      1,
					Rules:      1,
					Duration:   time.Minute,
					ViolationBreakdowns: map[string]map[string]int{
						string(model.SeverityMedium): {"q-active": 1},
					},
				},
			},
		},
	}

	ctx := context.Background()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := Client{}
			c.Tracker = &tt.tracker
			c.ScanParams, _ = GetDefaultParameters(ctx, ".")
			v := c.generateMetadata(tt.results, tt.scanStartTime, tt.endTime)

			require.Equal(t, tt.expectedMetadata.StartTime, v.StartTime)
			require.Equal(t, tt.expectedMetadata.Stats.Violations, v.Stats.Violations)
			require.Equal(t, tt.expectedMetadata.Stats.ViolationBreakdowns, v.Stats.ViolationBreakdowns)
		})
	}
}

// A YAML file the global path filters exclude does not mark the SARIF run unsuccessful with its
// parse diagnostics.
func TestPostScanSkipsDiagnosticsOfExcludedFiles(t *testing.T) {
	var aliases strings.Builder
	aliases.WriteString("v0: &v0 [one,two,three,four,five,six,seven,eight,nine,ten]\n")
	for i := 1; i <= 8; i++ {
		fmt.Fprintf(&aliases, "v%d: &v%d [%s]\n", i, i, strings.TrimSuffix(strings.Repeat(fmt.Sprintf("*v%d,", i-1), 10), ","))
	}
	pod := "apiVersion: v1\nkind: Pod\nmetadata: {name: test}\nspec: {hostNetwork: true}\n"
	root := writeRepo(t, map[string]string{
		"app/pod.yaml":     pod,
		"ignored/pod.yaml": aliases.String() + pod,
	})
	for name, ignored := range map[string]bool{"no filter": false, "ignored": true} {
		t.Run(name, func(t *testing.T) {
			params := terraformParams(root)
			params.Platform = []string{"Kubernetes"}
			if ignored {
				params.Config.IgnorePaths = []string{filepath.Join(root, "ignored")}
			}
			scanWithRules(t, context.Background(), params, inventoryTestQuery)
			invocations := readSARIFRun(t, params).Invocations
			if ignored {
				require.Empty(t, invocations)
			} else {
				require.Len(t, invocations, 1)
				require.False(t, invocations[0].ExecutionSuccessful)
			}
		})
	}
}
