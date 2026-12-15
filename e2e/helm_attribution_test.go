package e2e

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/test"

	"github.com/DataDog/datadog-iac-scanner/e2e/utils"
	reportmodel "github.com/DataDog/datadog-iac-scanner/pkg/report/model"
	"github.com/stretchr/testify/require"
)

func Test_E2E_HelmDuplicateUnpackedDependencyAttribution(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping E2E tests in short mode")
	}
	scanner, err := filepath.Abs(utils.GetScannerLocalBin())
	require.NoError(t, err)
	if _, err := os.Stat(scanner); os.IsNotExist(err) {
		test.SkipOrFailInCIf(t, "build the scanner binary in bin/ to run CLI e2e tests")
	} else {
		require.NoError(t, err)
	}

	repo := createTempRepo(t)
	input := filepath.Join(repo, "chart")
	require.NoError(t, os.CopyFS(input, os.DirFS("fixtures/helm-duplicate-unpacked")))
	_, sarif := scanDeterminismFixture(t, scanner, repo, input, writeDeterminismBundle(t), "1")

	var report struct {
		Runs []struct {
			Results []struct {
				RuleID    string                      `json:"ruleId"`
				Locations []reportmodel.SarifLocation `json:"locations"`
			} `json:"results"`
		} `json:"runs"`
	}
	require.NoError(t, json.Unmarshal(sarif, &report))
	require.Len(t, report.Runs, 1)
	require.Len(t, report.Runs[0].Results, 2)
	locations := map[string]int{}
	for _, result := range report.Runs[0].Results {
		require.Equal(t, helmFinding, result.RuleID)
		require.Len(t, result.Locations, 1)
		location := result.Locations[0].PhysicalLocation
		locations[location.ArtifactLocation.ArtifactURI] = location.Region.StartLine
	}
	require.Equal(t, map[string]int{
		"chart/charts/first-copy/templates/first-service.yaml":   4,
		"chart/charts/second-copy/templates/second-service.yaml": 6,
	}, locations)
}
