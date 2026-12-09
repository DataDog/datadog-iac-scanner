package test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/featureflags"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/scan"
	"github.com/stretchr/testify/require"
)

func TestHelmRandomNameFingerprint(t *testing.T) {
	var previous string
	for range 3 {
		params, ctx := scan.GetDefaultParameters(context.Background(), "")
		params.RepoPath = mustAbs(t, ".")
		params.Path = []string{filepath.Join(params.RepoPath, "fixtures", "helm-random-name")}
		params.QueriesPath = []string{mustAbs(t, "testdata/rules/k8s")}
		params.ChangedDefaultQueryPath = true
		params.OutputPath = t.TempDir()
		params.OutputName = "helm-findings"
		params.Platform = []string{"kubernetes"}
		params.FlagEvaluator = featureflags.NewLocalEvaluator()
		params.SCIInfo = model.SCIInfo{RepositoryCommitInfo: model.RepositoryCommitInfo{
			RepositoryUrl: "test/url", CommitSHA: "test/hash", Branch: "test/branch",
		}}

		_, err := executeScan(ctx, params)
		require.NoError(t, err)
		data, err := os.ReadFile(filepath.Join(params.OutputPath, "helm-findings.sarif"))
		require.NoError(t, err)
		var report struct {
			Runs []struct {
				Results []struct {
					PartialFingerprints map[string]string       `json:"partialFingerprints"`
					Properties          struct{ Tags []string } `json:"properties"`
				} `json:"results"`
			} `json:"runs"`
		}
		require.NoError(t, json.Unmarshal(data, &report))
		require.Len(t, report.Runs, 1)
		require.Len(t, report.Runs[0].Results, 1)
		finding := report.Runs[0].Results[0]
		require.Regexp(t, `IAC_RESOURCE_NAME:example-[a-z0-9]{12}`, finding.Properties.Tags)
		fingerprint := finding.PartialFingerprints["DATADOG_FINGERPRINT"]
		require.NotEmpty(t, fingerprint)
		if previous != "" {
			require.Equal(t, previous, fingerprint)
		}
		previous = fingerprint
	}
}
