/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package engine

import (
	"context"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/internal/storage"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/stretchr/testify/require"
)

// instanceFindings are the findings the instances of one count-expanded
// resource block raise: one per instance document, all of one identity.
func instanceFindings(instances int, line int) []model.Vulnerability {
	out := make([]model.Vulnerability, 0, instances)
	for i := 0; i < instances; i++ {
		out = append(out, model.Vulnerability{
			FileName: "modules/app/main.tf", Platform: "Terraform", QueryID: "q",
			ResourceType: "aws_s3_bucket", ResourceName: "replica",
			ModuleCallChain: "stack/main.tf|module.app",
			Line:            line + i, SearchKey: "aws_s3_bucket[replica].acl",
		})
	}
	return out
}

// decodeAll gives set the findings a rule raised, in the order
// DecodeQueryResults would, and returns what it kept.
func decodeAll(set *findingSet, raised []model.Vulnerability) []model.Vulnerability {
	for i := range raised {
		v := raised[i]
		set.addRouted(context.Background(), nil, &v)
	}
	return set.findings()
}

func TestFindingSet_KeepsTheFirstFindingOfEachIdentity(t *testing.T) {
	set := newFindingSet(true, nil)
	raised := instanceFindings(3, 10)
	other := raised[0]
	other.ResourceName = "primary"
	raised = append(raised, other)

	got := decodeAll(set, raised)

	require.Len(t, got, 2)
	require.Equal(t, 10, got[0].Line, "the first instance's finding is the one kept")
	require.Equal(t, "primary", got[1].ResourceName, "a different identity is kept on its own")
}

// The replacement path must not depend on arrival: a later-arriving finding
// with a lower order displaces the retained duplicate, including on
// same-line ties, and what the set keeps is what storage keeps.
func TestFindingSet_KeepsTheFirstFindingWhateverTheArrivalOrder(t *testing.T) {
	raised := instanceFindings(3, 10)
	tie := raised[0]
	tie.SearchValue = "z" // same file, line and search key, lower order without it
	raised = append(raised, tie)

	orders := [][]int{
		{0, 1, 2, 3}, {3, 2, 1, 0}, {2, 3, 0, 1}, {1, 0, 3, 2}, {3, 0, 2, 1},
	}
	var want []model.Vulnerability
	for _, order := range orders {
		arriving := make([]model.Vulnerability, 0, len(order))
		for _, i := range order {
			arriving = append(arriving, raised[i])
		}

		kept := decodeAll(newFindingSet(true, nil), arriving)
		require.Len(t, kept, 1)
		stored := model.FirstFindingPerIdentity(append([]model.Vulnerability(nil), arriving...))
		require.Equal(t, stored, kept,
			"what the set keeps must be what storage keeps, whatever the arrival order")

		canonical := append([]model.Vulnerability(nil), kept...)
		model.SortFindings(canonical)
		if want == nil {
			want = canonical
			require.Equal(t, 10, canonical[0].Line, "the earliest line is the one kept")
			require.Empty(t, canonical[0].SearchValue, "the same-line tie goes to the lower search value")
			continue
		}
		require.Equal(t, want, canonical, "the kept finding must not depend on the arrival order")
	}
}

// What the set keeps must be what the scan reports, so that keeping findings
// as they are decoded cannot change a report.
func TestFindingSet_KeepsWhatStorageReports(t *testing.T) {
	ctx := context.Background()
	raised := append(instanceFindings(3, 10), instanceFindings(2, 40)...)
	raised[3].ResourceName = "other"
	raised[4].ResourceName = "other"

	direct := storage.NewMemoryStorage()
	require.NoError(t, direct.SaveVulnerabilities(ctx, append([]model.Vulnerability(nil), raised...)))
	want, err := direct.GetVulnerabilities(ctx, "")
	require.NoError(t, err)

	kept := decodeAll(newFindingSet(true, nil), raised)
	reduced := storage.NewMemoryStorage()
	require.NoError(t, reduced.SaveVulnerabilities(ctx, append([]model.Vulnerability(nil), kept...)))
	got, err := reduced.GetVulnerabilities(ctx, "")
	require.NoError(t, err)

	require.Equal(t, want, got)
	require.ElementsMatch(t, want, kept, "nothing is left for storage to deduplicate")
}

