/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package model

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestMostSignificantChangeAction(t *testing.T) {
	require.Equal(t, "update", MostSignificantChangeAction("no_op", "update"), "a changed instance is not hidden by an unchanged one")
	require.Equal(t, "update", MostSignificantChangeAction("update", "no_op"))
	require.Equal(t, "replace", MostSignificantChangeAction("create", "replace"))
	require.Empty(t, MostSignificantChangeAction("delete", ""), "an unknown action is never turned into a known unchanged one")
	require.Empty(t, MostSignificantChangeAction("", "read"))
	require.Equal(t, "forget", MostSignificantChangeAction("delete", "forget"), "a forgotten object outlives a deleted one")
	require.Equal(t, "forget", MostSignificantChangeAction("forget", "read"))
	require.Empty(t, MostSignificantChangeAction("forget", ""))
}

func TestIaCResourceForSARIF(t *testing.T) {
	require.Equal(t, &IaCResourceSARIF{DetectionSources: []string{"hcl"}},
		IaCResourceForSARIF("create", false, TerraformSourceHCL), "an HCL-only finding reports no change")
	require.Equal(t, &IaCResourceSARIF{DetectionSources: []string{"plan"}, Change: &IaCResourceChange{Action: "no_op"}},
		IaCResourceForSARIF("no_op", false, TerraformSourceTFPlan))
	require.Equal(t, &IaCResourceSARIF{DetectionSources: []string{"hcl", "plan"}, Change: &IaCResourceChange{Action: "create"}},
		IaCResourceForSARIF("create", false, TerraformSourceTFPlanHCL))
	require.Equal(t, &IaCResourceSARIF{DetectionSources: []string{"plan"}}, IaCResourceForSARIF("", false, TerraformSourceTFPlan))
	require.Equal(t, &IaCResourceSARIF{DetectionSources: []string{"plan"}, Change: &IaCResourceChange{Action: "no_op", IsImporting: true}},
		IaCResourceForSARIF("no_op", true, TerraformSourceTFPlan), "an unchanged resource can be imported")
	require.Equal(t, &IaCResourceSARIF{DetectionSources: []string{"hcl"}}, IaCResourceForSARIF("no_op", true, TerraformSourceHCL))
	require.Nil(t, IaCResourceForSARIF("create", false, ""), "nothing to report outside Terraform")
}
