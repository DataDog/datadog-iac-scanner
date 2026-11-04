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
}

func TestIaCResourceForSARIF(t *testing.T) {
	require.Equal(t, &IaCResourceSARIF{DetectionSources: []string{"hcl"}},
		IaCResourceForSARIF("create", TerraformSourceHCL), "an HCL-only finding reports no change")
	require.Equal(t, &IaCResourceSARIF{DetectionSources: []string{"plan"}, Change: &IaCResourceChange{Action: "no_op"}},
		IaCResourceForSARIF("no_op", TerraformSourceTFPlan))
	require.Equal(t, &IaCResourceSARIF{DetectionSources: []string{"hcl", "plan"}, Change: &IaCResourceChange{Action: "create"}},
		IaCResourceForSARIF("create", TerraformSourceTFPlanHCL))
	require.Equal(t, &IaCResourceSARIF{DetectionSources: []string{"plan"}}, IaCResourceForSARIF("", TerraformSourceTFPlan))
	require.Nil(t, IaCResourceForSARIF("create", ""), "nothing to report outside Terraform")
}
