/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package model

// Scan sources a Terraform finding can be detected in, as reported in properties.iac_resource.
const (
	DetectionSourceHCL  = "hcl"
	DetectionSourcePlan = "plan"
)

// changeActionRank orders change actions by how much a finding on the resource matters to a
// change: an unknown action ranks above the actions that leave the resource unchanged or gone, so
// merging never turns an unknown action into a known unchanged one.
var changeActionRank = map[string]int{
	"replace": 7, "create": 6, "update": 5, "": 4, "delete": 3, "read": 2, "no_op": 1,
}

// MostSignificantChangeAction returns the change action of two findings merged into one, such as
// the instances of a counted resource: the one that matters most. Actions of equal rank are equal,
// so the result does not depend on the order of a and b.
func MostSignificantChangeAction(a, b string) string {
	if changeActionRank[b] > changeActionRank[a] {
		return b
	}
	return a
}

// IaCResourceSARIF is the properties.iac_resource payload of a Terraform finding.
type IaCResourceSARIF struct {
	DetectionSources []string           `json:"detection_sources,omitempty"`
	Change           *IaCResourceChange `json:"change,omitempty"`
}

// IaCResourceChange is the change planned for the resource of a finding: its action (create,
// update, replace, delete, read or no_op).
type IaCResourceChange struct {
	Action string `json:"action"`
}

// IaCResourceForSARIF builds the properties.iac_resource payload of a finding from its change
// action and its TerraformSource. The change is only reported for a finding a plan produced, and
// omitted when its action is unknown. Nil when there is nothing to report, as for a non-Terraform
// finding.
func IaCResourceForSARIF(changeAction, terraformSource string) *IaCResourceSARIF {
	out := &IaCResourceSARIF{}
	switch terraformSource {
	case TerraformSourceHCL:
		out.DetectionSources = []string{DetectionSourceHCL}
	case TerraformSourceTFPlan:
		out.DetectionSources = []string{DetectionSourcePlan}
	case TerraformSourceTFPlanHCL:
		out.DetectionSources = []string{DetectionSourceHCL, DetectionSourcePlan}
	default:
		return nil
	}
	if hasPlanSource(terraformSource) && changeAction != "" {
		out.Change = &IaCResourceChange{Action: changeAction}
	}
	return out
}
