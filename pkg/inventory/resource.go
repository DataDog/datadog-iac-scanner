/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package inventory

import "github.com/DataDog/datadog-iac-scanner/pkg/model"

// ProjectResource creates an inventory row from one declaration instance.
func ProjectResource(o *model.ResourceOccurrence) Resource {
	row := Resource{
		occurrence:              o,
		ResourceAddress:         o.ResourcePath,
		Platform:                o.Platform,
		ResourceType:            o.ResourceType,
		ResourceName:            o.ResourceName,
		Provider:                o.Provider,
		CodeLocationFilename:    o.File,
		CodeLocationLineStart:   o.Source.Start.Line,
		CodeLocationLineEnd:     o.Source.End.Line,
		CodeLocationColumnStart: o.Source.Start.Col,
		CodeLocationColumnEnd:   o.Source.End.Col,
		Completeness:            CompletenessComplete,
	}
	if o.Helm != nil {
		row.HelmChartPath = o.Helm.ChartPath
		row.HelmChartName = o.Helm.ChartName
		row.HelmChartVersion = o.Helm.ChartVersion
	}
	if k := o.Kustomize; k != nil {
		row.KustomizeRoot = k.Root
		if c := k.CallSite; c != nil {
			row.KustomizeSourceFilename = o.File
			if o.Source.Start.Line >= 1 {
				row.KustomizeSourceLineStart, row.KustomizeSourceLineEnd = o.Source.Start.Line, o.Source.End.Line
			}
			row.kustomizeChain = k.Chain
			row.CodeLocationFilename, row.CodeLocationLineStart, row.CodeLocationLineEnd = c.Filename, c.LineStart, c.LineEnd
			row.CodeLocationColumnStart, row.CodeLocationColumnEnd = c.ColumnStart, c.ColumnEnd
		}
	}
	if o.Terraform != nil {
		row.TerraformRootModule = o.Terraform.Root
		row.ResourceAddress = o.Terraform.Address
		if !o.Terraform.Complete {
			row.Completeness = CompletenessInstanceUnresolved
		}
	}
	return row
}
