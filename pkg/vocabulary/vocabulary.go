/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2026 Datadog, Inc.
 */

// Package vocabulary owns the resource types and provider conventions shared
// by inventory projection and rule fixture validation.
//
// To roll out a vocabulary change, release the scanner first. Consumers then
// update their scanner module pin and rerun their rule fixtures on that version.
package vocabulary

import (
	"slices"
	"strings"

	"github.com/DataDog/datadog-iac-scanner/pkg/platforms"
)

const (
	// AWSProvider is the provider identifier for Amazon Web Services.
	AWSProvider = "aws"
	// CloudFormationProvider is the provider for native and custom CloudFormation resources.
	CloudFormationProvider = AWSProvider
	// DockerComposeService is the resource type for a Compose service.
	DockerComposeService = "docker_compose_service"

	azurePipelines = "azure_pipelines"
	dockerfileType = "dockerfile_container"
	github         = "github"
	gitlab         = "gitlab"
)

// FixedType describes an explicit result type and its metadata provider.
// InventoryAlias, when set, is the written occurrence type before projection.
// SubjectOnly types have no corresponding inventory row.
type FixedType struct {
	Platform       string
	Type           string
	Provider       string
	InventoryAlias string
	SubjectOnly    bool
}

var fixedTypes = []FixedType{
	{Platform: platforms.CICD, Type: "azure_pipelines_deployment_job", Provider: azurePipelines},
	{Platform: platforms.CICD, Type: "azure_pipelines_job", Provider: azurePipelines},
	{Platform: platforms.CICD, Type: "azure_pipelines_stage", Provider: azurePipelines},
	{Platform: platforms.CICD, Type: "dependabot_update", Provider: github, SubjectOnly: true},
	{Platform: platforms.CICD, Type: "github_action", Provider: github, SubjectOnly: true},
	{Platform: platforms.CICD, Type: "github_job", Provider: github, InventoryAlias: "github_actions_job"},
	{Platform: platforms.CICD, Type: "github_step", Provider: github, SubjectOnly: true},
	{Platform: platforms.CICD, Type: "github_workflow", Provider: github, SubjectOnly: true},
	{Platform: platforms.CICD, Type: "gitlab_ci_job", Provider: gitlab},
	{Platform: platforms.CICD, Type: "step", Provider: github, SubjectOnly: true},
	{Platform: platforms.DockerCompose, Type: DockerComposeService},
	{Platform: platforms.Dockerfile, Type: dockerfileType, InventoryAlias: "dockerfile"},
	{Platform: platforms.Terraform, Type: "module", SubjectOnly: true},
	{Platform: platforms.Terraform, Type: "output", SubjectOnly: true},
	{Platform: platforms.Terraform, Type: "variable", SubjectOnly: true},
}

// FixedTypes returns an independent copy in platform and type order.
func FixedTypes() []FixedType {
	return slices.Clone(fixedTypes)
}

var terraformProviders = map[string]string{
	"alicloud":     "alicloud",
	"aws":          AWSProvider,
	"awscc":        AWSProvider,
	"azapi":        "azure",
	"azuread":      "azure",
	"azurerm":      "azure",
	"databricks":   "databricks",
	"github":       github,
	"google":       "gcp",
	"google-beta":  "gcp",
	"kubernetes":   platforms.Kubernetes,
	"nifcloud":     "nifcloud",
	"tencentcloud": "tencentcloud",
	"vault":        "vault",
}

// ProjectInventory returns the type and provider for an inventory occurrence.
// Ansible projection is handled by the caller using the active rules library.
func ProjectInventory(platform, resourceType, provider string) (projectedType, projectedProvider string) {
	switch platform {
	case platforms.Terraform:
		prefix, _, _ := strings.Cut(resourceType, "_")
		if mapped, ok := terraformProviders[prefix]; ok {
			return resourceType, mapped
		}
		return resourceType, prefix
	case platforms.Kubernetes:
		return resourceType, platforms.Kubernetes
	case platforms.CICD:
		return projectCICDInventory(resourceType, provider)
	case platforms.Dockerfile:
		return dockerfileType, provider
	}
	return resourceType, provider
}

func projectCICDInventory(resourceType, provider string) (projectedType, projectedProvider string) {
	for _, entry := range fixedTypes {
		if entry.Platform != platforms.CICD || entry.SubjectOnly {
			continue
		}
		if entry.Type == resourceType || (entry.InventoryAlias != "" && entry.InventoryAlias == resourceType) {
			return entry.Type, entry.Provider
		}
	}
	// Keep assigning providers to other occurrences in these CI/CD families.
	switch {
	case strings.HasPrefix(resourceType, "github_actions_"):
		return resourceType, github
	case strings.HasPrefix(resourceType, "gitlab_ci_"):
		return resourceType, gitlab
	case strings.HasPrefix(resourceType, "azure_pipelines_"):
		return resourceType, azurePipelines
	}
	return resourceType, provider
}
