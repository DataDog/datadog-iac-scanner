/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package engine

import (
	"context"
	"maps"
	"slices"
	"strings"

	"github.com/DataDog/datadog-iac-scanner/pkg/inventory"
	"github.com/DataDog/datadog-iac-scanner/pkg/logger"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/platforms"
	"github.com/DataDog/datadog-iac-scanner/pkg/utils"
	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
)

const (
	inventoryProviderAzure = "azure"
	inventoryProviderGCP   = "gcp"
)

// projectInventoryResource aligns the row with the rules' vocabulary. The
// occurrence retains the original values for finding links and row ordering.
func projectInventoryResource(o *model.ResourceOccurrence, ansible ansibleInventoryModules) inventory.Resource {
	row := inventory.ProjectResource(o)
	switch o.Platform {
	case platforms.Terraform:
		row.Provider = inventoryTerraformProvider(o.ResourceType)
	case platforms.CICD:
		switch {
		case strings.HasPrefix(o.ResourceType, "github_actions_"):
			row.Provider = "github"
			if o.ResourceType == "github_actions_job" {
				row.ResourceType = "github_job"
			}
		case strings.HasPrefix(o.ResourceType, "gitlab_ci_"):
			row.Provider = "gitlab"
		case strings.HasPrefix(o.ResourceType, "azure_pipelines_"):
			row.Provider = "azure_pipelines"
		}
	case platforms.Ansible:
		if module, ok := ansible[o.ResourceType]; ok {
			row.ResourceType, row.Provider = module.canonical, module.provider
		} else {
			row.ResourceType = utils.NormalizeAnsibleResourceType(o.ResourceType)
			row.Provider = ansibleInventoryProvider(o.ResourceType)
		}
	case platforms.Dockerfile:
		row.ResourceType = "dockerfile_container"
	}
	return row
}

func inventoryTerraformProvider(resourceType string) string {
	prefix, _, _ := strings.Cut(resourceType, "_")
	switch prefix {
	case "azurerm", "azuread", "azapi":
		return inventoryProviderAzure
	case "google", "google-beta":
		return inventoryProviderGCP
	default:
		return prefix
	}
}

type ansibleInventoryModule struct {
	canonical string
	provider  string
}

type ansibleInventoryModules map[string]ansibleInventoryModule

// loadAnsibleInventoryModules evaluates the already loaded Ansible library
// only when the scan has Ansible resources to inventory.
func (c *Inspector) loadAnsibleInventoryModules(ctx context.Context) ansibleInventoryModules {
	module := c.QueryLoader.parsedGeneric[platforms.Ansible]
	if module == nil {
		return nil
	}
	options := []func(*rego.Rego){
		rego.Query("data.generic.ansible.modules"),
		rego.SetRegoVersion(ast.RegoV1),
		rego.ParsedModule(module),
		rego.UnsafeBuiltins(unsafeRegoFunctions),
	}
	if common := c.QueryLoader.parsedCommon; common != nil {
		options = append(options, rego.ParsedModule(common))
	}
	result, err := rego.New(options...).Eval(ctx)
	if err != nil {
		contextLogger := logger.FromContext(ctx)
		contextLogger.Warn().Err(err).Msg("inventory: could not read the Ansible modules library")
		return nil
	}
	if len(result) != 1 || len(result[0].Expressions) != 1 {
		return nil
	}
	modules, _ := result[0].Expressions[0].Value.(map[string]interface{})
	return indexAnsibleInventoryModules(modules)
}

func indexAnsibleInventoryModules(modules map[string]interface{}) ansibleInventoryModules {
	index := make(ansibleInventoryModules, len(modules))
	// A variant shared by two entries uses the alphabetically first canonical
	// name. An entry with namespaces from multiple providers uses the
	// alphabetically first known provider.
	for _, canonical := range slices.Sorted(maps.Keys(modules)) {
		entry, _ := modules[canonical].(map[string]interface{})
		variants, _ := entry["variants"].([]interface{})
		module := ansibleInventoryModule{canonical: canonical}
		for _, value := range variants {
			variant, _ := value.(string)
			if p := ansibleInventoryProvider(variant); p != "" && (module.provider == "" || p < module.provider) {
				module.provider = p
			}
		}
		for _, value := range variants {
			if variant, ok := value.(string); ok && variant != "" {
				if _, exists := index[variant]; !exists {
					index[variant] = module
				}
			}
		}
	}
	return index
}

func ansibleInventoryProvider(module string) string {
	lastDot := strings.LastIndexByte(module, '.')
	if lastDot == -1 || lastDot == len(module)-1 {
		return ""
	}
	switch module[:lastDot] {
	case "amazon.aws", "community.aws":
		return "aws"
	case "azure.azcollection":
		return inventoryProviderAzure
	case "google.cloud":
		return inventoryProviderGCP
	default:
		return ""
	}
}
