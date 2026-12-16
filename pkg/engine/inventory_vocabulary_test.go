/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package engine

import (
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/inventory"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/platforms"
	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/stretchr/testify/require"
)

func TestInventoryAnsibleInvalidCatalogue(t *testing.T) {
	collector := inventory.NewCollector(t.TempDir())
	inspector := &Inspector{
		QueryLoader: &QueryLoader{parsedGeneric: map[string]*ast.Module{
			platforms.Ansible: ast.MustParseModule("package generic.ansible\nmodules := []"),
		}},
		inventory: collector,
	}
	require.Empty(t, inspector.loadAnsibleInventoryModules(t.Context()))
	require.Equal(t, inventory.FailureAnsibleCatalog, collector.Failure())
}

func TestProjectInventoryResourceVocabulary(t *testing.T) {
	for _, test := range []struct {
		platform, sourceType, sourceProvider, wantType, wantProvider string
	}{
		{platforms.Terraform, "aws_instance", "custom", "aws_instance", "aws"},
		{platforms.Terraform, "awscc_s3_bucket", "awscc", "awscc_s3_bucket", "aws"},
		{platforms.Terraform, "azurerm_virtual_network", "azurerm", "azurerm_virtual_network", "azure"},
		{platforms.Terraform, "azuread_group", "azuread", "azuread_group", "azure"},
		{platforms.Terraform, "azapi_resource", "azapi", "azapi_resource", "azure"},
		{platforms.Terraform, "google_compute_network", "google-beta", "google_compute_network", "gcp"},
		{platforms.Terraform, "google-beta_example", "alias", "google-beta_example", "gcp"},
		{platforms.Terraform, "alicloud_vpc", "alicloud", "alicloud_vpc", "alicloud"},
		{platforms.Terraform, "kubernetes_namespace", "kubernetes", "kubernetes_namespace", "kubernetes"},
		{platforms.Terraform, "nifcloud_instance", "nifcloud", "nifcloud_instance", "nifcloud"},
		{platforms.Terraform, "tencentcloud_vpc", "tencentcloud", "tencentcloud_vpc", "tencentcloud"},
		{platforms.Terraform, "databricks_cluster", "databricks", "databricks_cluster", "databricks"},
		{platforms.Terraform, "github_repository", "github", "github_repository", "github"},
		{platforms.Terraform, "cloudflare_record", "cloudflare", "cloudflare_record", "cloudflare"},
		{platforms.Terraform, "random_id", "aws", "random_id", "random"},
		{platforms.Terraform, "helm_release", "helm", "helm_release", "helm"},
		{platforms.Terraform, "kubectl_manifest", "kubectl", "kubectl_manifest", "kubectl"},
		{platforms.Terraform, "custom", "", "custom", "custom"},
		{platforms.CloudFormation, "AWS::S3::Bucket", "aws", "AWS::S3::Bucket", "aws"},
		{platforms.CICD, "github_actions_job", "", "github_job", "github"},
		{platforms.CICD, "gitlab_ci_job", "", "gitlab_ci_job", "gitlab"},
		{platforms.CICD, "azure_pipelines_stage", "", "azure_pipelines_stage", "azure_pipelines"},
		{platforms.CICD, "azure_pipelines_job", "", "azure_pipelines_job", "azure_pipelines"},
		{platforms.CICD, "azure_pipelines_step", "", "azure_pipelines_step", "azure_pipelines"},
		{platforms.Dockerfile, "dockerfile", "", "dockerfile_container", ""},
		{platforms.DockerCompose, "docker_compose_service", "", "docker_compose_service", ""},
		{platforms.Kubernetes, "Pod", "", "Pod", "kubernetes"},
		{platforms.Kubernetes, "Bucket", "aws", "Bucket", "kubernetes"},
	} {
		t.Run(test.platform+"/"+test.sourceType, func(t *testing.T) {
			o := &model.ResourceOccurrence{
				Platform: test.platform, ResourceType: test.sourceType, Provider: test.sourceProvider,
			}
			row := projectInventoryResource(o, nil)
			require.Equal(t, test.wantType, row.ResourceType)
			require.Equal(t, test.wantProvider, row.Provider)
			require.Equal(t, test.sourceType, o.ResourceType)
			require.Equal(t, test.sourceProvider, o.Provider)
		})
	}
}
