/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com/)  Copyright 2024 Datadog, Inc.
 */
package tffindings

import (
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/stretchr/testify/require"
)

// TestAlignWithHCLIdentity verifies that a mapped plan finding takes the identity the HCL scan
// gives the same finding, so storage merges the two.
func TestAlignWithHCLIdentity(t *testing.T) {
	hcl := model.Vulnerability{
		FileName: "/repo/modules/app/main.tf", Platform: "Terraform", QueryID: "q",
		ResourceType: "aws_instance", ResourceName: "app", ModuleCallChain: "env/prod/main.tf|module.app[0]",
	}
	plan := model.Vulnerability{
		FileName: "/repo/env/prod/main.tf", Platform: "Terraform", QueryID: "q",
		ResourceType: "aws_instance", ResourceName: "module.app[0].app", LineWithVulnerability: `  size = "big"`,
	}
	alignWithHCLIdentity(&plan, &model.TFPlanResource{
		Address:         "module.app[0].aws_instance.app",
		DocumentKey:     "module.app[0].app",
		Name:            "app",
		DeclarationFile: "/repo/modules/app/main.tf",
		ModuleInstance:  "module.app[0]",
		ModuleCallFile:  "/repo/env/prod/main.tf",
	}, "/repo")
	require.Equal(t, "app", plan.ResourceName)
	require.Equal(t, "/repo/env/prod/main.tf", plan.FileName, "the finding stays reported where the plan mapped it")
	require.Equal(t, model.FindingIdentity(&hcl), model.FindingIdentity(&plan))
	require.Nil(t, plan.MappedModuleCall, "reported at the call itself, which suppresses it as its own file")

	// Mapped into the module's own file: the call reaching it is recorded for the caller's checks.
	inModule := model.Vulnerability{FileName: "/repo/modules/app/main.tf", ResourceName: "module.app[0].app"}
	alignWithHCLIdentity(&inModule, &model.TFPlanResource{
		DocumentKey: "module.app[0].app", Name: "app", DeclarationFile: "/repo/modules/app/main.tf",
		ModuleInstance: "module.app[0]", ModuleConfig: "module.app", ModuleCallFile: "/repo/env/prod/main.tf", ModuleCallLine: 4,
	}, "/repo")
	require.Equal(t, &model.SourceLocation{Filename: "/repo/env/prod/main.tf", LineStart: 4}, inModule.MappedModuleCall)

	// A call declared in two files: the plan's has the caller's say, the chain names the call by
	// the file the HCL scan does.
	twice := model.Vulnerability{FileName: "/repo/modules/app/main.tf", ResourceName: "module.app[0].app"}
	alignWithHCLIdentity(&twice, &model.TFPlanResource{
		DocumentKey: "module.app[0].app", Name: "app", DeclarationFile: "/repo/modules/app/main.tf",
		ModuleInstance: "module.app[0]", ModuleConfig: "module.app", ModuleCallFile: "/repo/env/prod/z.tf", ModuleCallLine: 2,
		ModuleCallChainFile: "/repo/env/prod/a.tf",
	}, "/repo")
	require.Equal(t, "env/prod/a.tf|module.app[0]", twice.ModuleCallChain)
	require.Equal(t, &model.SourceLocation{Filename: "/repo/env/prod/z.tf", LineStart: 2}, twice.MappedModuleCall)

	root := model.Vulnerability{ResourceName: "tag-value"}
	alignWithHCLIdentity(&root, &model.TFPlanResource{DocumentKey: "web[0]", Name: "web"}, "/repo")
	require.Equal(t, "tag-value", root.ResourceName, "a name the rule took from the resource itself is kept")
	require.Empty(t, root.ModuleCallChain)

	// Two calls of a module the scan did not download: no HCL finding to merge with, and each finding
	// keeps its module-qualified name, so they keep apart.
	remote := func(call string) model.Vulnerability {
		v := model.Vulnerability{
			FileName: "/repo/root/main.tf", Platform: "Terraform", QueryID: "q",
			ResourceType: "aws_s3_bucket", ResourceName: "module." + call + ".this",
		}
		alignWithHCLIdentity(&v, &model.TFPlanResource{
			Address: "module." + call + ".aws_s3_bucket.this", DocumentKey: "module." + call + ".this", Name: "this",
			ModuleInstance: "module." + call, ModuleConfig: "module." + call,
		}, "/repo")
		return v
	}
	a, b := remote("a"), remote("b")
	require.Equal(t, "module.a.this", a.ResourceName)
	require.Empty(t, a.ModuleCallChain)
	require.NotEqual(t, model.FindingIdentity(&a), model.FindingIdentity(&b))
}

// A plan finding keeps its resource's instance address and root, mapped to HCL or not.
func TestApplyPlanMappingKeepsPlanAddress(t *testing.T) {
	plan := &model.FileMetadata{FilePath: "/repo/plan.json", Kind: model.KindTerraformPlan}
	for name, resource := range map[string]*model.TFPlanResource{
		"unmapped": {Address: `module.vpc.aws_s3_bucket.logs["a"]`, RootDir: "/repo/env"},
		"mapped": {
			Address: "aws_s3_bucket.logs[0]", DocumentKey: "logs[0]", Name: "logs", DeclarationFile: "/repo/env/main.tf",
			RootDir: "/repo/env",
		},
	} {
		t.Run(name, func(t *testing.T) {
			v := model.Vulnerability{Platform: "Terraform", FileName: plan.FilePath}
			ApplyPlanMapping(&v, plan, &model.VulnerabilityLines{TFPlanResource: resource}, "/repo")
			require.Equal(t, resource.Address, v.PlanAddress)
			require.Equal(t, "/repo/env", v.PlanRootDir)
		})
	}

	hcl := model.Vulnerability{Platform: "Terraform"}
	ApplyPlanMapping(&hcl, &model.FileMetadata{FilePath: "/repo/env/main.tf", Kind: model.KindTerraform}, &model.VulnerabilityLines{}, "/repo")
	require.Empty(t, hcl.PlanAddress)
}
