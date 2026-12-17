/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package tffindings

import (
	"path/filepath"
	"strings"

	"github.com/DataDog/datadog-iac-scanner/pkg/model"
)

// ApplyPlanMapping finishes a finding raised on file, a Terraform document, with where its lines
// were located: the Terraform source of the finding and, for a plan finding mapped to HCL, the HCL
// file it is reported in, the search key an HCL rule would give it, that file's dd-iac-scan
// comments and the identity of the HCL finding (see alignWithHCLIdentity), and for any plan finding
// located on a plan resource the resource's change action, import and address. It may be applied again.
func ApplyPlanMapping(v *model.Vulnerability, file *model.FileMetadata, lines *model.VulnerabilityLines, repoPath string) {
	v.TerraformSource = TerraformSource(file, v.Platform)
	if lines.ResolvedFile != "" {
		v.FileName = lines.ResolvedFile
	}
	if lines.TransformedSearchKey != "" {
		// The key of the HCL line, so findings on one HCL line share a similarity ID whatever the
		// plan search key (module.vpc.aws_instance.web or aws_instance.web).
		v.SearchKey = lines.TransformedSearchKey
	}
	v.ReportedComments = lines.ReportedComments
	if lines.TFPlanResource != nil {
		// A plan finding keeps the change action of its resource, mapped or not.
		v.ChangeAction, v.ChangeImporting = lines.TFPlanResource.PlanAction, lines.TFPlanResource.PlanImporting
		v.PlanAddress, v.PlanRootDir = lines.TFPlanResource.Address, lines.TFPlanResource.RootDir
		alignWithHCLIdentity(v, lines.TFPlanResource, repoPath)
	}
}

// TerraformSource identifies which document produced a Terraform finding. KindForContent
// (pkg/parser/json) already refines a real tfplan's Kind to KindTerraformPlan, and the HCL
// parser's own GetKind() always reports KindTerraform for a real .tf/.tofu file, so the two are
// mutually exclusive. Empty for every other platform.
func TerraformSource(file *model.FileMetadata, platform string) string {
	if !strings.EqualFold(platform, "terraform") {
		return ""
	}
	switch file.Kind {
	case model.KindTerraformPlan:
		return model.TerraformSourceTFPlan
	case model.KindTerraform:
		return model.TerraformSourceHCL
	default:
		return ""
	}
}

// alignWithHCLIdentity gives a plan finding mapped to HCL the identity the HCL scan gives the same
// finding, so storage merges the two (see model.FindingIdentity): the resource block's name rather
// than its plan document key, and for a module resource the module file and the instance chain the
// HCL scan instantiates the module with, and the key-free chain it falls back to (see
// model.FirstFindingPerIdentity).
func alignWithHCLIdentity(v *model.Vulnerability, res *model.TFPlanResource, repoPath string) {
	if res.ModuleInstance != "" && (res.DeclarationFile == "" || res.ModuleCallFile == "") {
		// The module's HCL is not found (a remote module the scan did not download, say): no HCL
		// finding to merge with, and its module-qualified name keeps it apart from the same
		// resource of another module call.
		return
	}
	if v.ResourceName == res.DocumentKey {
		v.ResourceName = res.Name
	}
	if res.ModuleInstance == "" {
		return
	}
	callFile := res.ModuleCallFile
	if res.ModuleCallChainFile != "" {
		callFile = res.ModuleCallChainFile
	}
	if rel, err := filepath.Rel(repoPath, callFile); err == nil && repoPath != "" {
		callFile = rel
	}
	callFile = filepath.ToSlash(callFile)
	v.ModuleCallChain = callFile + "|" + res.ModuleInstance
	v.ConfigModuleCallChain = callFile + "|" + res.ModuleConfig
	v.DetectedFileName = res.DeclarationFile
	v.DetectedLineWithVulnerability = v.LineWithVulnerability
	if filepath.Clean(v.FileName) != filepath.Clean(res.ModuleCallFile) {
		// Mapped into the module's own files: the call reaching it keeps the caller's say.
		v.MappedModuleCall = &model.SourceLocation{Filename: res.ModuleCallFile, LineStart: res.ModuleCallLine}
		v.MappedModuleCallComments = res.ModuleCallComments
	}
}
