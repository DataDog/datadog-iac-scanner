/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package engine

import (
	"context"

	"github.com/zclconf/go-cty/cty"

	"github.com/DataDog/datadog-iac-scanner/pkg/config"
	"github.com/DataDog/datadog-iac-scanner/pkg/detector"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/tfeval"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
)

// FindingRouter transforms a rule's decoded findings into reportable scan
// findings (e.g. expanding deduplicated module findings to extra callers,
// attributing external module file findings, resolving call-site locations,
// and applying caller-level path filters and suppressions).
type FindingRouter interface {
	Route(ctx context.Context, ruleConfigs map[string]config.IacRuleConfig, vulns []model.Vulnerability) []model.Vulnerability
}

// FindingLocator places a finding raised on a document that stands for other source files (a
// Terraform plan stands for its HCL) in the source that declares it.
type FindingLocator interface {
	// LineInfoSections returns the sections of file's line-info document Locate reads, beyond
	// the ones line detection reads.
	LineInfoSections(file *model.FileMetadata) []string
	// Locate returns the lines of a finding of a platform's rule on file, with the search key,
	// resource type and resource name the rule reported, in the source file declaring it, d
	// detecting its lines. A finding no other source declares can be returned on file with what
	// the locator knows of it, such as its plan resource. ok is false when the locator has nothing
	// to add: the caller detects the finding in file as usual.
	Locate(ctx context.Context, file *model.FileMetadata, platform, searchKey, resourceType, resourceName string,
		d *detector.DetectLine) (lines model.VulnerabilityLines, ok bool)
}

// PlatformEvalRequest carries the generic scan inputs needed by a PlatformHook
// during pre-eval preparation.
type PlatformEvalRequest struct {
	Files         model.FileMetadatas
	Platforms     []string
	Queries       []model.QueryMetadata
	RepoPath      string
	FS            vfs.FS
	Inventory     InventorySink
	Occurrences   DocumentOccurrenceIndex
	RuleLibraries func(platform string) []string
}

// PlatformEvalPlan holds the pre-eval outputs and post-eval finding router
// produced by a PlatformHook for a single Inspect call.
type PlatformEvalPlan struct {
	ExtraDocs      []model.Document
	SyntheticFiles []*model.FileMetadata
	Router         FindingRouter
	// Locator, which may be nil, places the findings raised on documents standing for other
	// source files.
	Locator FindingLocator
}

// PlatformHook decouples platform-specific pre-eval document expansion,
// base-store enrichment, external-path classification, and post-eval finding
// routing from the generic Rego evaluation engine.
type PlatformHook interface {
	PrepareEval(ctx context.Context, req *PlatformEvalRequest) (*PlatformEvalPlan, error)
	IsExternalPath(filePath string) bool
}

// TerraformRoots is implemented by a PlatformHook that evaluates the Terraform
// root modules of a scan. The results rules read a root module's instances,
// those its module calls declare included, decoded as the hook evaluates them,
// and their findings are routed as the Router of PrepareEval routes the
// legacy rules' findings.
type TerraformRoots interface {
	// ModuleCallRouter returns the router of the root modules of files, the
	// files of an Inspect call, in the repository at repoPath.
	ModuleCallRouter(files model.FileMetadatas, repoPath string) ModuleCallRouter
	// RemoteResolver resolves a Terraform module call that is not local, from
	// a file of repoPath, to the directory of the module the scan fetched, or
	// is nil when the scan fetched none.
	RemoteResolver(repoPath string) tfeval.RemoteResolver
	// TerraformRootVars are the scan's own variable inputs, from its variables
	// file, which a root module reads as Terraform reads -var-file.
	TerraformRootVars() map[string]cty.Value
}

// ModuleCallRouter routes the findings of the results rules on one root module.
type ModuleCallRouter interface {
	// Route attributes each finding vulns[i] on resources[i], a resource a
	// module call declares, or nil for one the root declares, to the root call
	// reaching it, and routes the findings as FindingRouter.Route does. It is
	// safe for concurrent use.
	Route(ctx context.Context, ruleConfigs map[string]config.IacRuleConfig, vulns []model.Vulnerability,
		resources []*tfeval.ResolvedResource) []model.Vulnerability
}
