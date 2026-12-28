/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

// Package inventory builds the IaC resource inventory a scan writes next to
// its SARIF report: every resource the scan parsed, whether or not a rule
// fired on it, the outcome of every file the scan considered, and the links
// from findings to the resources they belong to.
//
// Optional fields are omitted when they have no value; a consumer reads an
// absent field as null.
package inventory

import (
	"time"

	"github.com/DataDog/datadog-iac-scanner/pkg/model"
)

// SchemaVersion is the version of the inventory format.
const SchemaVersion = "1"

// Scan status values.
const (
	// StatusComplete means every file the scan considered was parsed and every
	// remote source it needed was resolved, so every row the scan emits is
	// present. It does not mean every declared resource has a row: some
	// constructs are not enumerated (see the schema).
	StatusComplete = "complete"
	// StatusPartial means the scan lost coverage, so some resources may be missing.
	StatusPartial = "partial"
)

// File status values.
const (
	FileScanned = "scanned"
	FileFailed  = "failed"
)

// Reasons an inventory is unusable, because some of its resources may be
// missing.
const (
	// FailureTerraformPanic marks a Terraform evaluation that panicked.
	FailureTerraformPanic = "terraform_evaluation_panic"
	// FailureDocumentsPanic marks a panic while listing parsed documents.
	FailureDocumentsPanic = "documents_panic"
	// FailureAnsibleCatalog marks an Ansible library that could not be evaluated.
	FailureAnsibleCatalog = "ansible_catalog_error"
)

// Reasons a file failed: the scan's parse outcomes (see model.ParseFailure*).
const (
	ReasonParseError       = model.ParseFailureParseError
	ReasonHelmRenderFailed = model.ParseFailureHelmRenderFailed
	ReasonTestFixture      = model.ParseFailureTestFixture
	ReasonTemplateSyntax   = model.ParseFailureTemplateSyntax
	ReasonTooLarge         = model.ParseFailureTooLarge
	// ReasonUnknown marks a file that gave no documents for no recorded reason.
	ReasonUnknown = model.ParseFailureUnknown
)

// Resource completeness values.
const (
	CompletenessComplete = "complete"
	// CompletenessInstanceUnresolved marks a block whose count or for_each
	// could not be evaluated: the row stands for the block, never for an
	// invented instance.
	CompletenessInstanceUnresolved = "instance_unresolved"
)

// Inventory is the document written for one scan.
type Inventory struct {
	SchemaVersion     string             `json:"schema_version"`
	ScanID            string             `json:"scan_id"`
	ScannerVersion    string             `json:"scanner_version"`
	ScannedAt         time.Time          `json:"scanned_at"`
	Repository        Repository         `json:"repository"`
	Status            string             `json:"status"`
	PlatformsScanned  []string           `json:"platforms_scanned"`
	Stats             Stats              `json:"stats"`
	Files             []File             `json:"files"`
	UnresolvedSources []UnresolvedSource `json:"unresolved_sources"`
	Resources         []Resource         `json:"resources"`
	FindingLinks      []FindingLink      `json:"finding_links"`
}

// Repository is the scanned repository as the scanner sees it. It is
// informative only: consumers take the repository identity from their own,
// trusted metadata.
type Repository struct {
	URL       string `json:"url,omitempty"`
	CommitSHA string `json:"commit_sha,omitempty"`
	Branch    string `json:"branch,omitempty"`
}

// Stats summarizes the inventory.
type Stats struct {
	Resources        int `json:"resources"`
	FilesFailed      int `json:"files_failed"`
	FindingsUnlinked int `json:"findings_unlinked"`
}

// File is the outcome of one file the scan considered.
type File struct {
	// Path is relative to the repository root, with slash separators.
	Path string `json:"path"`
	// Platform is absent when the file was never classified.
	Platform string `json:"platform,omitempty"`
	Status   string `json:"status"`
	// Reason explains a failed file.
	Reason string `json:"reason,omitempty"`
}

// UnresolvedSource is a source the scan needed but could not resolve, such as
// a remote Terraform module.
type UnresolvedSource struct {
	Platform string `json:"platform"`
	Source   string `json:"source"`
	Reason   string `json:"reason"`
}

// Resource is one inventory row.
//
// A producer may give the filenames and the chart path as absolute paths and
// leave ResourceRef empty: the collector makes the paths relative and builds
// the reference.
type Resource struct {
	// ResourceRef identifies the resource within the repository:
	// "<root module>|<resource address>" for Terraform, "<render root>|<resource
	// address>" for a Kustomize object, "<file>|<resource address>" for every
	// other resource. Consumers derive their keys from it, so it is
	// unique: rows that would share one, such as two documents of a file with
	// the same name, get "#2", "#3"... after the first in the list.
	ResourceRef string `json:"resource_ref"`
	// occurrence ties this row to the findings that affect it.
	occurrence *model.ResourceOccurrence

	// ResourceAddress is the resource's address in its scope, in the syntax of
	// its platform: "aws_s3_bucket.logs[0]" for Terraform,
	// "apps/v1/Deployment/<namespace>/<name>" for Kubernetes, the logical ID
	// for CloudFormation, "services.web" for Docker Compose.
	ResourceAddress string `json:"resource_address"`
	Platform        string `json:"platform"`
	// ResourceType uses the rules' vocabulary, including canonical Ansible
	// module names.
	ResourceType string `json:"resource_type"`
	ResourceName string `json:"resource_name"`
	// Provider uses the inventory vocabulary. Terraform derives it from the type
	// prefix, mapping awscc to aws, Azure prefixes to azure and Google prefixes to gcp.
	// Kubernetes manifests, including rendered Helm and Kustomize resources, use
	// kubernetes even though native Kubernetes rules have an empty cloudProvider.
	// Finding links use occurrence identity and fingerprints, not provider equality.
	Provider string `json:"provider,omitempty"`

	// CodeLocation is where the resource is used, as findings report it: the
	// call of the module that declares a Terraform module resource, the entry
	// of the root kustomization that loads a Kustomize object, otherwise the
	// resource's own declaration. The filename is relative to the
	// repository root, with slash separators.
	CodeLocationFilename    string `json:"code_location_filename"`
	CodeLocationLineStart   int    `json:"code_location_line_start"`
	CodeLocationLineEnd     int    `json:"code_location_line_end,omitempty"`
	CodeLocationColumnStart int    `json:"code_location_column_start,omitempty"`
	CodeLocationColumnEnd   int    `json:"code_location_column_end,omitempty"`

	// TerraformRootModule is the directory of the root module a Terraform
	// resource belongs to, relative to the repository root.
	TerraformRootModule string `json:"terraform_root_module,omitempty"`

	ModuleSource         string `json:"module_source,omitempty"`
	ModuleSourceType     string `json:"module_source_type,omitempty"`
	ModuleVersion        string `json:"module_version,omitempty"`
	ModuleDependencyType string `json:"module_dependency_type,omitempty"`
	// ModulePath is the JSON encoding of the module call hops, for display.
	ModulePath string `json:"module_path,omitempty"`
	// ModuleCodeLocation is where the resource is declared inside its module,
	// as findings report it: a fetched module's filename is relative to its
	// package. It is empty for a resource outside any module.
	ModuleCodeLocationFilename    string `json:"module_code_location_filename,omitempty"`
	ModuleCodeLocationLineStart   int    `json:"module_code_location_line_start,omitempty"`
	ModuleCodeLocationLineEnd     int    `json:"module_code_location_line_end,omitempty"`
	ModuleCodeLocationColumnStart int    `json:"module_code_location_column_start,omitempty"`
	ModuleCodeLocationColumnEnd   int    `json:"module_code_location_column_end,omitempty"`

	// KustomizeRoot is the directory of the kustomization that rendered a
	// Kustomize object, relative to the repository root.
	KustomizeRoot string `json:"kustomize_root,omitempty"`
	// KustomizePath is the JSON encoding of the kustomization files from the
	// render root's to the one that loaded the object's source. It is set only
	// for an object reported at a caller, like the source below.
	KustomizePath string `json:"kustomize_path,omitempty"`
	// KustomizeSource is where the object is written, a resource document or a
	// generator entry, when that is not CodeLocation. The lines are omitted
	// when they are not known.
	KustomizeSourceFilename  string `json:"kustomize_source_filename,omitempty"`
	KustomizeSourceLineStart int    `json:"kustomize_source_line_start,omitempty"`
	KustomizeSourceLineEnd   int    `json:"kustomize_source_line_end,omitempty"`
	// kustomizeChain is KustomizePath before its paths are named.
	kustomizeChain []string

	// DeclaredIn is the file declaring a module resource, as the scan reads it.
	// The scan's path filters match it; it is not part of the document.
	DeclaredIn string `json:"-"`

	Completeness string `json:"completeness"`

	// HelmChartPath is the directory of the chart that holds the template of
	// a rendered Helm resource; HelmChartName and HelmChartVersion come from
	// its Chart.yaml. The version is empty for a chart without one, and for a
	// dependency packaged as an archive.
	HelmChartPath    string `json:"helm_chart_path,omitempty"`
	HelmChartName    string `json:"helm_chart_name,omitempty"`
	HelmChartVersion string `json:"helm_chart_version,omitempty"`
}

// FindingLink maps a finding, by its SARIF DATADOG_FINGERPRINT, to a resource.
// One fingerprint can map to several resources, and one resource to several
// fingerprints.
type FindingLink struct {
	FindingFingerprint string `json:"finding_fingerprint"`
	ResourceRef        string `json:"resource_ref"`
}
