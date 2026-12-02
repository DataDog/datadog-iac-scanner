/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package platforms

import "strings"

// Supported is the list of IaC platforms with published rules available to customers.
var Supported = []string{
	"Ansible",
	"CICD",
	"CloudFormation",
	"DockerCompose",
	"Dockerfile",
	"Kubernetes",
	"Terraform",
}

// The platforms as the analyzer assigns them to a scanned file
// (model.FileMetadata.Platform), the values findings and inventory rows carry.
const (
	Ansible        = "ansible"
	CICD           = "cicd"
	CloudFormation = "cloudformation"
	DockerCompose  = "dockercompose"
	Dockerfile     = "dockerfile"
	Kubernetes     = "kubernetes"
	Terraform      = "terraform"

	// Extension-routed platforms outside the default Supported list.
	// Bicep routes .bicep files during analysis; parsed Bicep documents are
	// attributed to azureresourcemanager in analyzer.PlatformForKind.
	Bicep = "bicep"
	GRPC  = "grpc"
)

// Normalize lowercases and trims a platform name for case-insensitive lookups.
func Normalize(platform string) string {
	return strings.ToLower(strings.TrimSpace(platform))
}

// Canonical returns the canonical lowercased platform name, mapping common
// aliases such as "k8s" to "kubernetes".
func Canonical(platform string) string {
	p := Normalize(platform)
	if p == "k8s" {
		return Kubernetes
	}
	return p
}

// SelectSupported returns the subset of Supported platforms matching requested
// (case-insensitively), preserving Supported's canonical casing and order.
func SelectSupported(requested []string) []string {
	set := make(map[string]struct{}, len(requested))
	for _, p := range requested {
		set[Normalize(p)] = struct{}{}
	}
	var out []string
	for _, p := range Supported {
		if _, found := set[Normalize(p)]; found {
			out = append(out, p)
		}
	}
	return out
}
