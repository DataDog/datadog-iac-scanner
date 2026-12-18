/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2026 Datadog, Inc.
 */

package vocabulary

import (
	"regexp"
	"strings"

	"github.com/DataDog/datadog-iac-scanner/pkg/platforms"
)

// ResultKind describes how a rule result type fits the vocabulary.
type ResultKind string

const (
	ResultType            ResultKind = "type"
	ResultAlias           ResultKind = "alias"
	ResultSubject         ResultKind = "subject"
	ResultUnknownFamily   ResultKind = "unknown_family"
	ResultInvalidType     ResultKind = "invalid_type"
	ResultOutsideContract ResultKind = "outside_contract"
)

// ResultTypeInfo contains the type classification and expected metadata.
// For ResultType, ResultAlias and ResultSubject, an empty Provider requires
// neutral metadata.
type ResultTypeInfo struct {
	Kind     ResultKind
	Type     string
	Provider string
}

var (
	terraformType      = regexp.MustCompile(`^[a-z][a-z0-9-]*_[a-z0-9_]+$`)
	cloudFormationType = regexp.MustCompile(`^([A-Za-z0-9]+::[A-Za-z0-9]+::[A-Za-z0-9]+|Custom::[A-Za-z0-9_@-]+)$`)
	dns1035Label       = regexp.MustCompile(`^[a-z]([-a-z0-9]*[a-z0-9])?$`)
)

const dns1035LabelMaxLength = 63

// ClassifyResultType looks up a raw result type without mutating a finding.
// Platform is one of the identifiers in pkg/platforms. Open type families
// check naming conventions and supply an expected provider. The caller's
// fixtures are responsible for checking the spelling of resource type names and
// whether a result identifies the object the rule evaluated.
func ClassifyResultType(platform, rawType string) ResultTypeInfo {
	for _, entry := range fixedTypes {
		if entry.Platform == platform && entry.Type == rawType {
			kind := ResultType
			if entry.SubjectOnly {
				kind = ResultSubject
			}
			return ResultTypeInfo{Kind: kind, Type: entry.Type, Provider: entry.Provider}
		}
	}

	switch platform {
	case platforms.Terraform:
		return classifyTerraformType(rawType)
	case platforms.CloudFormation:
		if cloudFormationType.MatchString(rawType) {
			return ResultTypeInfo{Kind: ResultType, Type: rawType, Provider: CloudFormationProvider}
		}
	case platforms.Kubernetes:
		// Kubernetes validates a CRD's kind as a DNS-1035 label after
		// lowercasing it. Keep the original spelling in the result.
		label := strings.ToLower(rawType)
		if len(label) <= dns1035LabelMaxLength && dns1035Label.MatchString(label) {
			return ResultTypeInfo{Kind: ResultType, Type: rawType, Provider: platforms.Kubernetes}
		}
	case platforms.CICD, platforms.DockerCompose, platforms.Dockerfile:
		// All valid result types for these platforms are explicit.
	default:
		return ResultTypeInfo{Kind: ResultOutsideContract}
	}
	return ResultTypeInfo{Kind: ResultInvalidType}
}

func classifyTerraformType(rawType string) ResultTypeInfo {
	nativeType, alias := strings.CutPrefix(rawType, "data.")
	if !terraformType.MatchString(nativeType) {
		return ResultTypeInfo{Kind: ResultInvalidType}
	}

	prefix, _, _ := strings.Cut(nativeType, "_")
	provider, known := terraformProviders[prefix]
	if !known {
		return ResultTypeInfo{Kind: ResultUnknownFamily, Type: nativeType}
	}
	kind := ResultType
	if alias {
		kind = ResultAlias
	}
	return ResultTypeInfo{Kind: kind, Type: nativeType, Provider: provider}
}
