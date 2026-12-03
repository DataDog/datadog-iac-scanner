/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package model

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"

	"github.com/DataDog/datadog-iac-scanner/pkg/utils"
)

const (
	dockerfilePlatform = "Dockerfile"
	terraformPlatform  = "Terraform"
	// planDirFingerprintPrefix keeps a plan-dir file apart from a repository file at the same stripped path.
	planDirFingerprintPrefix = "\x00plan-dir/"
)

// KustomizeIdentity identifies a logical object or rule subject within a
// repository-relative render root. Empty values leave legacy identity untouched.
type KustomizeIdentity struct {
	RenderRoot string
	ResourceID string
}

func (id KustomizeIdentity) resolved() bool { return id.RenderRoot != "" && id.ResourceID != "" }

func vulnerabilityKustomizeIdentity(v *Vulnerability) KustomizeIdentity {
	return KustomizeIdentity{RenderRoot: v.RenderRoot, ResourceID: v.KustomizeResourceID}
}

// GetDatadogFingerprintHash is the single source of truth for a finding's
// stable identity. It is computed once when the summary is built and reused by
// every report format, so the fingerprint never diverges across outputs.
// nolint:gocritic
func GetDatadogFingerprintHash(
	sciInfo SCIInfo, filePath, platform, resourceType, resourceName, ruleID, vulnLine, moduleCallChain string,
	kustomizeIdentity ...KustomizeIdentity,
) string {
	return stringToHash(fingerprintInput(
		sciInfo, filePath, platform, resourceType, resourceName, ruleID, vulnLine, moduleCallChain, kustomizeIdentity...,
	))
}

// FindingIdentity is what a scan reports one finding for: findings of equal
// identity share a fingerprint, and only the last of them is reported.
func FindingIdentity(v *Vulnerability) string {
	fileName, line, identityName, ruleID := fingerprintFields(v)
	if id, ok := chainedIdentity(fileName, v.Platform, v.ResourceType, identityName, ruleID, vulnerabilityKustomizeIdentity(v)); ok {
		return id.WithChain(v.ModuleCallChain)
	}
	// SCIInfo is constant within a scan; an empty value yields the same grouping.
	return fingerprintInput(
		SCIInfo{}, fileName, v.Platform, v.ResourceType, identityName, ruleID, line, v.ModuleCallChain, vulnerabilityKustomizeIdentity(v),
	)
}

// ChainedIdentity is the FindingIdentity of a finding whose identity does not
// include its line, less its module call chain: the finding's identity under
// any call chain is built from it without rebuilding the rest.
type ChainedIdentity struct {
	prefix  string
	chained bool
}

// IdentityBeforeLine returns v's identity less its call chain. It returns
// false when v's platform puts the line in the identity.
func IdentityBeforeLine(v *Vulnerability) (ChainedIdentity, bool) {
	fileName, _, identityName, ruleID := fingerprintFields(v)
	return chainedIdentity(fileName, v.Platform, v.ResourceType, identityName, ruleID, vulnerabilityKustomizeIdentity(v))
}

// ChainedIdentityFor is IdentityBeforeLine for a finding that is not built
// yet. ruleID is the id FindingIdentity would choose (see utils.ChooseQueryID).
func ChainedIdentityFor(
	fileName, platform, resourceType, resourceName, queryID, legacyQueryID string,
	kustomizeIdentity ...KustomizeIdentity,
) (ChainedIdentity, bool) {
	return chainedIdentity(
		fileName, platform, resourceType, resourceName, utils.ChooseQueryID(queryID, legacyQueryID), kustomizeIdentity...,
	)
}

func chainedIdentity(
	fileName, platform, resourceType, resourceName, ruleID string, kustomizeIdentity ...KustomizeIdentity,
) (ChainedIdentity, bool) {
	if platform == dockerfilePlatform {
		return ChainedIdentity{}, false
	}
	return ChainedIdentity{
		prefix:  fingerprintInput(SCIInfo{}, fileName, platform, resourceType, resourceName, ruleID, "", "", kustomizeIdentity...),
		chained: platform == terraformPlatform,
	}, true
}

// WithChain is the identity of the finding reported under chain.
func (id ChainedIdentity) WithChain(chain string) string {
	if !id.chained || chain == "" {
		return id.prefix
	}
	return id.prefix + "|" + chain
}

// AppendWithChain appends WithChain(chain) to dst, so a caller looking the
// identity up can reuse one buffer instead of allocating a string per lookup.
func (id ChainedIdentity) AppendWithChain(dst []byte, chain string) []byte {
	dst = append(dst, id.prefix...)
	if id.chained && chain != "" {
		dst = append(dst, '|')
		dst = append(dst, chain...)
	}
	return dst
}

// fingerprintFields picks the file, line, resource name and rule ID that
// identify a finding. FindingIdentity, IdentityBeforeLine, CompareFindings and
// CreateSummary's fingerprint must group findings on exactly the same fields,
// or storage could keep one finding where the report still shows two, or the
// reverse. The resource name is the original expression when ResourceName was
// replaced with a display placeholder.
func fingerprintFields(v *Vulnerability) (file, line, resourceName, ruleID string) {
	file, line = v.Identity()
	return file, line, identityResourceName(v), utils.ChooseQueryID(v.QueryID, v.LegacyQueryID)
}

func identityResourceName(v *Vulnerability) string {
	if v.IdentityResourceName != "" {
		return v.IdentityResourceName
	}
	return v.ResourceName
}

// nolint:gocritic
func fingerprintInput(
	sciInfo SCIInfo, filePath, platform, resourceType, resourceName, ruleID, vulnLine, moduleCallChain string,
	kustomizeIdentity ...KustomizeIdentity,
) string {
	if strings.EqualFold(platform, "Kubernetes") && len(kustomizeIdentity) > 0 && kustomizeIdentity[0].resolved() {
		id := kustomizeIdentity[0]
		fields, _ := json.Marshal([4]string{sciInfo.RepositoryCommitInfo.RepositoryUrl, id.RenderRoot, id.ResourceID, ruleID})
		return "kustomize|" + string(fields)
	}

	segments := []string{sciInfo.RepositoryCommitInfo.RepositoryUrl, filePath, resourceType, resourceName, ruleID}

	switch platform {
	case dockerfilePlatform:
		segments = append(segments, vulnLine)
	case terraformPlatform:
		// Same resource reached through different module call paths is a distinct finding.
		if moduleCallChain != "" {
			segments = append(segments, moduleCallChain)
		}
	}

	return strings.Join(segments, "|")
}

func stringToHash(str string) string {
	hash := sha256.Sum256([]byte(str))
	return hex.EncodeToString(hash[:])
}
