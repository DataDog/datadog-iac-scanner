/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package model

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

// Empty chain adds no segment; a chain changes the hash for Terraform and is ignored elsewhere.
func TestGetDatadogFingerprintHash_ModuleCallChain(t *testing.T) {
	sci := SCIInfo{RepositoryCommitInfo: RepositoryCommitInfo{RepositoryUrl: "repo"}}

	// An empty chain appends nothing, so Terraform matches the plain base hash (no fingerprint churn).
	base := GetDatadogFingerprintHash(sci, "modules/bucket/main.tf", "Kubernetes", "aws_s3_bucket", "this", "rule-1", "", "")
	tfEmpty := GetDatadogFingerprintHash(sci, "modules/bucket/main.tf", terraformPlatform, "aws_s3_bucket", "this", "rule-1", "", "")
	require.Equal(t, base, tfEmpty, "empty call chain must not change the fingerprint")

	fromA := GetDatadogFingerprintHash(sci, "modules/bucket/main.tf", terraformPlatform, "aws_s3_bucket", "this", "rule-1", "", "stack-a/main.tf|module.bucket")
	fromB := GetDatadogFingerprintHash(sci, "modules/bucket/main.tf", terraformPlatform, "aws_s3_bucket", "this", "rule-1", "", "stack-b/main.tf|module.bucket")

	require.NotEqual(t, tfEmpty, fromA, "a non-empty call chain must change the fingerprint")
	require.NotEqual(t, fromA, fromB, "distinct callers must produce distinct fingerprints")

	fromAAgain := GetDatadogFingerprintHash(sci, "modules/bucket/main.tf", terraformPlatform, "aws_s3_bucket", "this", "rule-1", "", "stack-a/main.tf|module.bucket")
	require.Equal(t, fromA, fromAAgain, "the same caller must produce a stable fingerprint")

	// Non-Terraform platforms must ignore the module call chain.
	k8sWithChain := GetDatadogFingerprintHash(sci, "modules/bucket/main.tf", "Kubernetes", "aws_s3_bucket", "this", "rule-1", "", "stack-a/main.tf|module.bucket")
	require.Equal(t, base, k8sWithChain, "non-Terraform platforms must ignore the module call chain")
}

// A Kustomize-rendered finding is identified by its render root and rendered
// object, not by the file the object is written in; a document scanned as
// written hashes exactly as it always did.
func TestGetDatadogFingerprintHash_KustomizeIdentity(t *testing.T) {
	sci := SCIInfo{RepositoryCommitInfo: RepositoryCommitInfo{RepositoryUrl: "repo"}}
	require.Equal(t, "34a2f2ba8b757f4f7fac975a31a079b956ce5a5d3feb650c44fa0e0f0958d2a2",
		GetDatadogFingerprintHash(sci, "base/deployment.yaml", "Kubernetes", "Deployment", "web", "rule-1", "", ""),
		"raw Kubernetes fingerprint must not change")
	require.Equal(t,
		GetDatadogFingerprintHash(sci, "base/deployment.yaml", "Kubernetes", "Deployment", "web", "rule-1", "", ""),
		GetDatadogFingerprintHash(sci, "base/deployment.yaml", "Kubernetes", "Deployment", "web", "rule-1", "", "",
			KustomizeIdentity{ResourceID: "apps/Deployment|dev|dev-web"}),
		"an identity without render root is not a rendered one")

	sum := func(file, root, resourceName, resourceID string) string {
		v := Vulnerability{FileName: "/repo/" + file, Platform: "Kubernetes", ResourceType: "Deployment",
			ResourceName: resourceName, QueryID: "rule-1", RenderRoot: root, KustomizeResourceID: resourceID}
		s := CreateSummary(context.Background(), Counters{}, []Vulnerability{v}, "scan", nil, "/repo", sci)
		return s.Queries[0].Files[0].Fingerprint
	}
	dev := sum("base/deployment.yaml", "overlays/dev", "web", "apps/Deployment|dev|dev-web")
	require.Equal(t, "9d43374e9abb3f9c641d95b755949a764f6d9afd9c4fb2ed2fc53cc7a646085c", dev, "pin the exact repository/root/object/rule fingerprint input")
	require.Equal(t, dev, sum("base/moved.yaml", "overlays/dev", "other", "apps/Deployment|dev|dev-web"),
		"moving the manifest or a rule's resource name must keep the fingerprint")
	require.Equal(t, dev,
		GetDatadogFingerprintHash(sci, "/tmp/other-checkout/changed.yaml", "Kubernetes", "ignored-type", "ignored-name", "rule-1", "changed data", "ignored-module-chain",
			KustomizeIdentity{RenderRoot: "overlays/dev", ResourceID: "apps/Deployment|dev|dev-web"}),
		"rendered finding identity must not depend on temporary paths, report names, lines or module chains")
	require.NotEqual(t, dev, sum("base/deployment.yaml", "overlays/prod", "web", "apps/Deployment|dev|dev-web"),
		"two roots are two fingerprints")

	// Scope and logical object fields must separate real resource instances.
	for _, changed := range []struct {
		repository, root, object, rule string
	}{
		{"other-repo", "overlays/dev", "apps/Deployment|dev|dev-web", "rule-1"},
		{"repo", ".", "apps/Deployment|dev|dev-web", "rule-1"},
		{"repo", "overlays/dev", "example.io/Deployment|dev|dev-web", "rule-1"},
		{"repo", "overlays/dev", "apps/StatefulSet|dev|dev-web", "rule-1"},
		{"repo", "overlays/dev", "apps/Deployment|qa|dev-web", "rule-1"},
		{"repo", "overlays/dev", "apps/Deployment|dev|other", "rule-1"},
		{"repo", "overlays/dev", "apps/Deployment|dev|dev-web", "rule-2"},
	} {
		changedSCI := SCIInfo{RepositoryCommitInfo: RepositoryCommitInfo{RepositoryUrl: changed.repository}}
		got := GetDatadogFingerprintHash(changedSCI, "irrelevant.yaml", "Kubernetes", "ignored", "ignored", changed.rule, "ignored", "ignored",
			KustomizeIdentity{RenderRoot: changed.root, ResourceID: changed.object})
		require.NotEqual(t, dev, got, "%+v", changed)
	}

	// Truly unnamed or ambiguous objects carry an explicit source fallback.
	unnamed := sum("base/kubelet.yaml", "overlays/dev", "n/a", "source:base%2Fkubelet.yaml#0")
	require.Equal(t, unnamed, sum("base/other-location.yaml", "overlays/dev", "n/a", "source:base%2Fkubelet.yaml#0"))
	require.NotEqual(t, unnamed, sum("base/other.yaml", "overlays/dev", "n/a", "source:base%2Fother.yaml#0"))

	a := &Vulnerability{FileName: "base/a.yaml", Platform: "Kubernetes", ResourceName: "web", QueryID: "rule-1",
		RenderRoot: "overlays/dev", KustomizeResourceID: "apps/Deployment|dev|dev-web"}
	b := *a
	b.FileName = "base/b.yaml"
	require.Equal(t, FindingIdentity(a), FindingIdentity(&b))
	id, ok := IdentityBeforeLine(a)
	require.True(t, ok)
	require.Equal(t, FindingIdentity(a), id.WithChain(a.ModuleCallChain))
	a.LegacyQueryID = "old-rule"
	b = *a
	b.QueryID = "renamed-rule"
	require.Equal(t, FindingIdentity(a), FindingIdentity(&b), "Kustomize keeps existing rule-ID alias selection")
	aliasSummary := CreateSummary(context.Background(), Counters{}, []Vulnerability{*a, b}, "scan", nil, ".", sci)
	require.Len(t, aliasSummary.Queries, 2)
	for _, query := range aliasSummary.Queries {
		require.Len(t, query.Files, 1)
		require.Equal(t, "2ac642a3d289f263adcedce6315aa1ede8f3d05cb6466ee9150d63cc7bb2a77e", query.Files[0].Fingerprint,
			"the persisted fingerprint must use the selected legacy rule ID")
	}
}

// FindingIdentity (storage's grouping) and CreateSummary (the report's
// persisted fingerprint) must group findings on exactly the same fields (see
// fingerprintFields), or a finding storage reduced to one copy could still be
// fingerprinted as two distinct findings in the report, or the reverse.
func TestFindingIdentity_EqualIdentityMeansEqualCreateSummaryFingerprint(t *testing.T) {
	a := Vulnerability{
		FileName: "/repo/stack/main.tf", Platform: terraformPlatform, QueryID: "rule-1",
		ResourceType: "aws_security_group", ResourceName: "sg", ModuleCallChain: "stack/main.tf|module.sg",
		Line: 4, LineWithVulnerability: "cidr_blocks = [\"0.0.0.0/0\"] # ingress[0]",
		Severity: SeverityHigh, SearchKey: "aws_security_group[sg].ingress[0].cidr_blocks",
	}
	// b differs only on fields FindingIdentity does not use for a Terraform
	// finding: the line and the exact text detected there. This is exactly the
	// shape of two ingress blocks violating one rule on one resource.
	b := a
	b.Line = 9
	b.LineWithVulnerability = "cidr_blocks = [\"0.0.0.0/0\"] # ingress[1]"
	b.SearchKey = "aws_security_group[sg].ingress[1].cidr_blocks"

	require.Equal(t, FindingIdentity(&a), FindingIdentity(&b), "precondition: the two findings share an identity")

	summary := CreateSummary(context.Background(), Counters{}, []Vulnerability{a, b}, "scan", nil, "/repo", SCIInfo{})
	require.Len(t, summary.Queries, 1)
	files := summary.Queries[0].Files
	require.Len(t, files, 2, "CreateSummary keeps every finding it is given; identity reduction is storage's job")
	require.Equal(t, files[0].Fingerprint, files[1].Fingerprint,
		"equal FindingIdentity must mean equal CreateSummary fingerprints")
}

// TestFindingIdentity_IgnoresLegacyQueryIDs pins that adding legacy_ids
// entries to a rule does not change its findings' fingerprints: identity stays
// anchored on the legacy id, exactly as before the rule gained legacy_ids.
func TestFindingIdentity_IgnoresLegacyQueryIDs(t *testing.T) {
	before := Vulnerability{
		FileName: "/repo/stack/main.tf", Platform: terraformPlatform, QueryID: "rule-1", LegacyQueryID: "old-id",
		ResourceType: "aws_security_group", ResourceName: "sg",
		Line: 4, LineWithVulnerability: "cidr_blocks = [\"0.0.0.0/0\"]",
		Severity: SeverityHigh, SearchKey: "aws_security_group[sg].ingress[0].cidr_blocks",
	}
	withLegacyIDs := before
	withLegacyIDs.LegacyQueryIDs = []string{"renamed-away-id", "merged-rule-id"}

	require.Equal(t, FindingIdentity(&before), FindingIdentity(&withLegacyIDs),
		"legacy_ids entries must not enter the finding identity")

	summary := CreateSummary(context.Background(), Counters{}, []Vulnerability{before, withLegacyIDs}, "scan", nil, "/repo", SCIInfo{})
	require.Len(t, summary.Queries, 1)
	files := summary.Queries[0].Files
	require.Len(t, files, 2)
	require.Equal(t, files[0].Fingerprint, files[1].Fingerprint,
		"adding legacy_ids to a rule must not change its findings' fingerprints")
}

func TestIdentityBeforeLine_IsFindingIdentityUnderEveryChain(t *testing.T) {
	for _, platform := range []string{"Terraform", "CloudFormation", "Kubernetes", ""} {
		for _, chain := range []string{"", "module.a", "module.a.module.b[\"k\"]"} {
			v := &Vulnerability{
				FileName: "modules/app/main.tf", Platform: platform, ResourceType: "aws_s3_bucket",
				ResourceName: "logs", QueryID: "q", LegacyQueryID: "legacy",
				LineWithVulnerability: "line text", ModuleCallChain: chain,
			}
			id, ok := IdentityBeforeLine(v)
			require.True(t, ok, platform)
			want := fingerprintInput(SCIInfo{}, v.FileName, platform, v.ResourceType, v.ResourceName, "legacy", "line text", chain)
			require.Equal(t, want, FindingIdentity(v), platform)
			require.Equal(t, want, id.WithChain(chain), platform)
			require.Equal(t, want, string(id.AppendWithChain(nil, chain)), platform)
		}
	}

	_, ok := IdentityBeforeLine(&Vulnerability{Platform: "Dockerfile"})
	require.False(t, ok, "a Dockerfile identity includes the line")
}

// Raw findings retain the legacy input byte-for-byte, even if a caller passes
// a chain on a platform that historically ignored it.
func TestFingerprintLegacyPlatforms(t *testing.T) {
	sci := SCIInfo{RepositoryCommitInfo: RepositoryCommitInfo{RepositoryUrl: "repo"}}
	for _, platform := range []string{"Ansible", "CICD", "CloudFormation", "DockerCompose", "Dockerfile", "Kubernetes", "kubernetes", "Terraform", "Helm", ""} {
		for _, chain := range []string{"", "module.a", "module.a[\"key\"]"} {
			want := "repo|file|kind|name|rule"
			switch platform {
			case "Dockerfile":
				want += "|line"
			case "Terraform":
				if chain != "" {
					want += "|" + chain
				}
			}
			got := GetDatadogFingerprintHash(sci, "file", platform, "kind", "name", "rule", "line", chain)
			require.Equal(t, stringToHash(want), got, platform)
			if platform != "Kubernetes" && platform != "kubernetes" {
				require.Equal(t, got, GetDatadogFingerprintHash(sci, "file", platform, "kind", "name", "rule", "line", chain, KustomizeIdentity{"root", "object"}))
			}
		}
	}
}

func TestFindingIdentity_PreservesDistinctIdentityWhenDisplayNameCollides(t *testing.T) {
	a := Vulnerability{
		FileName:             "charts/app/templates/deploy.yaml",
		Platform:             "Kubernetes",
		ResourceType:         "Deployment",
		ResourceName:         "<template>",
		IdentityResourceName: "{{ .Values.primary ( }}",
		QueryID:              "q",
		Line:                 10,
	}
	b := a
	b.IdentityResourceName = "{{ .Values.secondary ( }}"
	b.Line = 30

	require.NotEqual(t, FindingIdentity(&a), FindingIdentity(&b))
	idA, okA := IdentityBeforeLine(&a)
	idB, okB := IdentityBeforeLine(&b)
	require.True(t, okA && okB)
	require.NotEqual(t, idA, idB)

	summary := CreateSummary(context.Background(), Counters{}, []Vulnerability{a, b}, "scan", nil, "/repo", SCIInfo{})
	require.Len(t, summary.Queries, 1)
	files := summary.Queries[0].Files
	require.Len(t, files, 2)
	require.Equal(t, "<template>", files[0].ResourceName)
	require.Equal(t, "<template>", files[1].ResourceName)
	require.NotEqual(t, files[0].Fingerprint, files[1].Fingerprint)

	// Every consumer of the identity tells them apart, ordering included.
	b.Line = a.Line
	require.NotZero(t, CompareFindings(&a, &b))
}
