/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2026 Datadog, Inc.
 */

package vocabulary_test

import (
	"strings"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/platforms"
	"github.com/DataDog/datadog-iac-scanner/pkg/vocabulary"
	"github.com/stretchr/testify/require"
)

func TestFixedTypes(t *testing.T) {
	entries := vocabulary.FixedTypes()
	var keys []string
	seen := map[string]bool{}
	for _, entry := range entries {
		key := entry.Platform + "/" + entry.Type
		require.False(t, seen[key], "duplicate type or alias %s", key)
		seen[key] = true
		keys = append(keys, key)

		if entry.InventoryAlias != "" {
			aliasKey := entry.Platform + "/" + entry.InventoryAlias
			require.False(t, seen[aliasKey], "duplicate type or alias %s", aliasKey)
			seen[aliasKey] = true
			typ, provider := vocabulary.ProjectInventory(entry.Platform, entry.InventoryAlias, "")
			require.Equal(t, entry.Type, typ)
			require.Equal(t, entry.Provider, provider)
		}
	}
	require.IsIncreasing(t, keys)
	require.Equal(t, entries, vocabulary.FixedTypes())
	entries[0] = vocabulary.FixedType{}
	require.NotEqual(t, entries, vocabulary.FixedTypes())
}

func TestClassifyResultType(t *testing.T) {
	tests := []struct {
		platform  string
		rawType   string
		kind      vocabulary.ResultKind
		canonical string
		provider  string
	}{
		{platforms.Terraform, "aws_future_resource", vocabulary.ResultType, "aws_future_resource", "aws"},
		{platforms.Terraform, "awscc_future_resource", vocabulary.ResultType, "awscc_future_resource", "aws"},
		{platforms.Terraform, "data.google-beta_future_resource", vocabulary.ResultAlias, "google-beta_future_resource", "gcp"},
		{platforms.Terraform, "newcloud_resource", vocabulary.ResultUnknownFamily, "newcloud_resource", ""},
		{platforms.Terraform, "data.module", vocabulary.ResultInvalidType, "", ""},
		{platforms.Terraform, "module", vocabulary.ResultSubject, "module", ""},
		{platforms.CloudFormation, "Example::Storage::Disk", vocabulary.ResultType, "Example::Storage::Disk", "aws"},
		{platforms.CloudFormation, "Custom::New-Thing", vocabulary.ResultType, "Custom::New-Thing", "aws"},
		{platforms.CloudFormation, "AWS::Lambda", vocabulary.ResultInvalidType, "", ""},
		{platforms.Kubernetes, "CustomWorkloadV2", vocabulary.ResultType, "CustomWorkloadV2", "kubernetes"},
		{platforms.Kubernetes, "widget", vocabulary.ResultType, "widget", "kubernetes"},
		{platforms.Kubernetes, "My-Widget", vocabulary.ResultType, "My-Widget", "kubernetes"},
		{platforms.Kubernetes, "1Widget", vocabulary.ResultInvalidType, "", ""},
		{platforms.Kubernetes, "Widget-", vocabulary.ResultInvalidType, "", ""},
		{platforms.Kubernetes, strings.Repeat("a", 64), vocabulary.ResultInvalidType, "", ""},
		{platforms.Kubernetes, "n/a", vocabulary.ResultInvalidType, "", ""},
		{platforms.CICD, "github_job", vocabulary.ResultType, "github_job", "github"},
		{platforms.CICD, "github_actions_job", vocabulary.ResultInvalidType, "", ""},
		{platforms.CICD, "github_workflow", vocabulary.ResultSubject, "github_workflow", "github"},
		{platforms.CICD, "azure_pipelines_future", vocabulary.ResultInvalidType, "", ""},
		{platforms.DockerCompose, "docker_compose_service", vocabulary.ResultType, "docker_compose_service", ""},
		{platforms.Dockerfile, "dockerfile_container", vocabulary.ResultType, "dockerfile_container", ""},
		{platforms.Ansible, "unclassified_module", vocabulary.ResultOutsideContract, "", ""},
	}
	for _, test := range tests {
		t.Run(test.platform+"/"+test.rawType, func(t *testing.T) {
			require.Equal(t, vocabulary.ResultTypeInfo{Kind: test.kind, Type: test.canonical, Provider: test.provider},
				vocabulary.ClassifyResultType(test.platform, test.rawType))
		})
	}
}

func TestProjectCICDInventory(t *testing.T) {
	for _, tc := range []struct {
		input, wantType, wantProvider string
	}{
		{"github_job", "github_job", "github"},
		{"github_actions_job", "github_job", "github"},
		{"gitlab_ci_job", "gitlab_ci_job", "gitlab"},
		{"azure_pipelines_stage", "azure_pipelines_stage", "azure_pipelines"},
		{"azure_pipelines_step", "azure_pipelines_step", "azure_pipelines"},
		{"github_step", "github_step", ""},
	} {
		t.Run(tc.input, func(t *testing.T) {
			resourceType, provider := vocabulary.ProjectInventory(platforms.CICD, tc.input, "")
			require.Equal(t, tc.wantType, resourceType)
			require.Equal(t, tc.wantProvider, provider)
		})
	}
}
