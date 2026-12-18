/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2026 Datadog, Inc.
 */

package scan

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/stretchr/testify/require"
)

func TestFindingResourceNames(t *testing.T) {
	const ruleID = "test-resource-name"
	for _, platform := range []struct {
		name, queryPlatform, file, content, match, searchKey string
		ruleType, reportedType, fallback, vulnLine           string
	}{
		{
			name: "Ansible", queryPlatform: "ansible",
			file: "roles/web/tasks/main.yml", content: "- name: Install a package\n  ansible.builtin.apt:\n    name: nginx\n",
			match: `input.document[i].playbooks[0]["ansible.builtin.apt"]`, searchKey: "playbooks.0.ansible.builtin.apt",
			ruleType: "ansible.builtin.apt", reportedType: "apt", fallback: "ansible.builtin.apt",
		},
		{
			name: "CICD", queryPlatform: "cicd",
			file: "azure-pipelines.yml", content: "stages:\n- stage: Build\n  jobs:\n  - job: check\n    steps: [{script: echo hello}]\n",
			match: `input.document[i].stages[0].jobs[0].steps[0].script`, searchKey: "stages.0.jobs.0.steps.0.script",
			ruleType: "job", reportedType: "job", fallback: "job",
		},
		{
			name: "CloudFormation", queryPlatform: "cloudFormation",
			file: "stack.yaml", content: "AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  Queue:\n    Type: AWS::SQS::Queue\n",
			match: `input.document[i].Resources.Queue.Type == "AWS::SQS::Queue"`, searchKey: "Resources.Queue.Type",
			ruleType: "AWS::SQS::Queue", reportedType: "AWS::SQS::Queue", fallback: "AWS::SQS::Queue",
		},
		{
			name: "DockerCompose", queryPlatform: "dockerCompose",
			file: "docker-compose.yml", content: "services:\n  web:\n    image: nginx:1\n",
			match: `input.document[i].services.web.image`, searchKey: "services.web.image",
			ruleType: "service", reportedType: "service", fallback: "service",
		},
		{
			name: "Dockerfile", queryPlatform: "dockerfile",
			file: "Dockerfile.prod", content: "FROM alpine:3.23\nRUN echo hello\n",
			match: `input.document[i].command["alpine:3.23"]`, searchKey: "FROM={{alpine:3.23}}.{{RUN echo hello}}",
			ruleType: "RUN", reportedType: "RUN", fallback: "dockerfile_container", vulnLine: "RUN echo hello",
		},
		{
			name: "Kubernetes", queryPlatform: "k8s",
			file: "web.yaml", content: inventoryK8sYAML,
			match: `input.document[i].kind == "Service"`, searchKey: "metadata.name={{web}}.spec",
			ruleType: "Service", reportedType: "Service", fallback: "Service",
		},
		{
			name: "Terraform", queryPlatform: "terraform",
			file: "main.tf", content: "resource \"aws_s3_bucket\" \"example\" {\n  bucket = \"example\"\n}\n",
			match: `input.document[i].resource.aws_s3_bucket.example.bucket`, searchKey: "aws_s3_bucket[example].bucket",
			ruleType: "aws_s3_bucket", reportedType: "aws_s3_bucket", fallback: "aws_s3_bucket",
		},
	} {
		t.Run(platform.name, func(t *testing.T) {
			root := writeRepo(t, map[string]string{platform.file: platform.content})
			fallbackWithoutType := "n/a"
			if platform.name == "Dockerfile" {
				fallbackWithoutType = platform.fallback
			}
			for _, tc := range []struct {
				name, ruleName, wantName string
				omitName, emptyType      bool
			}{
				{name: "missing", omitName: true, wantName: platform.fallback},
				{name: "empty", wantName: platform.fallback},
				{name: "whitespace only", ruleName: " \t", wantName: " \t"},
				{name: "custom", ruleName: "custom-name", wantName: "custom-name"},
				{name: "empty name and type", emptyType: true, wantName: fallbackWithoutType},
			} {
				t.Run(tc.name, func(t *testing.T) {
					ruleType, reportedType := platform.ruleType, platform.reportedType
					if tc.emptyType {
						ruleType, reportedType = "", ""
					}
					body := fmt.Sprintf("\tsome i\n\t%s\n\ttyp := %q\n\tkey := %q", platform.match, ruleType, platform.searchKey)
					if !tc.omitName {
						body += fmt.Sprintf("\n\tname := %q", tc.ruleName)
					}
					rule := syntheticQuery(ruleID, platform.queryPlatform, platform.name, body)
					if tc.omitName {
						rule.Content = strings.Replace(rule.Content, "\t\t\"resourceName\": name,\n", "", 1)
					}
					params := documentParams(root)
					params.Platform = []string{platform.name}
					scanWithRules(t, context.Background(), params, rule)

					results := readSARIFRun(t, params).Results
					require.Len(t, results, 1)
					result := results[0]
					wantFingerprint := model.GetDatadogFingerprintHash(
						params.SCIInfo, filepath.FromSlash(platform.file), platform.name, reportedType, tc.ruleName, ruleID, platform.vulnLine, "",
					)
					require.Equal(t, wantFingerprint, result.PartialFingerprints.DatadogFingerprint)
					tags := result.ResultProperties["tags"]
					require.Contains(t, tags, "IAC_RESOURCE_NAME:"+tc.wantName)
					require.NotContains(t, fmt.Sprint(tags), "IAC_RESOURCE_ID:")
				})
			}
		})
	}
}
