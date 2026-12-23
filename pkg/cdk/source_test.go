/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2026 Datadog, Inc.
 */
package cdk

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

const stackTS = `import * as s3 from 'aws-cdk-lib/aws-s3';

export class AppStack extends cdk.Stack {
  constructor(scope: Construct, id: string) {
    super(scope, id);
    new s3.CfnBucket(this, 'Logs', {
      // accessControl: 'Private',
      bucketName: 'logs',
      versioningConfiguration: { status: 'Suspended' },
      accessControl: 'PublicRead',
    });
  }
}
`

const stackPy = `class AppStack(Stack):
    def __init__(self, scope, id):
        super().__init__(scope, id)
        s3.CfnBucket(
            self, "Data",
            bucket_name="data",  # access_control="Private"
            access_control="PublicRead",
            tags=[{"key": "owner", "value": "x"}], metrics_configurations={"access_control": 1},
        )
`

func TestSourcesLocate(t *testing.T) {
	repo := t.TempDir()
	writeFile(t, repo, "infra/lib/app-stack.ts", stackTS)
	writeFile(t, repo, "py/app_stack.py", stackPy)
	outside := t.TempDir()
	writeFile(t, outside, "secret.ts", "TOKEN=abc")
	require.NoError(t, os.Symlink(outside, filepath.Join(repo, "out")))
	asm := filepath.Join(repo, ".plan", "infra", "cdk.out")
	// The app ran from /build/src: frames name files there, and in node_modules.
	metadata := map[string][]map[string]any{
		"/AppStack/Logs": {{"type": "aws:cdk:logicalId", "data": "Logs"}, {"type": "aws:cdk:creationStack", "data": []string{
			"new CfnBucket (/build/src/infra/node_modules/aws-cdk-lib/aws-s3/lib/s3.generated.js:1:2)",
			"...",
			"new AppStack (/build/src/infra/lib/app-stack.ts:6:5)",
		}}},
		"/AppStack/Data": {{"type": "aws:cdk:logicalId", "data": "Data"}, {"type": "aws:cdk:creationStack", "data": []string{
			"...",
			"__init__ (/build/src/py/app_stack.py:4)",
		}}},
		"/AppStack/Gone": {{"type": "aws:cdk:creationStack", "data": []string{"(no user code in 10 frames)"}}},
		// The app writes the trace: a link out of the repository, a column past the line.
		"/AppStack/Escape": {{"type": "aws:cdk:creationStack", "data": []string{"new X (/build/src/out/secret.ts:1:1)"}}},
		"/AppStack/Huge":   {{"type": "aws:cdk:creationStack", "data": []string{"new X (/build/src/infra/lib/app-stack.ts:6:9999999)"}}},
		// A linked library outside the repository, with a file of the same name in it.
		"/AppStack/Linked": {{"type": "aws:cdk:creationStack", "data": []string{"new X (/home/u/shared/infra/lib/app-stack.ts:6:5)"}}},
		"/AppStack/Stale":  {{"type": "aws:cdk:creationStack", "data": []string{"new X (/build/src/infra/lib/app-stack.ts:400:3)"}}},
		// The trace on the logical ID entry, and a path with parentheses.
		"/AppStack/Parens": {{"type": "aws:cdk:logicalId", "data": "Parens", "trace": []string{"new AppStack (/build/src/my lib (v2)/stack.ts:1:1)"}}},
	}
	md, err := json.Marshal(metadata)
	require.NoError(t, err)
	writeFile(t, asm, "AppStack.metadata.json", string(md))
	writeFile(t, asm, EvaluationFile, `{"roots":["/build/src"]}`)
	writeFile(t, repo, "my lib (v2)/stack.ts", "new Stack(app, 'S');\n")
	writeFile(t, asm, manifestFile, `{"artifacts":{"AppStack":{"type":"aws:cloudformation:stack",
		"properties":{"templateFile":"AppStack.template.json"},"additionalMetadataFile":"AppStack.metadata.json"}}}`)
	template := map[string]any{"Resources": map[string]any{
		// Path metadata names the construct; Data has none and is found by its logical ID.
		"Logs":   map[string]any{"Type": "AWS::S3::Bucket", "Metadata": map[string]any{"aws:cdk:path": "AppStack/Logs"}},
		"Data":   map[string]any{"Type": "AWS::S3::Bucket"},
		"Gone":   map[string]any{"Type": "AWS::S3::Bucket", "Metadata": map[string]any{"aws:cdk:path": "AppStack/Gone"}},
		"Escape": map[string]any{"Metadata": map[string]any{"aws:cdk:path": "AppStack/Escape"}},
		"Huge":   map[string]any{"Metadata": map[string]any{"aws:cdk:path": "AppStack/Huge"}},
		"Linked": map[string]any{"Metadata": map[string]any{"aws:cdk:path": "AppStack/Linked"}},
		"Stale":  map[string]any{"Metadata": map[string]any{"aws:cdk:path": "AppStack/Stale"}},
		"Parens": map[string]any{"Metadata": map[string]any{"aws:cdk:path": "AppStack/Parens"}},
	}}
	src := NewSources(repo).For(filepath.Join(asm, "AppStack.template.json"), template)
	require.NotNil(t, src)

	for _, tc := range []struct {
		key  string
		path string
		line int
	}{
		{"Resources.Logs.Properties.AccessControl", "infra/lib/app-stack.ts", 10},
		{"Resources.Logs.Properties.VersioningConfiguration.Status", "infra/lib/app-stack.ts", 9},
		// Not written in the call: the call itself.
		{"Resources.Logs.Properties.BucketEncryption", "infra/lib/app-stack.ts", 6},
		{"Resources.Logs", "infra/lib/app-stack.ts", 6},
		{"Resources.Data.Properties.AccessControl", "py/app_stack.py", 7},
		{"Resources.{{Data}}.Properties.BucketName", "py/app_stack.py", 6},
		// A key of a dict argument is not a keyword argument.
		{"Resources.Data.Properties.Value", "py/app_stack.py", 4},
	} {
		t.Run(tc.key, func(t *testing.T) {
			got := src.Locate(tc.key)
			require.NotNil(t, got)
			require.Equal(t, filepath.Join(repo, filepath.FromSlash(tc.path)), got.Path)
			require.Equal(t, tc.line, got.Line)
		})
	}
	// A structured key, as a rule reports a path whose keys hold dots.
	require.Equal(t, 10, src.Locate(`["Resources","Logs","Properties","AccessControl"]`).Line)
	require.Equal(t, filepath.Join(repo, "my lib (v2)", "stack.ts"), src.Locate("Resources.Parens").Path)
	// No frame of the app's own code: the finding stays in the template.
	require.Nil(t, src.Locate("Resources.Linked"))
	require.Nil(t, src.Locate("Resources.Stale"))
	require.Nil(t, src.Locate("Resources.Escape.Properties.AccessControl"))
	// A column past the line: the frame's line, without looking for the property.
	require.Equal(t, 6, src.Locate("Resources.Huge.Properties.AccessControl").Line)
	require.Nil(t, src.Locate("Resources.Gone.Properties.AccessControl"))
	require.Nil(t, src.Locate("Resources.Unknown"))
	// A template in no assembly is not mapped.
	require.Nil(t, NewSources(repo).For(filepath.Join(repo, "template.json"), template))
}

func TestSourcesLocateAncestors(t *testing.T) {
	repo := t.TempDir()
	writeFile(t, repo, "app/cdk.json", "{\n  \"app\": \"python3 app.py\"\n}\n")
	writeFile(t, repo, "app/app_stack.py", stackPy)
	asm := filepath.Join(repo, ".plan", "app", "cdk.out")
	jsiiOnly := []string{"...new Bucket2 in aws-cdk-lib...", "Kernel.call (webpack://jsii/kernel/src/kernel.ts:734:17)"}
	metadata := map[string][]map[string]any{
		"/AppStack": {{"type": "aws:cdk:creationStack", "data": jsiiOnly}},
		// A Python construct: only jsii frames; the app's trace is on its construct.
		"/AppStack/Data/Resource": {{"type": "aws:cdk:logicalId", "data": "Data"}, {"type": "aws:cdk:creationStack", "data": jsiiOnly}},
		// Made by a library while synthesizing: reported at the stack, not at the synth call.
		"/AppStack/Lazy/Key/Resource": {{"type": "aws:cdk:logicalId", "data": "Lazy"}, {"type": "aws:cdk:creationStack", "data": []string{
			"...App.synth in aws-cdk-lib...", "<anonymous> (/build/src/app/app_stack.py:9:5)",
		}}},
		"/Other/Lost": {{"type": "aws:cdk:logicalId", "data": "Lost"}},
	}
	md, err := json.Marshal(metadata)
	require.NoError(t, err)
	writeFile(t, asm, "AppStack.metadata.json", string(md))
	evaluation, err := json.Marshal(map[string]any{"roots": []string{"/build/src"}, "project": "app", "traces": map[string][]string{
		"AppStack":      {"__init__ (/build/src/app/app_stack.py:3)"},
		"AppStack/Data": {"__init__ (/build/src/app/app_stack.py:4)", "<module> (/build/src/app/app.py:1)"},
	}})
	require.NoError(t, err)
	writeFile(t, asm, EvaluationFile, string(evaluation))
	writeFile(t, asm, manifestFile, `{"artifacts":{"AppStack":{"type":"aws:cloudformation:stack",
		"properties":{"templateFile":"AppStack.template.json"},"additionalMetadataFile":"AppStack.metadata.json"}}}`)
	template := map[string]any{"Resources": map[string]any{"Data": map[string]any{}, "Lazy": map[string]any{}, "Lost": map[string]any{}}}
	src := NewSources(repo).For(filepath.Join(asm, "AppStack.template.json"), template)
	require.NotNil(t, src)

	py := filepath.Join(repo, "app", "app_stack.py")
	got := src.Locate("Resources.Data.Properties.AccessControl")
	require.Equal(t, py, got.Path)
	require.Equal(t, 7, got.Line, "the construct's call writes its resource's properties")
	got = src.Locate("Resources.Lazy.Properties.KeyPolicy")
	require.Equal(t, py, got.Path)
	require.Equal(t, 3, got.Line)
	got = src.Locate("Resources.Lost")
	require.Equal(t, filepath.Join(repo, "app", "cdk.json"), got.Path)
	require.Equal(t, 2, got.Line)
}
