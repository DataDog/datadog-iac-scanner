/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package tfengine

import (
	"context"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/engine"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
)

func TestDeclaresTargetedResource(t *testing.T) {
	withTypes := func(path string, types ...string) *model.FileMetadata {
		resources := model.Document{}
		for _, typ := range types {
			resources[typ] = model.Document{"this": model.Document{}}
		}
		return &model.FileMetadata{FilePath: path, Document: model.Document{"resource": resources}}
	}
	targets := engine.RuleTargetedResourceTypes([]model.QueryMetadata{{Content: `input.document[i].resource.aws_s3_bucket[name]`}})

	cases := []struct {
		name  string
		files model.FileMetadatas
		want  bool
	}{
		{
			name:  "nothing a rule can match",
			files: model.FileMetadatas{withTypes("a.tf", "vault_policy", "random_id")},
			want:  false,
		},
		{
			name: "one targeted type anywhere is enough",
			files: model.FileMetadatas{
				withTypes("a.tf", "vault_policy"),
				withTypes("b.tf", "aws_s3_bucket"),
			},
			want: true,
		},
		{
			name: "a block the document drops for a zero count is read off the source",
			files: model.FileMetadatas{
				withTypes("a.tf", "vault_policy"),
				{FilePath: "b.tf", Document: model.Document{}, OriginalData: "resource \"aws_s3_bucket\" \"this\" {\n  count = 0\n}\n"},
			},
			want: true,
		},
		{
			name: "a commented block header is read off the source",
			files: model.FileMetadatas{
				{FilePath: "b.tf", Document: model.Document{}, OriginalData: "resource /* c */ \"aws_s3_bucket\" \"this\" {\n  count = 0\n}\n"},
			},
			want: true,
		},
		{
			name: "a data block is read off the source",
			files: model.FileMetadatas{
				{FilePath: "b.tf", Document: model.Document{}, OriginalData: "data \"aws_s3_bucket\" \"this\" {\n  count = 0\n}\n"},
			},
			want: true,
		},
		{
			name: "a JSON block is read off the source",
			files: model.FileMetadatas{
				{FilePath: "b.tf.json", Document: model.Document{}, OriginalData: `{"resource": {"aws_s3_bucket": {"this": {"count": 0}}}}`},
			},
			want: true,
		},
		{
			name: "a JSON data block in arrays is read off the source",
			files: model.FileMetadatas{
				{FilePath: "b.tf.json", Document: model.Document{}, OriginalData: `{"data": [{"aws_s3_bucket": [{"this": {"count": 0}}]}]}`},
			},
			want: true,
		},
		{
			name: "a JSON block with escaped keys is read off the source",
			files: model.FileMetadatas{
				{FilePath: "b.tf.json", Document: model.Document{}, OriginalData: `{"\u0072esource": {"aws_s3_bucket": {"this": {"\u0063ount": 0}}}}`},
			},
			want: true,
		},
		{
			name: "a JSON source naming no targeted block type",
			files: model.FileMetadatas{
				{FilePath: "b.tf.json", Document: model.Document{}, OriginalData: `{"resource": {"vault_policy": {"aws_s3_bucket": {"count": 0}}}, "locals": {"resource": "aws_s3_bucket"}}`},
			},
			want: false,
		},
		{
			name: "a block type named only in a comment or a string",
			files: model.FileMetadatas{
				{FilePath: "b.tf", Document: model.Document{}, OriginalData: "# resource \"aws_s3_bucket\" \"x\" { count = 0 }\nlocals {\n  s = <<EOT\nresource \"aws_s3_bucket\" \"y\" { count = 0 }\nEOT\n}\n"},
			},
			want: false,
		},
		{
			name: "a source naming no targeted block type",
			files: model.FileMetadatas{
				{FilePath: "b.tf", Document: model.Document{}, OriginalData: "resource \"vault_policy\" \"this\" {\n  count = 0\n  name  = \"aws_s3_bucket\"\n}\n"},
			},
			want: false,
		},
		{
			// The parser drops a block only for its count, so a native source
			// without one holds no block its document lacks.
			name: "a native source without count is not read",
			files: model.FileMetadatas{
				{FilePath: "b.tf", Document: model.Document{}, OriginalData: "resource \"aws_s3_bucket\" \"this\" {\n  acl = \"private\"\n}\n"},
			},
			want: false,
		},
		{
			name: "a native source naming count only inside another identifier is not read",
			files: model.FileMetadatas{
				{FilePath: "b.tf", Document: model.Document{}, OriginalData: "resource \"aws_s3_bucket\" \"this\" {\n  account_id = 1\n}\n"},
			},
			want: false,
		},
		{
			name: "a count followed by a comment is read off the source",
			files: model.FileMetadatas{
				{FilePath: "b.tf", Document: model.Document{}, OriginalData: "resource \"aws_s3_bucket\" \"this\" {\n  count /*c*/ = 0\n}\n"},
			},
			want: true,
		},
		{
			name: "a count followed by a tab is read off the source",
			files: model.FileMetadatas{
				{FilePath: "b.tf", Document: model.Document{}, OriginalData: "resource \"aws_s3_bucket\" \"this\" {\n  count\t= 0\n}\n"},
			},
			want: true,
		},
		{
			name: "a CRLF source is read off the source",
			files: model.FileMetadatas{
				{FilePath: "b.tf", Document: model.Document{}, OriginalData: "resource \"aws_s3_bucket\" \"this\" {\r\n  count = 0\r\n}\r\n"},
			},
			want: true,
		},
		{
			name:  "non-terraform files are ignored",
			files: model.FileMetadatas{withTypes("main.yaml", "aws_s3_bucket")},
			want:  false,
		},
		{
			name: "non-terraform sources are ignored",
			files: model.FileMetadatas{
				{FilePath: "main.yaml", Document: model.Document{}, OriginalData: "resource \"aws_s3_bucket\" \"this\" {\n  count = 0\n}\n"},
			},
			want: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := declaresTargetedResource(context.Background(), tc.files, targets); got != tc.want {
				t.Fatalf("declaresTargetedResource() = %v, want %v", got, tc.want)
			}
		})
	}

	if !declaresTargetedResource(context.Background(), model.FileMetadatas{withTypes("a.tf", "vault_policy")}, nil) {
		t.Fatal("a nil filter must never skip evaluation")
	}

	// A cancelled scan stops reading sources; its caller then stops the scan.
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	sourceOnly := model.FileMetadatas{
		{FilePath: "b.tf", Document: model.Document{}, OriginalData: "resource \"aws_s3_bucket\" \"this\" {\n  count = 0\n}\n"},
	}
	if declaresTargetedResource(cancelled, sourceOnly, targets) {
		t.Fatal("a cancelled context must stop the source fallback")
	}
}
