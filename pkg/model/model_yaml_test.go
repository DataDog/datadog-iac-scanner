/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package model

import (
	"context"
	json "encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

type args struct {
	value *yaml.Node
}

/*
=============== TEST CASES ===================
===================#1=========================
key: false
key_object:
	null_object: null
	int_object: 24
	seq_object:
		- key_seq: key_val
	  	key_seq_2: key_val_2
		- second_key: second_val
      	second_key_2: second_val_2

===================#2=========================

- name: ansible
ansible_object:
name: object
- name: ansible_2
ansible_object_2:
name: object_2

===================#3=========================

array:
	- case1
	- case2
	- case3

=============== TEST CASES ===================
*/

var tests = []struct {
	name    string
	m       *Document
	args    args
	wantErr bool
	want    string
}{
	{
		name: "test simple unmarshal",
		args: args{
			value: &yaml.Node{
				Kind: yaml.MappingNode,
				Content: []*yaml.Node{
					{
						Kind:  yaml.ScalarNode,
						Value: "key",
						Line:  1,
					},
					{
						Kind:  yaml.ScalarNode,
						Value: "false",
						Tag:   "!!bool",
					},
					{
						Kind:  yaml.ScalarNode,
						Value: "key_object",
						Line:  2,
					},
					{
						Kind: yaml.MappingNode,
						Content: []*yaml.Node{
							{
								Kind:  yaml.ScalarNode,
								Value: "null_object",
								Line:  3,
							},
							{
								Kind: yaml.ScalarNode,
								Tag:  "!!null",
							},
							{
								Kind:  yaml.ScalarNode,
								Value: "int_object",
								Line:  4,
							},
							{
								Kind:  yaml.ScalarNode,
								Tag:   "!!int",
								Value: "24",
							},
							{
								Kind:  yaml.ScalarNode,
								Value: "seq_object",
								Line:  5,
							},
							{
								Kind: yaml.SequenceNode,
								Content: []*yaml.Node{
									{
										Kind: yaml.MappingNode,
										Content: []*yaml.Node{
											{
												Kind:  yaml.ScalarNode,
												Value: "key_seq",
												Line:  6,
											},
											{
												Kind:  yaml.ScalarNode,
												Value: "key_val",
												Tag:   " !!str",
											},
											{
												Kind:  yaml.ScalarNode,
												Value: "key_seq_2",
												Line:  7,
											},
											{
												Kind:  yaml.ScalarNode,
												Value: "key_val_2",
												Tag:   " !!str",
											},
										},
									},
									{
										Kind: yaml.MappingNode,
										Content: []*yaml.Node{
											{
												Kind:  yaml.ScalarNode,
												Value: "second_key",
												Line:  8,
											},
											{
												Kind:  yaml.ScalarNode,
												Value: "second_val",
												Tag:   " !!str",
											},
											{
												Kind:  yaml.ScalarNode,
												Value: "second_key_2",
												Line:  9,
											},
											{
												Kind:  yaml.ScalarNode,
												Value: "second_val_2",
												Tag:   " !!str",
											},
										},
									},
								},
							},
						},
					},
				},
			},
		},
		m:       &Document{},
		wantErr: false,
		want: `{
			"_dd_lines": {
			  "_dd__default": {
				"_dd_line": 0
			  },
			  "_dd_key": {
				"_dd_line": 1
			  },
			  "_dd_key_object": {
				"_dd_line": 2
			  }
			},
			"key": false,
			"key_object": {
			  "_dd_lines": {
				"_dd__default": {
				  "_dd_line": 2
				},
				"_dd_int_object": {
				  "_dd_line": 4
				},
				"_dd_null_object": {
				  "_dd_line": 3
				},
				"_dd_seq_object": {
				  "_dd_arr": [
					{
					  "_dd__default": {
						"_dd_line": 6
					  },
					  "_dd_key_seq": {
						"_dd_line": 6
					  },
					  "_dd_key_seq_2": {
						"_dd_line": 7
					  }
					},
					{
					  "_dd__default": {
						"_dd_line": 8
					  },
					  "_dd_second_key": {
						"_dd_line": 8
					  },
					  "_dd_second_key_2": {
						"_dd_line": 9
					  }
					}
				  ],
				  "_dd_line": 5
				}
			  },
			  "int_object": 24,
			  "null_object": null,
			  "seq_object": [
				{
				  "key_seq": "key_val",
				  "key_seq_2": "key_val_2"
				},
				{
				  "second_key": "second_val",
				  "second_key_2": "second_val_2"
				}
			  ]
			}
		  }
		  `,
	},
	{
		name: "test playbooks yaml",
		m:    &Document{},
		args: args{
			value: &yaml.Node{
				Kind: yaml.SequenceNode,
				Content: []*yaml.Node{
					{
						Kind: yaml.MappingNode,
						Content: []*yaml.Node{
							{
								Kind:  yaml.ScalarNode,
								Line:  1,
								Value: "name",
							},
							{
								Kind:  yaml.ScalarNode,
								Value: "ansible",
							},
							{
								Kind:  yaml.ScalarNode,
								Value: "ansible_object",
								Line:  2,
							},
							{
								Kind: yaml.MappingNode,
								Content: []*yaml.Node{
									{
										Kind:  yaml.ScalarNode,
										Value: "name",
										Line:  3,
									},
									{
										Kind:  yaml.ScalarNode,
										Value: "object",
									},
								},
							},
						},
					},
					{
						Kind: yaml.MappingNode,
						Content: []*yaml.Node{
							{
								Kind:  yaml.ScalarNode,
								Line:  4,
								Value: "name",
							},
							{
								Kind:  yaml.ScalarNode,
								Value: "ansible_2",
							},
							{
								Kind:  yaml.ScalarNode,
								Value: "ansible_object_2",
								Line:  5,
							},
							{
								Kind: yaml.MappingNode,
								Content: []*yaml.Node{
									{
										Kind:  yaml.ScalarNode,
										Value: "name",
										Line:  6,
									},
									{
										Kind:  yaml.ScalarNode,
										Value: "object_2",
									},
								},
							},
						},
					},
				},
			},
		},
		wantErr: false,
		want: `{
			"_dd_lines": {
			  "_dd__default": {
				"_dd_arr": [
				  {
					"_dd__default": {
					  "_dd_line": 0
					},
					"_dd_ansible_object": {
					  "_dd_line": 2
					},
					"_dd_name": {
					  "_dd_line": 1
					}
				  },
				  {
					"_dd__default": {
					  "_dd_line": 0
					},
					"_dd_ansible_object_2": {
					  "_dd_line": 5
					},
					"_dd_name": {
					  "_dd_line": 4
					}
				  }
				],
				"_dd_line": 0
			  }
			},
			"playbooks": [
			  {
				"ansible_object": {
				  "_dd_lines": {
					"_dd__default": {
					  "_dd_line": 2
					},
					"_dd_name": {
					  "_dd_line": 3
					}
				  },
				  "name": "object"
				},
				"name": "ansible"
			  },
			  {
				"ansible_object_2": {
				  "_dd_lines": {
					"_dd__default": {
					  "_dd_line": 5
					},
					"_dd_name": {
					  "_dd_line": 6
					}
				  },
				  "name": "object_2"
				},
				"name": "ansible_2"
			  }
			]
		  }
		  `,
	},
	{
		name:    "test array scalar nodes",
		m:       &Document{},
		wantErr: false,
		args: args{
			value: &yaml.Node{
				Kind: yaml.MappingNode,
				Content: []*yaml.Node{
					{
						Kind:  yaml.ScalarNode,
						Value: "array",
						Line:  1,
					},
					{
						Kind: yaml.SequenceNode,
						Content: []*yaml.Node{
							{
								Kind:  yaml.ScalarNode,
								Tag:   "!!str",
								Value: "case1",
								Line:  2,
							},
							{
								Kind:  yaml.ScalarNode,
								Tag:   "!!str",
								Value: "case2",
								Line:  3,
							},
							{
								Kind:  yaml.ScalarNode,
								Tag:   "!!str",
								Value: "case3",
								Line:  4,
							},
						},
					},
				},
			},
		},
		want: `{
			"_dd_lines": {
			  "_dd__default": {
				"_dd_line": 0
			  },
			  "_dd_array": {
				"_dd_arr": [
				  {
					"_dd__default": {
					  "_dd_line": 2
					}
				  },
				  {
					"_dd__default": {
					  "_dd_line": 3
					}
				  },
				  {
					"_dd__default": {
					  "_dd_line": 4
					}
				  }
				],
				"_dd_line": 1
			  }
			},
			"array": [
			  "case1",
			  "case2",
			  "case3"
			]
		  }
		  `,
	},
	{
		name:    "test scalar integer formats (hex, octal, binary, underscores)",
		m:       &Document{},
		wantErr: false,
		args: args{
			value: &yaml.Node{
				Kind: yaml.MappingNode,
				Content: []*yaml.Node{
					{Kind: yaml.ScalarNode, Value: "hex_int", Line: 1},
					{Kind: yaml.ScalarNode, Tag: "!!int", Value: "0x1A", Line: 1},
					{Kind: yaml.ScalarNode, Value: "octal_int", Line: 2},
					{Kind: yaml.ScalarNode, Tag: "!!int", Value: "0o755", Line: 2},
					{Kind: yaml.ScalarNode, Value: "binary_int", Line: 3},
					{Kind: yaml.ScalarNode, Tag: "!!int", Value: "0b1010", Line: 3},
					{Kind: yaml.ScalarNode, Value: "underscored_int", Line: 4},
					{Kind: yaml.ScalarNode, Tag: "!!int", Value: "1_000_000", Line: 4},
				},
			},
		},
		want: `{
			"_dd_lines": {
			  "_dd__default": {"_dd_line": 0},
			  "_dd_hex_int": {"_dd_line": 1},
			  "_dd_octal_int": {"_dd_line": 2},
			  "_dd_binary_int": {"_dd_line": 3},
			  "_dd_underscored_int": {"_dd_line": 4}
			},
			"hex_int": 26,
			"octal_int": 493,
			"binary_int": 10,
			"underscored_int": 1000000
		  }`,
	},
	{
		name:    "test float scalar",
		m:       &Document{},
		wantErr: false,
		args: args{
			value: &yaml.Node{
				Kind: yaml.MappingNode,
				Content: []*yaml.Node{
					{Kind: yaml.ScalarNode, Value: "ratio", Line: 1},
					{Kind: yaml.ScalarNode, Tag: "!!float", Value: "3.14", Line: 1},
					{Kind: yaml.ScalarNode, Value: "count", Line: 2},
					{Kind: yaml.ScalarNode, Tag: "!!int", Value: "42", Line: 2},
				},
			},
		},
		want: `{
			"_dd_lines": {
			  "_dd__default": {"_dd_line": 0},
			  "_dd_ratio": {"_dd_line": 1},
			  "_dd_count": {"_dd_line": 2}
			},
			"ratio": 3.14,
			"count": 42
		  }`,
	},
	{
		name:    "test bool and null scalars",
		m:       &Document{},
		wantErr: false,
		args: args{
			value: &yaml.Node{
				Kind: yaml.MappingNode,
				Content: []*yaml.Node{
					{Kind: yaml.ScalarNode, Value: "enabled", Line: 1},
					{Kind: yaml.ScalarNode, Tag: "!!bool", Value: "true", Line: 1},
					{Kind: yaml.ScalarNode, Value: "disabled", Line: 2},
					{Kind: yaml.ScalarNode, Tag: "!!bool", Value: "false", Line: 2},
					{Kind: yaml.ScalarNode, Value: "empty", Line: 3},
					{Kind: yaml.ScalarNode, Tag: "!!null", Value: "null", Line: 3},
				},
			},
		},
		want: `{
			"_dd_lines": {
			  "_dd__default": {"_dd_line": 0},
			  "_dd_enabled": {"_dd_line": 1},
			  "_dd_disabled": {"_dd_line": 2},
			  "_dd_empty": {"_dd_line": 3}
			},
			"enabled": true,
			"disabled": false,
			"empty": null
		  }`,
	},
}

func TestDocument_UnmarshalYAML(t *testing.T) {
	ctx := context.Background()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.m.UnmarshalYAML(ctx, tt.args.value, nil); (err != nil) != tt.wantErr {
				t.Errorf("Document.UnmarshalYAML() error = %v, wantErr %v", err, tt.wantErr)
			}
			compareJSONLine(t, tt.m, tt.want)
		})
	}
}

func compareJSONLine(t *testing.T, test1 interface{}, test2 string) {
	stringefiedJSON, err := json.Marshal(&test1)
	require.NoError(t, err)
	require.JSONEq(t, test2, string(stringefiedJSON))
}

func TestDocument_UnmarshalYAML_CircularReference(t *testing.T) {
	// Create nodes that will form a circular reference via aliases
	node1 := &yaml.Node{
		Kind: yaml.MappingNode,
		Content: []*yaml.Node{
			{
				Kind:  yaml.ScalarNode,
				Value: "key1",
				Line:  1,
			},
			{
				Kind:  yaml.ScalarNode,
				Value: "value1",
			},
			{
				Kind:  yaml.ScalarNode,
				Value: "ref",
				Line:  2,
			},
			nil, // Will be set to create circular reference
		},
	}

	node2 := &yaml.Node{
		Kind: yaml.MappingNode,
		Content: []*yaml.Node{
			{
				Kind:  yaml.ScalarNode,
				Value: "key2",
				Line:  3,
			},
			{
				Kind:  yaml.ScalarNode,
				Value: "value2",
			},
			{
				Kind:  yaml.ScalarNode,
				Value: "backref",
				Line:  4,
			},
			{
				Kind:  yaml.AliasNode,
				Alias: node1, // Creates circular reference
			},
		},
	}

	// Complete the circular reference
	node1.Content[3] = &yaml.Node{
		Kind:  yaml.AliasNode,
		Alias: node2,
	}

	// Test that the new code works correctly
	t.Run("new_code_succeeds", func(t *testing.T) {
		ctx := context.Background()
		doc := &Document{}
		ignore := &Ignore{}
		// This should not cause a stack overflow with the fix
		err := doc.UnmarshalYAML(ctx, node1, ignore)
		require.NoError(t, err)

		// Verify the document was parsed (even with nil values for circular refs)
		require.NotNil(t, doc)
	})
}

func TestDocument_UnmarshalYAML_CloudFormationShortFormIntrinsics(t *testing.T) {
	ctx := context.Background()

	type cfnCase struct {
		name     string
		yaml     string
		jsonPath []string
		want     interface{}
	}

	cases := []cfnCase{
		{
			name: "scalar !Sub",
			yaml: `Resources:
  S3Bucket:
    Type: AWS::S3::Bucket
    Properties:
      BucketName: !Sub my-app-bucket-${Owner}
`,
			jsonPath: []string{"Resources", "S3Bucket", "Properties", "BucketName"},
			want:     map[string]interface{}{"Fn::Sub": "my-app-bucket-${Owner}"},
		},
		{
			name: "scalar !Ref",
			yaml: `Resources:
  S3Bucket:
    Type: AWS::S3::Bucket
    Properties:
      BucketName: !Ref OwnerParameter
`,
			jsonPath: []string{"Resources", "S3Bucket", "Properties", "BucketName"},
			want:     map[string]interface{}{"Ref": "OwnerParameter"},
		},
		{
			name: "dotted scalar !GetAtt",
			yaml: `Resources:
  Bucket:
    Type: AWS::S3::Bucket
    Properties:
      BucketName: !GetAtt OtherBucket.Arn
`,
			jsonPath: []string{"Resources", "Bucket", "Properties", "BucketName"},
			want:     map[string]interface{}{"Fn::GetAtt": []interface{}{"OtherBucket", "Arn"}},
		},
		{
			name: "sequence !Sub with map of variables",
			yaml: `Resources:
  Bucket:
    Type: AWS::S3::Bucket
    Properties:
      BucketName: !Sub
        - "my-app-bucket-${Env}"
        - Env: "prod"
`,
			jsonPath: []string{"Resources", "Bucket", "Properties", "BucketName"},
			want: map[string]interface{}{"Fn::Sub": []interface{}{
				"my-app-bucket-${Env}",
				map[string]interface{}{"Env": "prod"},
			}},
		},
		{
			name: "sequence !Join",
			yaml: `Resources:
  Bucket:
    Type: AWS::S3::Bucket
    Properties:
      BucketName: !Join ["-", ["my-app", "prod"]]
`,
			jsonPath: []string{"Resources", "Bucket", "Properties", "BucketName"},
			want: map[string]interface{}{"Fn::Join": []interface{}{
				"-",
				[]interface{}{"my-app", "prod"},
			}},
		},
		{
			name: "scalar in sequence keeps short-form rewrite",
			yaml: `Resources:
  Bucket:
    Type: AWS::S3::Bucket
    Properties:
      Tags:
        - Key: Owner
          Value: !Ref OwnerParameter
`,
			jsonPath: []string{"Resources", "Bucket", "Properties", "Tags"},
			want: []interface{}{
				map[string]interface{}{
					"Key":   "Owner",
					"Value": map[string]interface{}{"Ref": "OwnerParameter"},
				},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var root yaml.Node
			require.NoError(t, yaml.Unmarshal([]byte(tc.yaml), &root))
			require.Equal(t, yaml.DocumentNode, root.Kind)
			require.Len(t, root.Content, 1)

			doc := &Document{}
			require.NoError(t, doc.UnmarshalYAML(ctx, root.Content[0], nil))

			raw, err := json.Marshal(doc)
			require.NoError(t, err)
			var parsed map[string]interface{}
			require.NoError(t, json.Unmarshal(raw, &parsed))

			got := walkJSONPath(t, parsed, tc.jsonPath)
			require.Equal(t, tc.want, got)
		})
	}
}

// TestDocument_UnmarshalYAML_CFNIntrinsicLineMetadata verifies that rewritten
// short-form intrinsics carry _dd_lines metadata on the wrapper map,
// matching what long-form mapping values produce.
func TestDocument_UnmarshalYAML_CFNIntrinsicLineMetadata(t *testing.T) {
	ctx := context.Background()

	src := []byte(`Resources:
  MyBucket:
    Type: AWS::S3::Bucket
    Properties:
      BucketName: !Sub my-app-${Env}
`)
	var root yaml.Node
	require.NoError(t, yaml.Unmarshal(src, &root))
	require.Equal(t, yaml.DocumentNode, root.Kind)

	doc := &Document{}
	require.NoError(t, doc.UnmarshalYAML(ctx, root.Content[0], nil))

	raw, err := json.Marshal(doc)
	require.NoError(t, err)
	var parsed map[string]interface{}
	require.NoError(t, json.Unmarshal(raw, &parsed))

	// Walk to BucketName without stripping _dd_lines
	bucketName := parsed["Resources"].(map[string]interface{})["MyBucket"].(map[string]interface{})["Properties"].(map[string]interface{})["BucketName"]
	m, ok := bucketName.(map[string]interface{})
	require.True(t, ok, "BucketName should be a map after rewrite")
	require.Contains(t, m, "Fn::Sub", "rewritten map should have Fn::Sub key")
	require.Contains(t, m, "_dd_lines", "rewritten map should carry _dd_lines")
}

// TestDocument_UnmarshalYAML_ShortFormIntrinsicNonCloudFormation verifies that
// short-form intrinsic rewriting only applies to CloudFormation templates. A
// document without CloudFormation markers (no Resources / Transform /
// AWSTemplateFormatVersion) must keep custom-tagged scalars untouched.
func TestDocument_UnmarshalYAML_ShortFormIntrinsicNonCloudFormation(t *testing.T) {
	ctx := context.Background()

	src := []byte(`apiVersion: v1
kind: ConfigMap
metadata:
  name: my-config
data:
  value: !Ref SomeKey
`)
	var root yaml.Node
	require.NoError(t, yaml.Unmarshal(src, &root))
	require.Equal(t, yaml.DocumentNode, root.Kind)

	doc := &Document{}
	require.NoError(t, doc.UnmarshalYAML(ctx, root.Content[0], nil))

	raw, err := json.Marshal(doc)
	require.NoError(t, err)
	var parsed map[string]interface{}
	require.NoError(t, json.Unmarshal(raw, &parsed))

	value := parsed["data"].(map[string]interface{})["value"]
	_, isMap := value.(map[string]interface{})
	require.False(t, isMap, "non-CloudFormation document must not rewrite !Ref into a map")
}

// TestDocument_UnmarshalYAML_ShortFormIntrinsicDetectedByTransform verifies that
// a template identified only by a Transform declaration still gets short-form
// intrinsic rewriting.
func TestDocument_UnmarshalYAML_ShortFormIntrinsicDetectedByTransform(t *testing.T) {
	ctx := context.Background()

	src := []byte(`Transform: AWS::Serverless-2016-10-31
Resources:
  Bucket:
    Type: AWS::S3::Bucket
    Properties:
      BucketName: !Ref OwnerParameter
`)
	var root yaml.Node
	require.NoError(t, yaml.Unmarshal(src, &root))
	require.Equal(t, yaml.DocumentNode, root.Kind)

	doc := &Document{}
	require.NoError(t, doc.UnmarshalYAML(ctx, root.Content[0], nil))

	raw, err := json.Marshal(doc)
	require.NoError(t, err)
	var parsed map[string]interface{}
	require.NoError(t, json.Unmarshal(raw, &parsed))

	bucketName := parsed["Resources"].(map[string]interface{})["Bucket"].(map[string]interface{})["Properties"].(map[string]interface{})["BucketName"]
	m, ok := bucketName.(map[string]interface{})
	require.True(t, ok, "CloudFormation document should rewrite !Ref into a map")
	require.Equal(t, "OwnerParameter", m["Ref"])
}

func TestReplaceForEachVars(t *testing.T) {
	tests := []struct {
		name     string
		template string
		bindings map[string]string
		want     string
	}{
		{
			name:     "value contains its own placeholder",
			template: "${A}",
			bindings: map[string]string{"A": "prefix&{A}"},
			want:     "prefix&{A}",
		},
		{
			name:     "value contains another binding's placeholder",
			template: "${A}-&{A}-${AB}-&{AB}-${UNKNOWN}",
			bindings: map[string]string{"A": "${AB}", "AB": "value"},
			want:     "${AB}-${AB}-value-value-${UNKNOWN}",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for range 100 {
				require.Equal(t, tt.want, replaceForEachVars(tt.template, tt.bindings))
			}
		})
	}
}

func TestDocument_UnmarshalYAML_CloudFormationForEachExpansion(t *testing.T) {
	ctx := context.Background()

	src := []byte(`Transform: AWS::LanguageExtensions
Parameters:
  Instances:
    Type: List<Number>
    Default: "0,1"
Resources:
  Fn::ForEach::RDSInstances:
    - Identifier
    - !Ref Instances
    - RDSInstance${Identifier}:
        Type: AWS::RDS::DBInstance
        Properties:
          DBName: !Sub app_${Identifier}
          Tags:
            - Key: logical
              Value: !Ref Identifier
`)

	var root yaml.Node
	require.NoError(t, yaml.Unmarshal(src, &root))
	require.Equal(t, yaml.DocumentNode, root.Kind)
	require.Len(t, root.Content, 1)

	doc := &Document{}
	require.NoError(t, doc.UnmarshalYAML(ctx, root.Content[0], nil))

	raw, err := json.Marshal(doc)
	require.NoError(t, err)
	var parsed map[string]interface{}
	require.NoError(t, json.Unmarshal(raw, &parsed))

	resources := parsed["Resources"].(map[string]interface{})
	require.Contains(t, resources, "RDSInstance0")
	require.Contains(t, resources, "RDSInstance1")
	require.NotContains(t, resources, "Fn::ForEach::RDSInstances")

	rds0 := resources["RDSInstance0"].(map[string]interface{})
	props0 := rds0["Properties"].(map[string]interface{})
	require.Equal(t, map[string]interface{}{"Fn::Sub": "app_0"}, stripDDLines(props0["DBName"]))
	tags0 := props0["Tags"].([]interface{})
	require.Equal(t, map[string]interface{}{
		"Key":   "logical",
		"Value": "0",
	}, stripDDLines(tags0[0]))

	rds1 := resources["RDSInstance1"].(map[string]interface{})
	props1 := rds1["Properties"].(map[string]interface{})
	require.Equal(t, map[string]interface{}{"Fn::Sub": "app_1"}, stripDDLines(props1["DBName"]))
	tags1 := props1["Tags"].([]interface{})
	require.Equal(t, map[string]interface{}{
		"Key":   "logical",
		"Value": "1",
	}, stripDDLines(tags1[0]))
}

func TestDocument_UnmarshalYAML_CloudFormationForEachNoTransform(t *testing.T) {
	ctx := context.Background()

	// Without Transform: AWS::LanguageExtensions, Fn::ForEach keys must not be expanded.
	src := []byte(`Resources:
  Fn::ForEach::RDSInstances:
    - Identifier
    - ["0"]
    - RDSInstance${Identifier}:
        Type: AWS::RDS::DBInstance
`)

	var root yaml.Node
	require.NoError(t, yaml.Unmarshal(src, &root))
	require.Len(t, root.Content, 1)

	doc := &Document{}
	require.NoError(t, doc.UnmarshalYAML(ctx, root.Content[0], nil))

	raw, err := json.Marshal(doc)
	require.NoError(t, err)
	var parsed map[string]interface{}
	require.NoError(t, json.Unmarshal(raw, &parsed))

	resources := parsed["Resources"].(map[string]interface{})
	require.Contains(t, resources, "Fn::ForEach::RDSInstances")
	require.NotContains(t, resources, "RDSInstance0")
}

func TestDocument_UnmarshalYAML_CloudFormationForEachLineMetadata(t *testing.T) {
	const header = `Transform: AWS::LanguageExtensions
Parameters:
  Names:
    Type: CommaDelimitedList
    Default: Blue,Green
Resources:
  Fn::ForEach::Buckets:
    - Name
`
	const template = `    - Bucket${Name}:
        Type: AWS::S3::Bucket
        Properties:
          BucketName: !Sub logs-${Name}
`

	for _, tc := range []struct {
		name         string
		collection   string
		templateLine int
	}{
		{"flow-style literal", "    - [Blue, Green]\n", 10},
		{"block-style literal", "    -\n      - Blue\n      - Green\n", 12},
		{"parameter reference", "    - !Ref Names\n", 10},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var root yaml.Node
			require.NoError(t, yaml.Unmarshal([]byte(header+tc.collection+template), &root))
			require.Len(t, root.Content, 1)

			var doc Document
			require.NoError(t, doc.UnmarshalYAML(context.Background(), root.Content[0], nil))
			resources := doc["Resources"].(map[string]interface{})
			require.Len(t, resources, 3, "two buckets and line metadata")
			require.NotContains(t, resources, "Fn::ForEach::Buckets")
			resourceLines := resources["_dd_lines"].(map[string]*LineObject)
			require.NotContains(t, resourceLines, "_dd_Fn::ForEach::Buckets")
			for _, name := range []string{"Blue", "Green"} {
				id := "Bucket" + name
				require.Contains(t, resources, id)
				bucket := resources[id].(map[string]interface{})
				require.Equal(t, "AWS::S3::Bucket", bucket["Type"])
				props := bucket["Properties"].(map[string]interface{})
				require.Equal(t, map[string]interface{}{"Fn::Sub": "logs-" + name}, stripDDLines(props["BucketName"]))
				lines := resourceLines["_dd_"+id]
				require.NotNil(t, lines)
				require.Equal(t, 7, lines.Line, "loop key line")
				require.Len(t, lines.Arr, 3, "loop argument metadata")
				templateLines := lines.Arr[2]["_dd_Bucket${Name}"]
				require.NotNil(t, templateLines)
				require.Equal(t, tc.templateLine, templateLines.Line)
			}
		})
	}
}

func TestCloudFormationResourceLoopLine(t *testing.T) {
	const source = `Transform: AWS::LanguageExtensions
Resources:
  Fn::ForEach::Buckets:
    - Colour
    - [Blue]
    - Bucket${Colour}:
        Type: AWS::S3::Bucket
  WrittenBucket:
    Type: AWS::S3::Bucket
  Sequence: [One, Two, Three]
`
	var root yaml.Node
	require.NoError(t, yaml.Unmarshal([]byte(source), &root))
	var doc Document
	require.NoError(t, doc.UnmarshalYAML(context.Background(), root.Content[0], nil))

	line, ok := CloudFormationResourceLoopLine(doc, "BucketBlue")
	require.True(t, ok)
	require.Equal(t, 3, line)
	for _, id := range []string{"WrittenBucket", "Sequence", "MissingBucket"} {
		_, ok := CloudFormationResourceLoopLine(doc, id)
		require.False(t, ok, "resource %s", id)
	}
}

func TestDocument_UnmarshalYAML_CloudFormationForEachDuplicateID(t *testing.T) {
	ctx := context.Background()

	// Duplicate collection items ("0,0") must not silently overwrite an already-expanded resource.
	src := []byte(`Transform: AWS::LanguageExtensions
Parameters:
  Instances:
    Type: CommaDelimitedList
    Default: "0,0"
Resources:
  Fn::ForEach::RDSInstances:
    - Identifier
    - !Ref Instances
    - RDSInstance${Identifier}:
        Type: AWS::RDS::DBInstance
        Properties:
          DBName: instance-${Identifier}
`)

	var root yaml.Node
	require.NoError(t, yaml.Unmarshal(src, &root))
	require.Len(t, root.Content, 1)

	doc := &Document{}
	require.NoError(t, doc.UnmarshalYAML(ctx, root.Content[0], nil))

	raw, err := json.Marshal(doc)
	require.NoError(t, err)
	var parsed map[string]interface{}
	require.NoError(t, json.Unmarshal(raw, &parsed))

	resources := parsed["Resources"].(map[string]interface{})
	require.Contains(t, resources, "RDSInstance0")
	// Only one entry for the duplicate ID — no data loss from overwrite.
	count := 0
	for k := range resources {
		if k == "RDSInstance0" {
			count++
		}
	}
	require.Equal(t, 1, count)
}

func TestDocument_UnmarshalYAML_CloudFormationForEachAmpersandPlaceholder(t *testing.T) {
	ctx := context.Background()

	src := []byte(`Transform: AWS::LanguageExtensions
Parameters:
  Envs:
    Type: CommaDelimitedList
    Default: "prod,staging"
Resources:
  Fn::ForEach::Queues:
    - Env
    - !Ref Envs
    - Queue&{Env}:
        Type: AWS::SQS::Queue
        Properties:
          QueueName: queue-&{Env}
`)

	var root yaml.Node
	require.NoError(t, yaml.Unmarshal(src, &root))
	require.Len(t, root.Content, 1)

	doc := &Document{}
	require.NoError(t, doc.UnmarshalYAML(ctx, root.Content[0], nil))

	raw, err := json.Marshal(doc)
	require.NoError(t, err)
	var parsed map[string]interface{}
	require.NoError(t, json.Unmarshal(raw, &parsed))

	resources := parsed["Resources"].(map[string]interface{})
	require.Contains(t, resources, "Queueprod")
	require.Contains(t, resources, "Queuestaging")
	require.NotContains(t, resources, "Fn::ForEach::Queues")

	prodProps := resources["Queueprod"].(map[string]interface{})["Properties"].(map[string]interface{})
	require.Equal(t, "queue-prod", stripDDLines(prodProps["QueueName"]))

	stagingProps := resources["Queuestaging"].(map[string]interface{})["Properties"].(map[string]interface{})
	require.Equal(t, "queue-staging", stripDDLines(stagingProps["QueueName"]))
}

func TestDocument_UnmarshalYAML_CloudFormationForEachNestedLoops(t *testing.T) {
	ctx := context.Background()

	src := []byte(`Transform: AWS::LanguageExtensions
Parameters:
  Regions:
    Type: CommaDelimitedList
    Default: "us,eu"
  Tiers:
    Type: CommaDelimitedList
    Default: "web,api"
Resources:
  Fn::ForEach::Regions:
    - Region
    - !Ref Regions
    - Fn::ForEach::Tiers:
        - Tier
        - !Ref Tiers
        - Bucket${Region}${Tier}:
            Type: AWS::S3::Bucket
            Properties:
              BucketName: bucket-${Region}-${Tier}
`)

	var root yaml.Node
	require.NoError(t, yaml.Unmarshal(src, &root))
	require.Len(t, root.Content, 1)

	doc := &Document{}
	require.NoError(t, doc.UnmarshalYAML(ctx, root.Content[0], nil))

	raw, err := json.Marshal(doc)
	require.NoError(t, err)
	var parsed map[string]interface{}
	require.NoError(t, json.Unmarshal(raw, &parsed))

	resources := parsed["Resources"].(map[string]interface{})

	for _, region := range []string{"us", "eu"} {
		for _, tier := range []string{"web", "api"} {
			key := "Bucket" + region + tier
			require.Contains(t, resources, key)
			props := resources[key].(map[string]interface{})["Properties"].(map[string]interface{})
			require.Equal(t, "bucket-"+region+"-"+tier, stripDDLines(props["BucketName"]))
		}
	}

	for k := range resources {
		require.False(t, strings.HasPrefix(k, "Fn::ForEach::"), "unexpected ForEach key: %s", k)
	}
}

func TestDocument_UnmarshalYAML_CloudFormationForEachUnresolvedNestedCollection(t *testing.T) {
	const source = `Transform: AWS::LanguageExtensions
Parameters:
  BlueNames:
    Type: CommaDelimitedList
  GreenNames:
    Type: CommaDelimitedList
    Default: Web
  RedNames:
    Type: CommaDelimitedList
Resources:
  Fn::ForEach::Colours:
    - Colour
    - [%s]
    - Fn::ForEach::Names:
        - Name
        - !Ref ${Colour}Names
        - ${Colour}${Name}Bucket:
            Type: AWS::S3::Bucket
`
	for _, colours := range []string{"Blue, Green, Red", "Green, Blue, Red"} {
		t.Run(colours, func(t *testing.T) {
			var root yaml.Node
			require.NoError(t, yaml.Unmarshal([]byte(fmt.Sprintf(source, colours)), &root))
			var doc Document
			require.NoError(t, doc.UnmarshalYAML(context.Background(), root.Content[0], nil))
			resources := doc["Resources"].(map[string]interface{})
			require.Contains(t, resources, "GreenWebBucket")
			require.Len(t, resources, 3, "one bucket, the unresolved directive and line metadata")
			unresolved := resources["Fn::ForEach::Names"].([]interface{})
			require.Equal(t, map[string]interface{}{"Ref": "BlueNames"}, stripDDLines(unresolved[1]))
			lines := resources["_dd_lines"].(map[string]*LineObject)
			require.Same(t, lines["_dd_Fn::ForEach::Names"], lines["_dd_GreenWebBucket"])
			require.Equal(t, 11, lines["_dd_GreenWebBucket"].Line)
		})
	}
}

func walkJSONPath(t *testing.T, root interface{}, path []string) interface{} {
	t.Helper()
	cur := root
	for _, key := range path {
		m, ok := cur.(map[string]interface{})
		require.Truef(t, ok, "expected map at path segment %q, got %T", key, cur)
		next, exists := m[key]
		require.Truef(t, exists, "missing key %q at path; available keys: %v", key, keysOf(m))
		cur = next
	}
	return stripDDLines(cur)
}

func keysOf(m map[string]interface{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func stripDDLines(v interface{}) interface{} {
	switch t := v.(type) {
	case map[string]interface{}:
		out := make(map[string]interface{}, len(t))
		for k, val := range t {
			if k == "_dd_lines" {
				continue
			}
			out[k] = stripDDLines(val)
		}
		return out
	case []interface{}:
		out := make([]interface{}, len(t))
		for i, val := range t {
			out[i] = stripDDLines(val)
		}
		return out
	default:
		return v
	}
}

// TestDocument_UnmarshalYAML_FromBytes verifies that parsing real YAML bytes (hex, octal, etc.)
// produces the correct numeric values via the full node pipeline (decoder sets Tag/Value, then we resolve).
func TestDocument_UnmarshalYAML_FromBytes(t *testing.T) {
	ctx := context.Background()

	yamlBytes := []byte(`
port: 0x1A
mode: 0o755
mask: 0b1111
replicas: 1_000_000
ratio: 2.5
enabled: true
`)

	var root yaml.Node
	err := yaml.Unmarshal(yamlBytes, &root)
	require.NoError(t, err)
	require.Equal(t, yaml.DocumentNode, root.Kind)
	require.Len(t, root.Content, 1)

	doc := &Document{}
	err = doc.UnmarshalYAML(ctx, root.Content[0], nil)
	require.NoError(t, err)

	// Scalar decoding (normalizeScalar) produces float64 numbers in Document
	d := *doc
	require.Equal(t, float64(26), d["port"], "hex 0x1A = 26")
	require.Equal(t, float64(493), d["mode"], "octal 0o755 = 493")
	require.Equal(t, float64(15), d["mask"], "binary 0b1111 = 15")
	require.Equal(t, float64(1000000), d["replicas"], "underscored 1_000_000 = 1000000")
	require.Equal(t, 2.5, d["ratio"], "float 2.5")
	require.Equal(t, true, d["enabled"], "bool true")
}

func TestGetIgnoreLines_usesOriginalCoordinates(t *testing.T) {
	original := `include:
  - included.yaml
services:
  foo:
    image: alpine
    # dd-iac-scan ignore-line
    ports:
      - "1111:1111"
`
	got := GetIgnoreLines(&FileMetadata{
		FilePath:     "docker-compose.yaml",
		OriginalData: original,
		LinesIgnore:  []int{12, 13},
	})
	require.Equal(t, []int{6, 7}, got)
}

func TestGetIgnoreLines_leavesNonYAMLUnchanged(t *testing.T) {
	got := GetIgnoreLines(&FileMetadata{
		FilePath:     "main.tf",
		OriginalData: `// dd-iac-scan ignore-line`,
		LinesIgnore:  []int{4, 5},
	})
	require.Equal(t, []int{4, 5}, got)
}

func TestGetIgnoreLines_scalarReferenceWithIgnoreBlock(t *testing.T) {
	original := `# dd-iac-scan ignore-block
./included.yaml
`
	got := GetIgnoreLines(&FileMetadata{
		FilePath:     "ref.yaml",
		OriginalData: original,
		LinesIgnore:  []int{99},
	})
	require.ElementsMatch(t, []int{1, 2}, got)
}

func TestGetIgnoreLines_anchorCycle(t *testing.T) {
	original := `cycle: &cycle
  self: *cycle
include:
  - included.yaml
services:
  foo:
    # dd-iac-scan ignore-line
    ports:
      - "1111:1111"
`
	got := GetIgnoreLines(&FileMetadata{
		FilePath:     "docker-compose.yaml",
		OriginalData: original,
		LinesIgnore:  []int{99},
	})
	require.Equal(t, []int{7, 8}, got)
}

func TestClearYAMLScalarInterner(t *testing.T) {
	t.Cleanup(ClearYAMLScalarInterner)
	ClearYAMLScalarInterner()

	internYAMLScalar("apiVersion")
	yamlScalarInternerMu.RLock()
	require.Equal(t, 1, len(yamlScalarInterner))
	yamlScalarInternerMu.RUnlock()

	ClearYAMLScalarInterner()
	yamlScalarInternerMu.RLock()
	require.Empty(t, yamlScalarInterner)
	yamlScalarInternerMu.RUnlock()

	got := internYAMLScalar("apiVersion")
	require.Equal(t, "apiVersion", got)
}

// UnmarshalSharedYAML builds the same document as UnmarshalYAML, aliases and
// merge keys included: each alias still gets its own copy of its target.
func TestDocument_UnmarshalSharedYAML_MatchesUnmarshalYAML(t *testing.T) {
	ctx := context.Background()
	for _, content := range []string{
		"base: &base\n  image: nginx\n  ports:\n    - 80\nweb:\n  <<: *base\n  name: web\nother: *base\n",
		"list:\n  - &item {a: 1}\n  - *item\n  - [1, [2, 3]]\nname: &n x\nalias: *n\n",
		"AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  Bucket:\n    Type: AWS::S3::Bucket\n" +
			"    Properties:\n      BucketName: !Sub '${AWS::StackName}-b'\n      Tags: !If [c, [a], [b]]\n",
		"- hosts: all\n  tasks:\n    - name: t\n      debug:\n        msg: x\n",
	} {
		var root yaml.Node
		require.NoError(t, yaml.Unmarshal([]byte(content), &root))
		want, got := Document{}, Document{}
		require.NoError(t, want.UnmarshalYAML(ctx, root.Content[0], nil))
		require.NoError(t, got.UnmarshalSharedYAML(ctx, root.Content[0]))
		wantJSON, err := json.Marshal(want)
		require.NoError(t, err)
		gotJSON, err := json.Marshal(got)
		require.NoError(t, err)
		require.JSONEq(t, string(wantJSON), string(gotJSON), content)
	}
}

// A node reached through several parents, as the file resolver shares the
// content of a file between its references, is converted once.
func TestDocument_UnmarshalSharedYAML_SharesNodeReachedTwice(t *testing.T) {
	scalar := func(v string, line int) *yaml.Node { return &yaml.Node{Kind: yaml.ScalarNode, Value: v, Line: line} }
	inner := &yaml.Node{Kind: yaml.MappingNode, Content: []*yaml.Node{scalar("image", 0), scalar("nginx", 0)}}
	// Each reference gets its own copy of the referenced root, sharing its content.
	shared := []*yaml.Node{scalar("container", 0), inner}
	root := &yaml.Node{Kind: yaml.MappingNode, Content: []*yaml.Node{
		scalar("a", 1), {Kind: yaml.MappingNode, Content: shared},
		scalar("b", 2), {Kind: yaml.MappingNode, Content: shared},
	}}

	doc := Document{}
	require.NoError(t, doc.UnmarshalSharedYAML(context.Background(), root))

	a := doc["a"].(map[string]interface{})
	b := doc["b"].(map[string]interface{})
	require.Equal(t, 1, a["_dd_lines"].(map[string]*LineObject)["_dd__default"].Line)
	require.Equal(t, 2, b["_dd_lines"].(map[string]*LineObject)["_dd__default"].Line)
	require.Equal(t, "nginx", a["container"].(map[string]interface{})["image"])
	require.Equal(t, reflect.ValueOf(a["container"]).Pointer(), reflect.ValueOf(b["container"]).Pointer())
}

// yaml.v3 is the independent value oracle; both conversion paths must retain
// ordinary aliases and YAML merge precedence without changing scalar types.
func TestDocument_YAMLAliasValues(t *testing.T) {
	for _, source := range []string{
		"base: &base {enabled: false, name: example}\ncopy: *base\n",
		"base: &base [one, two]\ncopy: *base\n",
		"text: &s text\nnumber: &n 42\nboolean: &b false\nnil_value: &z null\n" +
			"copy: {s: *s, n: *n, b: *b, z: *z}\nitems: [*s, *n, *b, *z]\n",
		"base: &base {enabled: false}\nitems: [*base, *base]\n",
		"base: &base {}\nlist: &list []\ncopy: *base\nsequence: *list\n",
		"base: &base {enabled: false, name: inherited}\ncopy: {enabled: true, <<: *base}\n",
		"base: &base {enabled: true, name: inherited}\ncopy: {<<: *base, enabled: false}\n",
		"a: &a {enabled: false, one: 1}\nb: &b {enabled: true, two: 2}\ncopy: {<<: [*a, *b]}\n",
		"base: &base {enabled: false}\ncopy: {'<<': *base}\n",
		"copy: {!!merge other: {enabled: false}}\n",
		"copy: {<<: {enabled: false}, name: explicit}\n",
		"base: &base {enabled: true}\ncopy: {<<: [{enabled: false}, *base]}\n",
		"base: &base {enabled: true}\ncopy: {<<: [*base, {enabled: false}]}\n",
		"base: &base {enabled: false}\ncopy: {<<: {<<: *base, nested: {enabled: true}}}\n",
		"base: &base {<<: {nested: {enabled: false}}}\ncopy: *base\n",
		"key: &key run\ncopy: {*key : echo unsafe}\n",
		"key: &key '<<'\ncopy: {*key : {enabled: false}}\n",
	} {
		t.Run(source, func(t *testing.T) {
			var root yaml.Node
			require.NoError(t, yaml.Unmarshal([]byte(source), &root))
			var want map[string]interface{}
			require.NoError(t, root.Content[0].Decode(&want))
			wantJSON, err := json.Marshal(want)
			require.NoError(t, err)
			for _, shared := range []bool{false, true} {
				for _, lazy := range []bool{false, true} {
					ctx := context.Background()
					if lazy {
						ctx = WithLazyLineInfo(ctx)
					}
					doc := Document{}
					if shared {
						require.NoError(t, doc.UnmarshalSharedYAML(ctx, root.Content[0]))
					} else {
						require.NoError(t, doc.UnmarshalYAML(ctx, root.Content[0], nil))
					}
					got, err := json.Marshal(stripDDLines(map[string]interface{}(doc)))
					require.NoError(t, err)
					require.JSONEq(t, string(wantJSON), string(got), "shared=%v lazy=%v", shared, lazy)
				}
			}
		})
	}
}

func decodeYAMLDoc(t testing.TB, ctx context.Context, source string, shared bool) Document {
	t.Helper()
	var root yaml.Node
	require.NoError(t, yaml.Unmarshal([]byte(source), &root))
	var doc Document
	if shared {
		require.NoError(t, doc.UnmarshalSharedYAML(ctx, root.Content[0]))
	} else {
		require.NoError(t, doc.UnmarshalYAML(ctx, root.Content[0], nil))
	}
	return doc
}

func TestDocument_YAMLAliasCycles(t *testing.T) {
	for _, tc := range []struct{ source, want string }{
		{"value: &self {next: *self}\n", `{"value":{"next":null}}`},
		{"value: &self [*self]\n", `{"value":[null]}`},
		{"value: &self {<<: *self, enabled: false}\n", `{"value":{"enabled":false}}`},
	} {
		for _, shared := range []bool{false, true} {
			doc := decodeYAMLDoc(t, context.Background(), tc.source, shared)
			b, err := json.Marshal(stripDDLines(map[string]interface{}(doc)))
			require.NoError(t, err)
			require.JSONEq(t, tc.want, string(b))
			if strings.Contains(tc.source, "[*self]") {
				markers := doc["_dd_lines"].(map[string]*LineObject)["_dd_value"].Arr
				require.Len(t, markers, 1)
				require.Empty(t, markers[0]["_dd__default"].Arr, "a null cut must have no nested array markers")
			}
		}
	}
}

func TestDocument_YAMLAliasSourceAndIsolation(t *testing.T) {
	const source = "job: &job\n  steps: &steps\n    - &step\n      run: echo unsafe\n" +
		"copy: *job\nlist: *steps\nitems: [*step]\nbase: &base {enabled: false}\nmerged: {<<: *base}\n"
	var root yaml.Node
	require.NoError(t, yaml.Unmarshal([]byte(source), &root))
	before, err := yaml.Marshal(&root)
	require.NoError(t, err)
	for _, shared := range []bool{false, true} {
		doc := Document{}
		if shared {
			require.NoError(t, doc.UnmarshalSharedYAML(context.Background(), root.Content[0]))
		} else {
			require.NoError(t, doc.UnmarshalYAML(context.Background(), root.Content[0], nil))
		}
		copyJob := doc["copy"].(map[string]interface{})
		lines := copyJob["_dd_lines"].(map[string]*LineObject)
		require.Equal(t, 5, lines["_dd__default"].Line, "alias key uses its written location")
		require.Equal(t, 5, lines["_dd_steps"].Line, "inherited field belongs to this alias use")
		rootLines := doc["_dd_lines"].(map[string]*LineObject)
		for _, key := range []string{"_dd_list", "_dd_items"} {
			want := 6
			if key == "_dd_items" {
				want = 7
			}
			require.Equal(t, want, rootLines[key].Arr[0]["_dd_run"].Line)
		}
		merged := doc["merged"].(map[string]interface{})["_dd_lines"].(map[string]*LineObject)
		require.Equal(t, 9, merged["_dd_enabled"].Line)
		copyJob["steps"].([]interface{})[0].(map[string]interface{})["run"] = "echo safe"
		original := doc["job"].(map[string]interface{})["steps"].([]interface{})[0].(map[string]interface{})
		require.Equal(t, "echo unsafe", original["run"], "enriching one alias must not mutate its siblings")
		after, err := yaml.Marshal(&root)
		require.NoError(t, err)
		require.Equal(t, string(before), string(after), "the borrowed source graph is immutable")
	}
}

func TestDocument_YAMLAliasInlineContract(t *testing.T) {
	for _, tc := range []struct{ prefix, value, alias, inline string }{
		{"", "[one, [two, three]]", "copy: *value", "copy: [one, [two, three]]"},
		{"", "{nested: [one, two]}", "items: [*value]", "items: [{nested: [one, two]}]"},
		{"Resources: {}\n", "!Sub '${Name}'", "copy: *value", "copy: !Sub '${Name}'"},
		{"Resources: {}\n", "!Join [':', [one, two]]", "copy: *value", "copy: !Join [':', [one, two]]"},
		{"Resources: {}\n", "one", "copy: !Join [':', [*value, two]]", "copy: !Join [':', [one, two]]"},
	} {
		for _, shared := range []bool{false, true} {
			var documents []interface{}
			for _, field := range []string{tc.alias, tc.inline} {
				source := tc.prefix + "value: &value " + tc.value + "\n" + field + "\n"
				var root yaml.Node
				require.NoError(t, yaml.Unmarshal([]byte(source), &root))
				doc := Document{}
				if shared {
					require.NoError(t, doc.UnmarshalSharedYAML(context.Background(), root.Content[0]))
				} else {
					require.NoError(t, doc.UnmarshalYAML(context.Background(), root.Content[0], nil))
				}
				documents = append(documents, stripDDLines(map[string]interface{}(doc)))
			}
			require.Equal(t, documents[0], documents[1], "alias must match existing inline contract: %s", tc.value)
		}
	}
}

func TestDocument_YAMLMergeSequenceLocations(t *testing.T) {
	for _, tc := range []struct {
		item               string
		mergeLine, ownLine int
	}{
		{"  - <<: [*a, *b]\n    own: three\n", 4, 5},
		{"  - own: three\n    <<: [*a, *b]\n", 5, 4},
	} {
		source := "a: &a {first: one}\nb: &b {second: two}\nitems:\n" + tc.item
		doc := decodeYAMLDoc(t, context.Background(), source, false)
		item := doc["items"].([]interface{})[0].(map[string]interface{})
		require.NotContains(t, item, "_dd_lines", "list items use parent array markers")
		lines := doc["_dd_lines"].(map[string]*LineObject)["_dd_items"].Arr[0]
		require.Equal(t, 4, lines["_dd__default"].Line, "the item starts at its first written key")
		for name, line := range map[string]int{"first": tc.mergeLine, "second": tc.mergeLine, "own": tc.ownLine} {
			require.Contains(t, lines, "_dd_"+name)
			require.Equal(t, line, lines["_dd_"+name].Line)
		}
	}
}

// A layered merge graph still has one effective field at every level. This
// case must succeed, rather than being hidden behind an expansion budget.
func repeatedYAMLMergeSource(depth int, cycle bool) string {
	var source strings.Builder
	if cycle {
		source.WriteString("v0: &v0 {<<: *v0, enabled: false}\n")
	} else {
		source.WriteString("v0: &v0 {enabled: false}\n")
	}
	for i := 1; i <= depth; i++ {
		fmt.Fprintf(&source, "v%d: &v%d {<<: [", i, i)
		for j := 0; j < 10; j++ {
			if j > 0 {
				source.WriteByte(',')
			}
			fmt.Fprintf(&source, "*v%d", i-1)
		}
		source.WriteString("]}\n")
	}
	return source.String()
}

func TestDocument_YAMLRepeatedMerges(t *testing.T) {
	for _, cycle := range []bool{false, true} {
		for _, shared := range []bool{false, true} {
			doc := decodeYAMLDoc(t, context.Background(), repeatedYAMLMergeSource(100, cycle), shared)
			for i := 0; i <= 100; i++ {
				require.Equal(t, false, doc[fmt.Sprintf("v%d", i)].(map[string]interface{})["enabled"])
			}
		}
	}
}

func BenchmarkDocumentYAMLMerges(b *testing.B) {
	for _, depth := range []int{10, 100, 500} {
		b.Run(fmt.Sprint(depth), func(b *testing.B) {
			var root yaml.Node
			require.NoError(b, yaml.Unmarshal([]byte(repeatedYAMLMergeSource(depth, false)), &root))
			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				var doc Document
				require.NoError(b, doc.UnmarshalYAML(context.Background(), root.Content[0], nil))
			}
		})
	}
}

func TestDocument_YAMLExcessiveSequenceAliases(t *testing.T) {
	source := "v0: &v0 [one,two,three,four,five,six,seven,eight,nine,ten]\n"
	for i := 1; i <= 8; i++ {
		source += fmt.Sprintf("v%d: &v%d [%s]\n", i, i, strings.TrimSuffix(strings.Repeat(fmt.Sprintf("*v%d,", i-1), 10), ","))
	}
	var root yaml.Node
	require.NoError(t, yaml.Unmarshal([]byte(source), &root))
	for _, shared := range []bool{false, true} {
		for _, lazy := range []bool{false, true} {
			ctx := context.Background()
			if lazy {
				ctx = WithLazyLineInfo(ctx)
			}
			metadata := &YAMLParseMetadata{}
			ctx = WithYAMLParseMetadata(ctx, metadata)
			doc := Document{}
			var err error
			if shared {
				err = doc.UnmarshalSharedYAML(ctx, root.Content[0])
			} else {
				err = doc.UnmarshalYAML(ctx, root.Content[0], nil)
			}
			require.NoError(t, err)
			require.NotEmpty(t, metadata.Diagnostics)
			require.NotEmpty(t, doc)
			require.Equal(t, "one", doc["v0"].([]interface{})[0])
		}
	}
}

func BenchmarkDocumentYAMLPlain(b *testing.B) {
	var source strings.Builder
	source.WriteString("Resources:\n")
	for i := 0; i < 3000; i++ {
		fmt.Fprintf(&source, "  Bucket%d:\n    Type: AWS::S3::Bucket\n    Properties:\n      BucketName: bucket%d\n      VersioningConfiguration: {Status: Enabled}\n", i, i)
	}
	var root yaml.Node
	if err := yaml.Unmarshal([]byte(source.String()), &root); err != nil {
		b.Fatal(err)
	}
	for _, lazy := range []bool{false, true} {
		b.Run(fmt.Sprintf("lazy=%v", lazy), func(b *testing.B) {
			ctx := context.Background()
			if lazy {
				ctx = WithLazyLineInfo(ctx)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				var doc Document
				if err := doc.UnmarshalYAML(ctx, root.Content[0], nil); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func TestDocument_YAMLMergeOwnership(t *testing.T) {
	const source = "base: &base {nested: {enabled: false}}\nfirst: {<<: *base}\nsecond: {<<: *base}\n"
	for _, shared := range []bool{false, true} {
		doc := decodeYAMLDoc(t, context.Background(), source, shared)
		nested := func(name string) map[string]interface{} {
			return doc[name].(map[string]interface{})["nested"].(map[string]interface{})
		}
		for name, line := range map[string]int{"base": 1, "first": 2, "second": 3} {
			require.Equal(t, line, nested(name)["_dd_lines"].(map[string]*LineObject)["_dd_enabled"].Line)
		}
		nested("first")["enabled"] = true
		require.Equal(t, false, nested("base")["enabled"])
		require.Equal(t, false, nested("second")["enabled"])
	}
}

// File resolution shares ordinary nodes; real aliases create separate uses.
// Exercise both edge kinds together rather than testing their APIs in isolation.
func sharedYAMLReferenceGraph(t testing.TB, depth int, aliases string) *yaml.Node {
	t.Helper()
	decode := func(source string) *yaml.Node {
		var n yaml.Node
		require.NoError(t, yaml.Unmarshal([]byte(source), &n))
		return n.Content[0]
	}
	leaf := decode("enabled: false\n")
	if aliases == "leaf" {
		leaf = decode("enabled: &flag false\ncopy: *flag\n")
	}
	if aliases == "mixed" {
		leaf = decode("base: &base {enabled: false}\n<<: [*base, {copy: false}]\n")
	}
	graph := leaf
	for i := 0; i < depth; i++ {
		parent := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		child := graph
		if aliases == "field-sequence" || aliases == "sequence-target" || aliases == "intrinsic-sequence" {
			child = &yaml.Node{Kind: yaml.SequenceNode, Content: []*yaml.Node{{Kind: yaml.AliasNode, Alias: graph}}}
			if aliases == "intrinsic-sequence" {
				child.Tag = "!Join"
			}
		}
		for j := 0; j < 10; j++ {
			parent.Content = append(parent.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: fmt.Sprint(j)}, child)
		}
		if aliases == "mixed" {
			parent = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Content: []*yaml.Node{{Kind: yaml.ScalarNode, Tag: "!!merge", Value: "<<"}, parent}}
		}
		graph = parent
	}
	root := decode("kind: example\n")
	if aliases == "intrinsic-sequence" {
		root = decode("Resources: {}\n")
	}
	if aliases == "unrelated" {
		root = decode("value: &v text\nalias: *v\n")
	}
	root.Content = append(root.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "refs"}, graph)
	if aliases == "merge-target" {
		root.Content = append(root.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!merge", Value: "<<", Line: 2}, &yaml.Node{Kind: yaml.AliasNode, Alias: graph, Line: 2})
	}
	if aliases == "target" || aliases == "sequence-target" {
		root.Content = append(root.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "alias"}, &yaml.Node{Kind: yaml.AliasNode, Alias: graph})
	}
	return root
}

func TestDocument_YAMLSharedReferenceAliases(t *testing.T) {
	for _, aliases := range []string{"none", "unrelated", "leaf", "target", "mixed", "merge-target", "field-sequence", "sequence-target", "intrinsic-sequence"} {
		for _, lazy := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/lazy=%v", aliases, lazy), func(t *testing.T) {
				root := sharedYAMLReferenceGraph(t, 4, aliases)
				ctx := context.Background()
				if lazy {
					ctx = WithLazyLineInfo(ctx)
				}
				var doc Document
				require.NoError(t, doc.UnmarshalSharedYAML(ctx, root))
				value := doc["refs"].(map[string]interface{})
				if aliases == "merge-target" {
					require.Equal(t, reflect.ValueOf(doc["0"]).Pointer(), reflect.ValueOf(doc["1"]).Pointer(), "references within one merge alias stay shared")
					require.NotEqual(t, reflect.ValueOf(value["0"]).Pointer(), reflect.ValueOf(doc["0"]).Pointer(), "an alias does not share mutable values with its definition")
				}
				if aliases == "target" || aliases == "sequence-target" {
					require.NotEqual(t, reflect.ValueOf(value).Pointer(), reflect.ValueOf(doc["alias"]).Pointer())
				}
				for i := 0; i < 4; i++ {
					require.Equal(t, reflect.ValueOf(value["0"]).Pointer(), reflect.ValueOf(value["1"]).Pointer(), "ordinary reference edges stay shared")
					child := value["0"]
					if aliases == "intrinsic-sequence" {
						child = child.(map[string]interface{})["Fn::Join"]
					}
					if aliases == "field-sequence" || aliases == "sequence-target" || aliases == "intrinsic-sequence" {
						child = child.([]interface{})[0]
					}
					value = child.(map[string]interface{})
				}
				require.Equal(t, false, value["enabled"])
				if aliases == "leaf" {
					require.Equal(t, false, value["copy"])
				}
			})
		}
	}
}

func TestDocument_YAMLSharedReferenceAllocationGrowth(t *testing.T) {
	for _, aliases := range []string{"none", "unrelated", "leaf", "target", "mixed", "merge-target", "field-sequence", "sequence-target", "intrinsic-sequence"} {
		t.Run(aliases, func(t *testing.T) {
			counts := make([]float64, 0, 2)
			for _, depth := range []int{2, 4} {
				root := sharedYAMLReferenceGraph(t, depth, aliases)
				var err error
				count := testing.AllocsPerRun(1, func() { var doc Document; err = doc.UnmarshalSharedYAML(context.Background(), root) })
				require.NoError(t, err)
				counts = append(counts, count)
			}
			require.Less(t, counts[1], 4*counts[0], "doubling a shared graph must not expand its reference paths")
		})
	}
}

func BenchmarkDocumentYAMLSharedReferences(b *testing.B) {
	for _, mode := range []string{"unrelated", "field-sequence", "sequence-target", "intrinsic-sequence"} {
		for _, depth := range []int{3, 5, 8, 20} {
			b.Run(fmt.Sprintf("%s/%d", mode, depth), func(b *testing.B) {
				root := sharedYAMLReferenceGraph(b, depth, mode)
				b.ReportAllocs()
				b.ResetTimer()
				for b.Loop() {
					var doc Document
					require.NoError(b, doc.UnmarshalSharedYAML(context.Background(), root))
				}
			})
		}
	}
}

func TestDocument_YAMLAliasesBelowSharedTargets(t *testing.T) {
	// Each layer reaches the prior node through both an ordinary shared edge
	// and two real alias uses. Pruning shared edges must not hide those aliases.
	scalar := func(s string) *yaml.Node { return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: s} }
	graph := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Content: []*yaml.Node{scalar("value"), scalar("leaf")}}
	for i := 0; i < 14; i++ {
		alias := &yaml.Node{Kind: yaml.AliasNode, Alias: graph}
		graph = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Content: []*yaml.Node{scalar("shared"), graph, scalar("first"), alias, scalar("second"), alias}}
	}
	for _, lazy := range []bool{false, true} {
		ctx := context.Background()
		if lazy {
			ctx = WithLazyLineInfo(ctx)
		}
		metadata := &YAMLParseMetadata{}
		ctx = WithYAMLParseMetadata(ctx, metadata)
		var doc Document
		require.NoError(t, doc.UnmarshalSharedYAML(ctx, graph))
		require.NotEmpty(t, metadata.Diagnostics)
		require.NotEmpty(t, doc)
	}
}

func TestDocument_YAMLAliasMergeAmplification(t *testing.T) {
	var source strings.Builder
	source.WriteString("v0: &v0 {enabled: false}\n")
	for i := 1; i <= 4; i++ {
		fmt.Fprintf(&source, "v%d: &v%d {", i, i)
		for j := 0; j < 10; j++ {
			if j > 0 {
				source.WriteByte(',')
			}
			fmt.Fprintf(&source, "key%d: {<<: *v%d}", j, i-1)
		}
		source.WriteString("}\n")
	}
	var root yaml.Node
	require.NoError(t, yaml.Unmarshal([]byte(source.String()), &root))
	// Check preparation first: a broken validator must fail this assertion
	// rather than reaching the dangerous value expansion below.
	sharedNodes := newSharedNodes()
	prepareYAMLAliases(root.Content[0], sharedNodes)
	require.NotEmpty(t, sharedNodes.omittedAliases)
	for _, shared := range []bool{false, true} {
		metadata := &YAMLParseMetadata{}
		ctx := WithYAMLParseMetadata(context.Background(), metadata)
		var doc Document
		var err error
		if shared {
			err = doc.UnmarshalSharedYAML(ctx, root.Content[0])
		} else {
			err = doc.UnmarshalYAML(ctx, root.Content[0], nil)
		}
		require.NoError(t, err)
		require.NotEmpty(t, metadata.Diagnostics)
		require.NotEmpty(t, doc)
	}
}

func TestGetIgnoreLines_LegacyBlockScopes(t *testing.T) {
	for _, source := range []string{
		"Resources:\n  Bucket:\n    # dd-iac-scan ignore-block\n    Type: AWS::S3::Bucket\n    Properties:\n      AccessControl: PublicReadWrite\n",
		"jobs:\n  build:\n    # dd-iac-scan ignore-block\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo unsafe\n",
	} {
		lines := GetIgnoreLines(&FileMetadata{FilePath: "fixture.yaml", OriginalData: source})
		require.Contains(t, lines, 6, "a block on the first mapping key retains main's whole-mapping scope")
	}
}

func BenchmarkDocumentYAMLWideAlias(b *testing.B) {
	for _, width := range []int{5000, 50000} {
		b.Run(fmt.Sprint(width), func(b *testing.B) {
			var source strings.Builder
			source.WriteString("anchor: &a value\ncopy: *a\n")
			for i := 0; i < width; i++ {
				fmt.Fprintf(&source, "key%d: value\n", i)
			}
			var root yaml.Node
			require.NoError(b, yaml.Unmarshal([]byte(source.String()), &root))
			b.ReportAllocs()
			for b.Loop() {
				var doc Document
				require.NoError(b, doc.UnmarshalYAML(WithLazyLineInfo(context.Background()), root.Content[0], nil))
			}
		})
	}
}

func TestDocument_YAMLSharedSequenceRepresentations(t *testing.T) {
	for _, reverse := range []bool{false, true} {
		for _, shared := range []bool{false, true} {
			for _, lazy := range []bool{false, true} {
				var root, sequence yaml.Node
				require.NoError(t, yaml.Unmarshal([]byte("Resources: {}\nvalue: &v text\nalias: *v\n"), &root))
				require.NoError(t, yaml.Unmarshal([]byte("- [leaf]\n"), &sequence))
				common := sequence.Content[0]
				fields := []struct {
					name string
					node *yaml.Node
				}{
					{"field", common},
					{"generic", &yaml.Node{Kind: yaml.SequenceNode, Content: []*yaml.Node{common}}},
					{"intrinsic", &yaml.Node{Kind: yaml.SequenceNode, Tag: "!Join", Content: []*yaml.Node{common}}},
				}
				if reverse {
					fields[0], fields[2] = fields[2], fields[0]
				}
				for _, field := range fields {
					root.Content[0].Content = append(root.Content[0].Content,
						&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: field.name}, field.node)
				}
				ctx := context.Background()
				if lazy {
					ctx = WithLazyLineInfo(ctx)
				}
				var doc Document
				if shared {
					require.NoError(t, doc.UnmarshalSharedYAML(ctx, root.Content[0]))
				} else {
					require.NoError(t, doc.UnmarshalYAML(ctx, root.Content[0], nil))
				}
				for key, expected := range map[string]string{
					"field":     `[{"playbooks":["leaf"]}]`,
					"generic":   `[{"playbooks":[{"playbooks":["leaf"]}]}]`,
					"intrinsic": `{"Fn::Join":[[["leaf"]]]}`,
				} {
					raw, err := json.Marshal(stripDDLines(doc[key]))
					require.NoError(t, err)
					require.JSONEq(t, expected, string(raw), "projection %s, shared=%v, reverse=%v, lazy=%v", key, shared, reverse, lazy)
				}
			}
		}
	}
}
