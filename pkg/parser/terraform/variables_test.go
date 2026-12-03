/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package terraform

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/stretchr/testify/require"
	"github.com/zclconf/go-cty/cty"
)

// filepath: filepath.FromSlash("../../test/fixtures/test_helm"),

type mergeMapsTest struct {
	name string
	args struct {
		baseMap VariableMap
		newMap  VariableMap
	}
	want VariableMap
}

type inputVarTest struct {
	name     string
	filename string
	want     VariableMap
	wantErr  bool
}

func setInputVariablesDefaultValues(filename string) (VariableMap, error) {
	parsedFile, err := readAndParseFile(vfs.DiskFS{}, filename)
	if err != nil || parsedFile == nil {
		return nil, err
	}
	content, _, _ := parsedFile.Body.PartialContent(&hcl.BodySchema{
		Blocks: []hcl.BlockHeaderSchema{
			{
				Type:       "variable",
				LabelNames: []string{"name"},
			},
		},
	})

	defaultValuesMap := make(VariableMap)
	for _, block := range content.Blocks {
		if len(block.Labels) == 0 || block.Labels[0] == "" {
			continue
		}
		attr, _ := block.Body.JustAttributes()
		if len(attr) == 0 {
			continue
		}
		if defaultValue, exists := attr["default"]; exists {
			defaultVar, _ := defaultValue.Expr.Value(nil)
			defaultValuesMap[block.Labels[0]] = defaultVar
		}
	}
	return defaultValuesMap, nil
}

func TestGetInputVariablesFromFile(t *testing.T) {
	tests := []inputVarTest{
		{
			name:     "Should get variables from file",
			filename: filepath.Join("..", "..", "..", "test", "fixtures", "test_terraform_variables", "variable_set.auto.tfvars"),
			want: VariableMap{
				"test1": cty.BoolVal(false),
				"test2": cty.TupleVal([]cty.Value{cty.BoolVal(false), cty.BoolVal(true)}),
				"map1": cty.ObjectVal(map[string]cty.Value{
					"map1key1": cty.StringVal("map2Key1"),
				}),
				"map2": cty.ObjectVal(map[string]cty.Value{
					"map2Key1": cty.StringVal("nestedMap"),
				}),
			},
			wantErr: false,
		},
		{
			name:     "Should get an error when trying to set input variables from inexistent file",
			filename: filepath.Join("..", "..", "..", "test", "fixtures", "test_terraform_variables", "invalid.tfvars"),
			want:     nil,
			wantErr:  true,
		},
		{
			name:     "Should get an error when trying to set input variables from inexistent file 2",
			filename: filepath.FromSlash("not_found.tf"),
			want:     nil,
			wantErr:  true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			inputVars, err := getInputVariablesFromFile(t.Context(), vfs.DiskFS{}, tt.filename)
			if tt.wantErr {
				require.NotNil(t, err)
			} else {
				require.NoError(t, err)
			}
			require.Equal(t, tt.want, inputVars)
		})
	}
}

func TestExtractInputVariablesUnsetRequiredIsUnknown(t *testing.T) {
	src := []byte(`variable "required" { type = string }`)
	file, diags := hclsyntax.ParseConfig(src, "variables.tf", hcl.InitialPos)
	require.False(t, diags.HasErrors(), diags)
	got := extractInputVariables(file.Body.(*hclsyntax.Body), "variables.tf")
	require.True(t, got["required"].RawEquals(cty.UnknownVal(cty.DynamicPseudoType)))
}

func TestGetInputVariablesFromJSONFileKeepsStringsLiteral(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "terraform.tfvars.json")
	require.NoError(t, os.WriteFile(path, []byte(`{
  "sum": "${1+1}",
  "arn": "arn:aws:iam::*:user/${aws:username}",
  "nested": {"list": ["${1+1}", {"deep": "${aws:username}"}], "map": {"k": "%{ if true }on%{ endif }"}},
  "keys": {"${var.x}": "v"},
  "escaped": "$${literal}",
  "directive": "%{ if true }on%{ endif }"
}`), 0o600))

	got, err := getInputVariablesFromFile(context.Background(), vfs.DiskFS{}, path)
	require.NoError(t, err)
	require.True(t, got["sum"].RawEquals(cty.StringVal("${1+1}")), "JSON strings are not templates")
	require.True(t, got["arn"].RawEquals(cty.StringVal("arn:aws:iam::*:user/${aws:username}")))
	nested := got["nested"]
	require.True(t, nested.GetAttr("list").Index(cty.NumberIntVal(0)).RawEquals(cty.StringVal("${1+1}")), "nested lists stay literal")
	require.True(t, nested.GetAttr("list").Index(cty.NumberIntVal(1)).GetAttr("deep").RawEquals(cty.StringVal("${aws:username}")))
	require.True(t, nested.GetAttr("map").GetAttr("k").RawEquals(cty.StringVal("%{ if true }on%{ endif }")), "nested maps stay literal")
	require.True(t, got["keys"].GetAttr("${var.x}").RawEquals(cty.StringVal("v")), "object keys are not templates")
	require.True(t, got["escaped"].RawEquals(cty.StringVal("$${literal}")), "JSON keeps escapes as written")
	require.True(t, got["directive"].RawEquals(cty.StringVal("%{ if true }on%{ endif }")), "JSON keeps directives as written")
}
