/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package terraform

import (
	"context"
	"errors"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/DataDog/datadog-iac-scanner/pkg/logger"
	tfmodules "github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/modules"
	"github.com/DataDog/datadog-iac-scanner/pkg/tfpath"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	hcljson "github.com/hashicorp/hcl/v2/json"
	"github.com/zclconf/go-cty/cty"
)

const (
	// terraformVarsPathDirective is the inline comment prefix that overrides the tfvars path for a file.
	terraformVarsPathDirective = "kics_terraform_vars"
	blockTypeVariable          = "variable"
	blockTypeLocals            = "locals"
	// blockTypeLocalReference is the root name expressions read locals through.
	blockTypeLocalReference = "local"
)

var terraformVarsPathRegex = regexp.MustCompile(`(?m)^\s*// ` + terraformVarsPathDirective + `: ([\w/\\.:-]+)\r?\n`)

func parseHCLBody(ctx context.Context, fsys vfs.FS, filename string) (*hclsyntax.Body, error) {
	src, err := tfmodules.ReadConfigFile(ctx, fsys, filename, "")
	if err != nil {
		return nil, err
	}

	parsedFile, diags := hclsyntax.ParseConfig(src, filename, hcl.InitialPos)
	if diags.HasErrors() {
		return nil, diags
	}
	body, _ := parsedFile.Body.(*hclsyntax.Body)
	return body, nil
}

func getInputVariablesFromFile(ctx context.Context, fsys vfs.FS, filename string) (VariableMap, error) {
	if tfpath.IsTFVarsJSON(filename) {
		return getInputVariablesFromJSONFile(ctx, fsys, filename)
	}
	body, err := parseHCLBody(ctx, fsys, filename)
	if err != nil {
		return nil, err
	}
	return extractInputVariables(body, filename), nil
}

func getInputVariablesFromJSONFile(ctx context.Context, fsys vfs.FS, filename string) (VariableMap, error) {
	src, err := tfmodules.ReadConfigFile(ctx, fsys, filename, "")
	if err != nil {
		return nil, err
	}
	parsed, diags := hcljson.Parse(src, filename)
	if diags.HasErrors() {
		return nil, diags
	}
	attrs, _ := parsed.Body.JustAttributes()
	variables := make(VariableMap, len(attrs))
	for name, attr := range attrs {
		// No context, as Terraform: JSON strings stay literal, not templates.
		val, diags := attr.Expr.Value(nil)
		if !diags.HasErrors() && val.IsKnown() {
			variables[name] = val
		}
	}
	return variables, nil
}

func extractAttributeVars(body *hclsyntax.Body) VariableMap {
	variables := make(VariableMap, len(body.Attributes))
	for name, attr := range body.Attributes {
		val, diags := attr.Expr.Value(&hcl.EvalContext{})
		if !diags.HasErrors() && val.IsKnown() {
			variables[name] = val
		}
	}
	return variables
}

func extractInputVariables(body *hclsyntax.Body, filename string) VariableMap {
	if body == nil {
		return make(VariableMap)
	}
	if filepath.Ext(filename) == ".tfvars" || strings.HasSuffix(filename, ".auto.tfvars") {
		return extractAttributeVars(body)
	}
	variables := make(VariableMap)
	hasVariableBlock := false
	for _, block := range body.Blocks {
		if block.Type != blockTypeVariable || len(block.Labels) != 1 || block.Labels[0] == "" {
			continue
		}
		hasVariableBlock = true
		varName := block.Labels[0]
		if defaultAttr := block.Body.Attributes["default"]; defaultAttr != nil {
			val, diags := defaultAttr.Expr.Value(&hcl.EvalContext{})
			if !diags.HasErrors() && val.IsKnown() {
				variables[varName] = val
				continue
			}
		}
		// Declared but unset: keep the attribute so try/can see unknown, not a missing key.
		variables[varName] = cty.UnknownVal(cty.DynamicPseudoType)
	}
	if !hasVariableBlock && len(body.Attributes) > 0 {
		return extractAttributeVars(body)
	}
	return variables
}

// LocalTraversalName returns the local a local.<name> or local["<name>"]
// traversal reads.
func LocalTraversalName(traversal hcl.Traversal) (string, bool) {
	if traversal.RootName() != blockTypeLocalReference || len(traversal) < 2 {
		return "", false
	}
	return staticStepName(traversal[1])
}

func fileVariablePath(dir, content string) string {
	match := terraformVarsPathRegex.FindStringSubmatch(content)
	if match == nil {
		return ""
	}
	path := filepath.FromSlash(strings.ReplaceAll(match[1], "\\", "/"))
	if !strings.Contains(match[1], ":") {
		path = filepath.Join(dir, path)
	}
	return path
}

// ReadFileVariables loads the variable definitions selected by a file's
// kics_terraform_vars directive. An explicit scan input supersedes it.
func ReadFileVariables(ctx context.Context, fsys vfs.FS, filename string, source []byte) VariableMap {
	return ReadExplicitVariables(ctx, fsys, fileVariablePath(filepath.Dir(filename), string(source)))
}

// ReadExplicitVariables loads a selected variable definitions file through the scan filesystem.
// A non-nil map indicates an explicit selection, even when the file is unreadable.
func ReadExplicitVariables(ctx context.Context, fsys vfs.FS, path string) VariableMap {
	if path == "" {
		return nil
	}
	contextLogger := logger.FromContext(ctx)
	if _, err := fsys.Stat(path); err != nil {
		contextLogger.Trace().Msgf("%s file not found", path)
		return VariableMap{}
	}
	vars, err := getInputVariablesFromFile(ctx, fsys, path)
	if err != nil {
		event := contextLogger.Error()
		if errors.Is(err, tfmodules.ErrSkippedLinkPlaceholder) {
			event = contextLogger.Debug()
		}
		event.Err(err).Msgf("Error getting values from %s", path)
		return VariableMap{}
	}
	return vars
}
