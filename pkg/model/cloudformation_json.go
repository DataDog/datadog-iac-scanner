/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2026 Datadog, Inc.
 */
package model

import (
	"context"
	"path/filepath"
)

type templatesKey struct{}

// WithCloudFormationTemplates makes the scan of ctx read the JSON files in
// templates, by real path, as CloudFormation templates: those the AWS CDK
// cloud assemblies in the plan directory name (see cdk.Templates). JSON is
// otherwise only read as Terraform plans.
func WithCloudFormationTemplates(ctx context.Context, templates map[string]bool) context.Context {
	return context.WithValue(ctx, templatesKey{}, templates)
}

// IsCloudFormationTemplate reports whether the scan of ctx reads the file at
// path as a CloudFormation template, whatever its content looks like.
func IsCloudFormationTemplate(ctx context.Context, path string) bool {
	templates, _ := ctx.Value(templatesKey{}).(map[string]bool)
	if len(templates) == 0 {
		return false
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return false
	}
	resolved, err := filepath.EvalSymlinks(abs)
	return err == nil && templates[resolved]
}
