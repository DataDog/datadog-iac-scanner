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

type cdkAssembliesKey struct{}

// WithCDKAssemblies makes the scan of ctx read the CloudFormation JSON templates of the AWS
// CDK cloud assemblies staged in the plan directory (see pkg/cdk). JSON is otherwise only
// read as Terraform plans.
func WithCDKAssemblies(ctx context.Context, on bool) context.Context {
	return context.WithValue(ctx, cdkAssembliesKey{}, on)
}

// CDKAssembliesFromContext reports whether WithCDKAssemblies turned assemblies on.
func CDKAssembliesFromContext(ctx context.Context) bool {
	on, _ := ctx.Value(cdkAssembliesKey{}).(bool)
	return on
}

// AllowsCloudFormationJSON reports whether the scan of ctx reads the JSON file at path as a
// CloudFormation template: a template of an assembly in the plan directory.
func AllowsCloudFormationJSON(ctx context.Context, path string) bool {
	if !CDKAssembliesFromContext(ctx) {
		return false
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return false
	}
	return PlanDirFromContext(ctx).Contains(abs)
}
