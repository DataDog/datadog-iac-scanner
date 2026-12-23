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

// CloudFormationJSON says which JSON files a scan reads as CloudFormation templates. JSON is
// otherwise only read as Terraform plans.
type CloudFormationJSON struct {
	// Repository reads every CloudFormation JSON template of the repository.
	Repository bool
	// Assemblies reads the templates of the AWS CDK cloud assemblies staged in the plan
	// directory, whose findings are reported in the app's source (see pkg/cdk).
	Assemblies bool
}

// Enabled reports whether the scan reads any JSON file as CloudFormation.
func (c CloudFormationJSON) Enabled() bool {
	return c.Repository || c.Assemblies
}

type cloudFormationJSONKey struct{}

// WithCloudFormationJSON attaches c to ctx.
func WithCloudFormationJSON(ctx context.Context, c CloudFormationJSON) context.Context {
	return context.WithValue(ctx, cloudFormationJSONKey{}, c)
}

// CloudFormationJSONFromContext returns what WithCloudFormationJSON attached; zero when nothing was.
func CloudFormationJSONFromContext(ctx context.Context) CloudFormationJSON {
	c, _ := ctx.Value(cloudFormationJSONKey{}).(CloudFormationJSON)
	return c
}

// AllowsCloudFormationJSON reports whether the scan of ctx reads the JSON file at path as a
// CloudFormation template.
func AllowsCloudFormationJSON(ctx context.Context, path string) bool {
	c := CloudFormationJSONFromContext(ctx)
	if c.Repository {
		return true
	}
	if !c.Assemblies {
		return false
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return false
	}
	return PlanDirFromContext(ctx).Contains(abs)
}
