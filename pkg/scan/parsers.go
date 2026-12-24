/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package scan

import (
	"context"

	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser"
	ansibleConfigParser "github.com/DataDog/datadog-iac-scanner/pkg/parser/ansible/ini/config"
	ansibleHostsParser "github.com/DataDog/datadog-iac-scanner/pkg/parser/ansible/ini/hosts"
	bicepParser "github.com/DataDog/datadog-iac-scanner/pkg/parser/bicep"
	buildahParser "github.com/DataDog/datadog-iac-scanner/pkg/parser/buildah"
	dockerParser "github.com/DataDog/datadog-iac-scanner/pkg/parser/docker"
	protoParser "github.com/DataDog/datadog-iac-scanner/pkg/parser/grpc"
	jsonParser "github.com/DataDog/datadog-iac-scanner/pkg/parser/json"
	terraformParser "github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/registry"
	cicdParser "github.com/DataDog/datadog-iac-scanner/pkg/parser/yaml/cicd"
	yamlParser "github.com/DataDog/datadog-iac-scanner/pkg/parser/yaml/default"
	dockerComposeParser "github.com/DataDog/datadog-iac-scanner/pkg/parser/yaml/dockercompose"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
)

// ParserOptions configures the default set of platform parsers.
type ParserOptions struct {
	FS      vfs.FS
	SCIInfo model.SCIInfo
	// IncludeJSON reads Terraform plans.
	IncludeJSON bool
	// CDKAssemblies reads the CloudFormation templates of the CDK assemblies the context names.
	CDKAssemblies bool
	Types         []string
	// Terragrunt makes the Terraform parser accept terragrunt.hcl units.
	Terragrunt bool
	// Registry receives the HCL block addresses that plan findings map to. Nil
	// when plan findings are not mapped to HCL.
	Registry *registry.AddressRegistry
}

// BuildDefaultParsers registers all scanner parsers in canonical order and
// builds the filtered parser slice for the requested platforms.
func BuildDefaultParsers(ctx context.Context, opts *ParserOptions) ([]*parser.Parser, error) {
	tfParser := terraformParser.NewDefaultWithParams(opts.FS, opts.SCIInfo)
	tfParser.SetAddressRegistry(opts.Registry)
	if opts.Terragrunt {
		tfParser.EnableTerragrunt()
	}

	b := parser.NewBuilder(ctx).
		WithFS(opts.FS).
		Add(&yamlParser.Parser{FS: opts.FS}).
		Add(dockerComposeParser.NewDefaultWithFS(opts.FS)).
		Add(tfParser).
		Add(&bicepParser.Parser{}).
		Add(&cicdParser.Parser{}).
		Add(&dockerParser.Parser{}).
		Add(&protoParser.Parser{}).
		Add(&buildahParser.Parser{}).
		Add(&ansibleConfigParser.Parser{}).
		Add(&ansibleHostsParser.Parser{})

	if opts.IncludeJSON || opts.CDKAssemblies {
		b.Add(&jsonParser.Parser{FS: opts.FS, NoPlans: !opts.IncludeJSON})
	}

	return b.Build(opts.Types)
}
