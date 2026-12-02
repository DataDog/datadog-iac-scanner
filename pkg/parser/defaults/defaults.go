/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package defaults

import (
	"context"

	"github.com/DataDog/datadog-iac-scanner/pkg/parser"
	ansibleConfigParser "github.com/DataDog/datadog-iac-scanner/pkg/parser/ansible/ini/config"
	ansibleHostsParser "github.com/DataDog/datadog-iac-scanner/pkg/parser/ansible/ini/hosts"
	bicepParser "github.com/DataDog/datadog-iac-scanner/pkg/parser/bicep"
	buildahParser "github.com/DataDog/datadog-iac-scanner/pkg/parser/buildah"
	dockerParser "github.com/DataDog/datadog-iac-scanner/pkg/parser/docker"
	protoParser "github.com/DataDog/datadog-iac-scanner/pkg/parser/grpc"
	jsonParser "github.com/DataDog/datadog-iac-scanner/pkg/parser/json"
	terraformParser "github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform"
	cicdParser "github.com/DataDog/datadog-iac-scanner/pkg/parser/yaml/cicd"
	yamlParser "github.com/DataDog/datadog-iac-scanner/pkg/parser/yaml/default"
	dockerComposeParser "github.com/DataDog/datadog-iac-scanner/pkg/parser/yaml/dockercompose"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
)

// Options configures the standard set of IaC parsers registered on a Builder.
type Options struct {
	FS              vfs.FS
	TerraformParser *terraformParser.Parser
	IncludeJSON     bool
}

// NewBuilder returns a parser.Builder pre-populated with all standard IaC parsers.
func NewBuilder(ctx context.Context, opts Options) *parser.Builder {
	tfParser := opts.TerraformParser
	if tfParser == nil {
		tfParser = terraformParser.NewDefault()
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

	if opts.IncludeJSON {
		b.Add(&jsonParser.Parser{FS: opts.FS})
	}
	return b
}
