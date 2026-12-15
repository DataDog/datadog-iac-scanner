/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

// Package wire is the layout of providers.json.gz, the provider schemas the
// scanner embeds, and the attribute types that follow from them. The generator
// in ../gen writes this layout and package schema reads it.
package wire

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"

	"github.com/zclconf/go-cty/cty"
)

// sourceFiles are the files the schemas are generated from, relative to the
// schema package: the pins, the generator and this layout.
var sourceFiles = []string{"versions.tf", "gen/main.go", "wire/wire.go"}

// File is the content of providers.json.gz.
type File struct {
	// TerraformVersion is the version of the terraform binary that wrote the schemas.
	TerraformVersion string `json:"terraform_version"`
	// SourcesSHA256 is the digest of the source files the schemas were generated from; see Digest.
	SourcesSHA256 string `json:"sources_sha256"`
	// Providers maps a provider address without its registry host ("hashicorp/aws")
	// to its schemas. The builtin provider is "terraform.io/builtin/terraform".
	Providers map[string]*Provider `json:"providers"`
}

// Provider holds the schemas of one provider.
type Provider struct {
	Version     string               `json:"version"`
	Resources   map[string]*Resource `json:"resources,omitempty"`
	DataSources map[string]*Resource `json:"data_sources,omitempty"`
}

// Resource is the schema of a resource or a data source. Identity is set when
// the resource has a resource identity schema.
type Resource struct {
	Block    *Block    `json:"block"`
	Identity *Identity `json:"identity,omitempty"`
}

// Identity is a resource identity schema: the attributes that import a resource.
type Identity struct {
	Attributes map[string]*IdentityAttribute `json:"attributes"`
}

// IdentityAttribute is one identity attribute. Required and Optional are the
// import flags of the attribute (required_for_import, optional_for_import).
type IdentityAttribute struct {
	Type     *cty.Type `json:"type"`
	Required bool      `json:"required,omitempty"`
	Optional bool      `json:"optional,omitempty"`
}

// Block is a block: its attributes and its nested blocks.
type Block struct {
	Attributes map[string]*Attribute   `json:"attributes,omitempty"`
	Blocks     map[string]*NestedBlock `json:"blocks,omitempty"`
}

// Attribute is an attribute. It has either Type or Nested.
type Attribute struct {
	Type      *cty.Type `json:"type,omitempty"`
	Nested    *Nested   `json:"nested,omitempty"`
	Required  bool      `json:"required,omitempty"`
	Optional  bool      `json:"optional,omitempty"`
	Computed  bool      `json:"computed,omitempty"`
	Sensitive bool      `json:"sensitive,omitempty"`
	WriteOnly bool      `json:"write_only,omitempty"`
}

// Nested is the type of a nested attribute: an object, or a list, set or map
// of objects, as Nesting says.
type Nested struct {
	// Nesting is "single", "list", "set" or "map".
	Nesting    string                `json:"nesting"`
	Attributes map[string]*Attribute `json:"attributes"`
}

// NestedBlock is a block inside a block.
type NestedBlock struct {
	// Nesting is "single", "group", "list", "set" or "map".
	Nesting string `json:"nesting"`
	Block   *Block `json:"block"`
}

// Digest returns the SHA-256 of the source files in dir. The generator records
// it in the output, and the tests check that the output still matches.
func Digest(dir string) (string, error) {
	h := sha256.New()
	for _, name := range sourceFiles {
		body, err := os.ReadFile(filepath.Join(dir, name)) //nolint:gosec // dir is the schema package
		if err != nil {
			return "", err
		}
		h.Write(fmt.Appendf(nil, "%s %d\n", name, len(body)))
		h.Write(body)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// ImpliedType returns the type of a value of the block, as Terraform's
// configschema does: an object of its attributes and nested blocks.
func (b *Block) ImpliedType() cty.Type {
	return objectType(b.Attributes, b.Blocks)
}

// ImpliedType returns the type of the attribute's value.
func (a *Attribute) ImpliedType() cty.Type {
	if a.Nested != nil {
		return a.Nested.ImpliedType()
	}
	if a.Type == nil {
		return cty.DynamicPseudoType
	}
	return *a.Type
}

// ImpliedType returns the type of the nested attribute's value.
func (n *Nested) ImpliedType() cty.Type {
	return collection(n.Nesting, objectType(n.Attributes, nil))
}

// ImpliedType returns the type of the nested block's value. A single or group
// block is one object; a list, set or map block is a collection of objects.
func (nb *NestedBlock) ImpliedType() cty.Type {
	return collection(nb.Nesting, nb.Block.ImpliedType())
}

// objectType is the object type of attributes and nested blocks, by name.
func objectType(attrs map[string]*Attribute, blocks map[string]*NestedBlock) cty.Type {
	types := make(map[string]cty.Type, len(attrs)+len(blocks))
	for name, a := range attrs {
		types[name] = a.ImpliedType()
	}
	for name, nb := range blocks {
		types[name] = nb.ImpliedType()
	}
	return cty.Object(types)
}

// collection wraps the object type of a nested value in the collection its
// nesting mode names. Single and group nesting keep the object.
func collection(nesting string, obj cty.Type) cty.Type {
	switch nesting {
	case "list":
		return cty.List(obj)
	case "set":
		return cty.Set(obj)
	case "map":
		return cty.Map(obj)
	default:
		return obj
	}
}
