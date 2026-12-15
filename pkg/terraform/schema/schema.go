/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

// Package schema holds the Terraform schemas the scanner types resources with:
// the providers versions.tf pins (providers.json.gz, see gen), and the
// terraform_data resource and terraform.* pseudo types, which the providers
// schema does not describe.
package schema

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	_ "embed"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/zclconf/go-cty/cty"

	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/schema/wire"
)

//go:generate go run ./gen -versions versions.tf -out providers.json.gz

// providersGz is providers.json.gz, the schemas of the providers versions.tf pins.
//
//go:embed providers.json.gz
var providersGz []byte

// Digest returns the SHA-256 of the embedded schemas.
func Digest() [sha256.Size]byte { return sha256.Sum256(providersGz) }

// Resource, Block, Attribute, NestedBlock and Identity are the schema types,
// described in package wire.
type (
	Resource    = wire.Resource
	Block       = wire.Block
	Attribute   = wire.Attribute
	NestedBlock = wire.NestedBlock
	Identity    = wire.Identity
)

// BuiltinSource is the source address of the resources and pseudo types that
// Terraform itself provides.
const BuiltinSource = "terraform.io/builtin/terraform"

// defaultSources maps the prefix of a resource type ("aws" in "aws_s3_bucket")
// to the source of the provider that defines it.
var defaultSources = map[string]string{
	"alicloud":     "aliyun/alicloud",
	"aws":          "hashicorp/aws",
	"azapi":        "azure/azapi",
	"azuread":      "hashicorp/azuread",
	"azurerm":      "hashicorp/azurerm",
	"databricks":   "databricks/databricks",
	"github":       "integrations/github",
	"google":       "hashicorp/google",
	"kubernetes":   "hashicorp/kubernetes",
	"tencentcloud": "tencentcloudstack/tencentcloud",
	"terraform":    BuiltinSource,
	"vault":        "hashicorp/vault",
}

// Attribute names that more than one builtin declares.
const (
	attrDescription = "description"
	attrSensitive   = "sensitive"
)

// builtins are the schemas Terraform provides itself, keyed by type.
var builtins = map[string]*Resource{
	"terraform_data": {Block: &Block{Attributes: map[string]*Attribute{
		"id":               {Type: typeOf(cty.String), Computed: true},
		"input":            {Type: typeOf(cty.DynamicPseudoType), Optional: true},
		"output":           {Type: typeOf(cty.DynamicPseudoType), Computed: true},
		"triggers_replace": {Type: typeOf(cty.DynamicPseudoType), Optional: true},
	}}},
	"terraform.module": {Block: &Block{Attributes: map[string]*Attribute{
		"source":   {Type: typeOf(cty.String), Required: true},
		"version":  {Type: typeOf(cty.String), Optional: true},
		"count":    {Type: typeOf(cty.Number), Optional: true},
		"for_each": {Type: typeOf(cty.DynamicPseudoType), Optional: true},
	}}},
	"terraform.output": {Block: &Block{Attributes: map[string]*Attribute{
		"value":         {Type: typeOf(cty.DynamicPseudoType), Required: true},
		attrDescription: {Type: typeOf(cty.String), Optional: true},
		attrSensitive:   {Type: typeOf(cty.Bool), Optional: true},
	}}},
	"terraform.variable": {Block: &Block{Attributes: map[string]*Attribute{
		"default":       {Type: typeOf(cty.DynamicPseudoType), Optional: true},
		attrDescription: {Type: typeOf(cty.String), Optional: true},
		"type":          {Type: typeOf(cty.DynamicPseudoType), Optional: true},
		attrSensitive:   {Type: typeOf(cty.Bool), Optional: true},
		"nullable":      {Type: typeOf(cty.Bool), Optional: true},
	}}},
}

// index is providersGz with each schema kept as the JSON it is written in,
// which a lookup decodes the first time it asks for it: a scan reads the
// schemas of few of the types the providers define, and decoding them all
// cost more than a whole scan.
type index struct {
	sourcesSHA256 string
	providers     map[string]*provider
}

// provider is the version of a provider and its schemas, by type: a resource
// ("aws_s3_bucket") or a data source ("data.aws_ami").
type provider struct {
	version string
	types   map[string]*lazyResource
}

// lazyResource is a schema, decoded once from raw.
type lazyResource struct {
	once sync.Once
	raw  []byte
	r    *Resource
}

// resource decodes the schema once. A schema that does not decode is a broken
// build, as in load.
func (l *lazyResource) resource() *Resource {
	l.once.Do(func() {
		if err := json.Unmarshal(l.raw, &l.r); err != nil {
			panic("schema: providers.json.gz: " + err.Error())
		}
		l.raw = nil
	})
	return l.r
}

// load indexes providersGz once, in the layout of wire.File. The tests decode
// every schema of it, so a failure is a broken build, not a runtime condition.
var load = sync.OnceValue(func() *index {
	idx, err := indexSchemas(providersGz)
	if err != nil {
		panic("schema: providers.json.gz: " + err.Error())
	}
	return idx
})

// Preload indexes the embedded schemas, which the first lookup of a process
// does otherwise, so a caller can index them while it does other work.
func Preload() {
	load()
}

func indexSchemas(gz []byte) (*index, error) {
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		return nil, err
	}
	// The last four bytes of a gzip stream are the size of its content.
	var buf bytes.Buffer
	buf.Grow(int(binary.LittleEndian.Uint32(gz[len(gz)-4:])))
	if _, err := buf.ReadFrom(zr); err != nil {
		return nil, err
	}
	raw := buf.Bytes()
	idx := &index{providers: map[string]*provider{}}
	_, err = members(raw, 0, func(key string, at int) (int, error) {
		switch key {
		case "sources_sha256":
			return decodeAt(raw, at, &idx.sourcesSHA256)
		case "providers":
			return members(raw, at, func(source string, at int) (int, error) {
				p := &provider{types: map[string]*lazyResource{}}
				idx.providers[source] = p
				return members(raw, at, func(key string, at int) (int, error) {
					prefix := ""
					switch key {
					case "version":
						return decodeAt(raw, at, &p.version)
					case "data_sources":
						prefix = "data."
					case "resources":
					default:
						return skipValue(raw, at)
					}
					return members(raw, at, func(typ string, at int) (int, error) {
						end, err := skipValue(raw, at)
						p.types[prefix+typ] = &lazyResource{raw: raw[at:end]}
						return end, err
					})
				})
			})
		}
		return skipValue(raw, at)
	})
	return idx, err
}

// members reads the JSON object that starts at b[i] and returns its end. It
// calls f with the key of each member and the start of its value, and f
// returns the end of the value. b is written by the generator, so members
// checks only its structure, and each schema is checked when it is decoded.
func members(b []byte, i int, f func(key string, at int) (int, error)) (int, error) {
	i, err := expect(b, i, '{')
	if err != nil {
		return 0, err
	}
	if i < len(b) && b[i] == '}' {
		return i + 1, nil
	}
	for {
		var key string
		end, err := decodeAt(b, i, &key)
		if err != nil {
			return 0, err
		}
		if i, err = expect(b, end, ':'); err != nil {
			return 0, err
		}
		if end, err = f(key, i); err != nil {
			return 0, err
		}
		if i, err = expect(b, end, ','); err != nil {
			return expect(b, end, '}')
		}
	}
}

// decodeAt decodes into v the JSON value that starts at b[i] and returns its
// end.
func decodeAt(b []byte, i int, v any) (int, error) {
	end, err := skipValue(b, i)
	if err != nil {
		return 0, err
	}
	return end, json.Unmarshal(b[i:end], v)
}

// expect returns the index after c and the space after it, c being the next
// byte of b from i that is not space.
func expect(b []byte, i int, c byte) (int, error) {
	i = skipSpace(b, i)
	if i == len(b) || b[i] != c {
		return 0, fmt.Errorf("no %q at offset %d", c, i)
	}
	return skipSpace(b, i+1), nil
}

// skipValue returns the end of the JSON value that starts at b[i].
func skipValue(b []byte, i int) (int, error) {
	depth := 0
	for ; i < len(b); i++ {
		switch b[i] {
		case '"':
			for i++; i < len(b) && b[i] != '"'; i++ {
				if b[i] == '\\' {
					i++
				}
			}
			if i >= len(b) {
				return 0, errors.New("unterminated string")
			}
		case '{', '[':
			depth++
			continue
		case '}', ']':
			depth--
		default:
			if depth == 0 {
				end := i
				for end < len(b) && !strings.ContainsRune(",:}] \t\r\n", rune(b[end])) {
					end++
				}
				return end, nil
			}
			continue
		}
		if depth == 0 {
			return i + 1, nil
		}
		if depth < 0 {
			return 0, errors.New("unbalanced value")
		}
	}
	return 0, errors.New("truncated value")
}

func skipSpace(b []byte, i int) int {
	for i < len(b) && (b[i] == ' ' || b[i] == '\t' || b[i] == '\r' || b[i] == '\n') {
		i++
	}
	return i
}

// lookup returns the schema of typ in the provider with the given source
// ("hashicorp/aws"). typ is a resource ("aws_s3_bucket") or a data source
// ("data.aws_ami").
func lookup(source, typ string) (*Resource, bool) {
	if source == BuiltinSource {
		r, ok := builtins[typ]
		return r, ok
	}
	p, ok := load().providers[source]
	if !ok {
		return nil, false
	}
	l, ok := p.types[typ]
	if !ok {
		return nil, false
	}
	r := l.resource()
	return r, r != nil
}

// ProviderVersion returns the version of the embedded schemas of the provider
// with the given source ("hashicorp/aws"), "" for a provider with none.
func ProviderVersion(source string) string {
	if p, ok := load().providers[source]; ok {
		return p.version
	}
	return ""
}

// LookupType returns the schema of typ in the provider its prefix names:
// "aws_s3_bucket" and "data.aws_ami" in hashicorp/aws, "terraform_data" in the
// builtin provider. The pseudo types terraform.module, terraform.output and
// terraform.variable are found under their own names.
func LookupType(typ string) (*Resource, bool) {
	source, ok := sourceOf(typ)
	if !ok {
		return nil, false
	}
	return lookup(source, typ)
}

// sourceOf returns the source of the provider that LookupType reads typ from.
func sourceOf(typ string) (string, bool) {
	if _, ok := builtins[typ]; ok {
		return BuiltinSource, true
	}
	bare, _ := strings.CutPrefix(typ, "data.")
	prefix, _, _ := strings.Cut(bare, "_")
	source, ok := defaultSources[prefix]
	return source, ok
}

// ProviderAddress returns the address of the provider sourceOf reads typ from,
// "registry.terraform.io/hashicorp/aws" for example; the builtin source is not
// a registry address. It is "" for a type of no provider the scanner knows.
func ProviderAddress(typ string) string {
	source, ok := sourceOf(typ)
	if !ok || source == BuiltinSource {
		return source
	}
	return "registry.terraform.io/" + source
}

// NestedBlockOf returns the nested block name of b, if b is a block and name
// one of its nested blocks.
func NestedBlockOf(b *Block, name string) (*NestedBlock, bool) {
	if b == nil {
		return nil, false
	}
	nb, ok := b.Blocks[name]
	return nb, ok
}

func typeOf(t cty.Type) *cty.Type {
	return &t
}

// FromAccount reports whether attribute attr of typ, when an instance does not
// configure it, may be what its provider fills from the account or the region
// rather than from what the instance configures, as the vpc_id of a security
// group that writes none is the default VPC's: an Optional and Computed
// attribute that does not identify the instance (Identifies). A name the
// provider generates is the instance's own, not the account's: an attribute
// with a <attr>_prefix beside it, such as the name of an aws_security_group or
// an aws_sqs_queue, which the provider makes unique or from the prefix, and
// that prefix, which it derives from the name.
func FromAccount(typ, attr string) bool {
	r, ok := LookupType(typ)
	if !ok {
		return false
	}
	attrs := r.Block.Attributes
	a := attrs[attr]
	if a == nil || !a.Optional || !a.Computed || Identifies(typ, attr) {
		return false
	}
	if attrs[attr+"_prefix"] != nil {
		return false
	}
	if base, ok := strings.CutSuffix(attr, "_prefix"); ok && attrs[base] != nil {
		return false
	}
	return true
}

// Identifies reports whether attribute attr of typ identifies an instance of
// typ, as LookupType names types: id, the one attribute of the block that its
// identity schema requires for import, as name for aws_iam_role, or a string
// only the provider sets, such as an arn, but not the output of
// terraform_data, of any type, which copies its input. A type with no schema
// is identified by its id only.
func Identifies(typ, attr string) bool {
	if attr == "id" {
		return true
	}
	r, ok := LookupType(typ)
	if !ok {
		return false
	}
	a := r.Block.Attributes[attr]
	if a == nil {
		return false
	}
	if a.Computed && !a.Optional && !a.Required {
		return a.ImpliedType() == cty.String
	}
	if r.Identity == nil {
		return false
	}
	// Identity attributes that are not in the block, such as account_id and
	// region on most aws types, come from the provider configuration.
	required := ""
	for name, ia := range r.Identity.Attributes {
		if !ia.Required || r.Block.Attributes[name] == nil {
			continue
		}
		if required != "" {
			return false
		}
		required = name
	}
	return required == attr
}
