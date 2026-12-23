/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

// Package schema holds the Terraform schemas the scanner types resources with:
// the providers versions.tf pins, at the pinned versions and at the other
// majors it names (providers.json.gz, see gen), and the
// terraform_data resource and terraform.* pseudo types, which the providers
// schema does not describe.
package schema

import (
	"bytes"
	"compress/gzip"
	_ "embed"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/zclconf/go-cty/cty"

	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/schema/wire"
)

//go:generate go run ./gen -versions versions.tf -out providers.json.gz

// providersGz is providers.json.gz, the schemas of the providers versions.tf
// pins, at each major it names.
//
//go:embed providers.json.gz
var providersGz []byte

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

// provider is one version of a provider and its schemas, by type: a resource
// ("aws_s3_bucket") or a data source ("data.aws_ami"), each kept as the JSON
// it is written in, which a lookup decodes the first time it asks for it: a
// scan reads the schemas of few of the types the providers define, and
// decoding them all cost more than a whole scan.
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
// build, as in pinned.
func (l *lazyResource) resource() *Resource {
	l.once.Do(func() {
		if err := json.Unmarshal(l.raw, &l.r); err != nil {
			panic("schema: providers.json.gz: " + err.Error())
		}
		l.raw = nil
	})
	return l.r
}

// rawProvider is a wire.Provider with each schema kept as its JSON.
type rawProvider struct {
	Version     string                     `json:"version"`
	Resources   map[string]json.RawMessage `json:"resources"`
	DataSources map[string]json.RawMessage `json:"data_sources"`
}

func (rp *rawProvider) index() *provider {
	p := &provider{version: rp.Version, types: make(map[string]*lazyResource, len(rp.Resources)+len(rp.DataSources))}
	for typ, b := range rp.Resources {
		p.types[typ] = &lazyResource{raw: b}
	}
	for typ, b := range rp.DataSources {
		p.types["data."+typ] = &lazyResource{raw: b}
	}
	return p
}

// mustRead reads providersGz with read (see sections). The tests read every
// schema of it, so a failure is a broken build, not a runtime condition.
func mustRead(read func(source, major string, dec *json.Decoder) (bool, error)) {
	if err := sections(providersGz, read); err != nil {
		panic("schema: providers.json.gz: " + err.Error())
	}
}

// pinned indexes the providers of versions.tf at the versions it pins, once.
// It stops reading providersGz where the other majors start.
var pinned = sync.OnceValue(func() map[string]*provider {
	out := map[string]*provider{}
	mustRead(func(source, major string, dec *json.Decoder) (bool, error) {
		if major != "" {
			return false, nil
		}
		var rp rawProvider
		if err := dec.Decode(&rp); err != nil {
			return false, err
		}
		out[source] = rp.index()
		return true, nil
	})
	return out
})

// versionsTF is versions.tf, which names the majors providersGz holds.
//
//go:embed versions.tf
var versionsTF []byte

// otherMajors lists the other majors providersGz holds of each provider than
// the pinned one, by source, in order, as versions.tf names them: gen writes
// each, and the tests check that providersGz is written from versions.tf.
var otherMajors = sync.OnceValue(func() map[string][]int {
	out := map[string][]int{}
	for source, vs := range versionsFile().majors {
		for _, v := range vs {
			out[source] = append(out[source], majorOf(v))
		}
		slices.Sort(out[source])
	}
	return out
})

// versionsInfo is what wire.OtherMajors reads of versions.tf: the versions of
// the other majors to embed, by source, and its required_version.
type versionsInfo struct {
	majors   map[string][]string
	required string
}

// versionsFile reads versionsTF once.
var versionsFile = sync.OnceValue(func() versionsInfo {
	majors, required, err := wire.OtherMajors(versionsTF)
	if err != nil {
		panic("schema: versions.tf: " + err.Error())
	}
	return versionsInfo{majors, required}
})

// TerraformVersion returns the required_version of versions.tf: the Terraform
// that writes the embedded schemas, and the plans of the rules' fixtures.
func TerraformVersion() string {
	return versionsFile().required
}

// majorKey is a provider by its source and a major of it.
type majorKey struct {
	source string
	major  int
}

// othersIndex indexes the other majors providersGz holds, by majorKey, in one
// read of it: the validation of the results rules reads every major of every
// provider they name, and a read of one major alone would decompress and skip
// everything before it.
var othersIndex = sync.OnceValue(func() map[majorKey]*provider {
	out := map[majorKey]*provider{}
	mustRead(func(source, major string, dec *json.Decoder) (bool, error) {
		if major == "" {
			return true, skip(dec)
		}
		m, err := strconv.Atoi(major)
		if err != nil {
			return false, err
		}
		var rp rawProvider
		if err := dec.Decode(&rp); err != nil {
			return false, err
		}
		out[majorKey{source, m}] = rp.index()
		return true, nil
	})
	return out
})

// providerAt returns the schemas of the provider with the given source at
// major: those of the version versions.tf pins when major is 0, its major, or
// a major providersGz does not hold.
func providerAt(source string, major int) *provider {
	p := pinned()[source]
	if p == nil || major == 0 || major == majorOf(p.version) || !slices.Contains(otherMajors()[source], major) {
		return p
	}
	return othersIndex()[majorKey{source, major}]
}

// sections reads gz, a gzipped wire.File, in order, and calls read with the
// decoder at the schemas of each provider: those of Providers, with major "",
// then those of Majors. read decodes the value or skips it, and returns false
// to stop reading.
func sections(gz []byte, read func(source, major string, dec *json.Decoder) (bool, error)) error {
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		return err
	}
	dec := json.NewDecoder(zr)
	_, err = entries(dec, func(key string) (bool, error) {
		switch key {
		case "providers":
			return entries(dec, func(source string) (bool, error) { return read(source, "", dec) })
		case "majors":
			return entries(dec, func(source string) (bool, error) {
				return entries(dec, func(major string) (bool, error) { return read(source, major, dec) })
			})
		default:
			return true, skip(dec)
		}
	})
	return err
}

// skip reads the next value of dec.
func skip(dec *json.Decoder) error {
	var v json.RawMessage
	return dec.Decode(&v)
}

// entries reads a JSON object from dec and calls entry with the decoder at
// the value of each key, which entry reads. It stops, and returns false, when
// entry does.
func entries(dec *json.Decoder, entry func(key string) (bool, error)) (bool, error) {
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return false, fmt.Errorf("want an object, got %v: %w", t, err)
	}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return false, err
		}
		key, _ := t.(string)
		if more, err := entry(key); err != nil || !more {
			return false, err
		}
	}
	_, err := dec.Token()
	return err == nil, err
}

// Preload indexes the schemas of the pinned versions, which the first lookup
// of a process does otherwise, so a caller can index them while it does other
// work.
func Preload() {
	go othersIndex()
	pinned()
}

// lookup returns the schema of typ in the provider with the given source
// ("hashicorp/aws") at major (providerAt). typ is a resource
// ("aws_s3_bucket") or a data source ("data.aws_ami").
func lookup(source, typ string, major int) (*Resource, bool) {
	if source == BuiltinSource {
		r, ok := builtins[typ]
		return r, ok
	}
	p := providerAt(source, major)
	if p == nil {
		return nil, false
	}
	l, ok := p.types[typ]
	if !ok {
		return nil, false
	}
	r := l.resource()
	return r, r != nil
}

// Majors returns the majors of the embedded schemas of the provider with the
// given source ("hashicorp/aws"), in order, none for a provider with none.
func Majors(source string) []int {
	p := pinned()[source]
	if p == nil {
		return nil
	}
	out := append([]int{majorOf(p.version)}, otherMajors()[source]...)
	slices.Sort(out)
	return out
}

// ResourceTypes returns, sorted, the resource types (not the data sources)
// of the embedded schema of the provider with the given source at major, a
// major of Majors; none for a provider with no embedded schema.
func ResourceTypes(source string, major int) []string {
	p := providerAt(source, major)
	if p == nil {
		return nil
	}
	var out []string
	for typ := range p.types {
		if !strings.HasPrefix(typ, "data.") {
			out = append(out, typ)
		}
	}
	slices.Sort(out)
	return out
}

// majorOf is the major of version, 0 when it has none.
func majorOf(version string) int {
	m, _ := strconv.Atoi(strings.SplitN(version, ".", 2)[0])
	return m
}

// LockFile is the .terraform.lock.hcl that terraform init writes for the
// versions of the embedded schemas, from which a root module's provider majors
// are read as those of the embedded schemas.
func LockFile() []byte {
	providers := pinned()
	var b strings.Builder
	for _, source := range slices.Sorted(maps.Keys(providers)) {
		fmt.Fprintf(&b, "provider \"registry.terraform.io/%s\" {\n  version = %q\n}\n\n", source, providers[source].version)
	}
	return []byte(b.String())
}

// ProviderVersions returns the version versions.tf pins of each provider it
// embeds the schemas of, by source ("hashicorp/aws").
func ProviderVersions() map[string]string {
	out := map[string]string{}
	for source, p := range pinned() {
		out[source] = p.version
	}
	return out
}

// ProviderVersion returns the version versions.tf pins of the provider with
// the given source ("hashicorp/aws"), "" for a provider with none.
func ProviderVersion(source string) string {
	if p, ok := pinned()[source]; ok {
		return p.version
	}
	return ""
}

// MajorVersion returns the version of the embedded schema of the provider
// with the given source ("hashicorp/aws") at major, a major of Majors: the
// pin of versions.tf, or the release schema_majors names; "" for another.
func MajorVersion(source string, major int) string {
	if p := pinned()[source]; p != nil && majorOf(p.version) == major {
		return p.version
	}
	for _, v := range versionsFile().majors[source] {
		if majorOf(v) == major {
			return v
		}
	}
	return ""
}

// LookupType returns the schema of typ in the provider its prefix names:
// "aws_s3_bucket" and "data.aws_ami" in hashicorp/aws, "terraform_data" in the
// builtin provider. The pseudo types terraform.module, terraform.output and
// terraform.variable are found under their own names. It is the schema of
// the given major of the provider (facts.Select), and that of the version
// versions.tf pins for 0, an unknown major, or a major the scanner does not
// embed: the attributes such a unit writes decode as the pinned version
// types them, and those it omits read unknown unless a fact row names that
// major.
func LookupType(typ string, major int) (*Resource, bool) {
	source, ok := sourceOf(typ)
	if !ok {
		return nil, false
	}
	return lookup(source, typ, major)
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

// TypeMajors returns the majors LookupType reads typ at: each embedded major of
// its provider (Majors), or 0 alone for a type of the builtin provider or of a
// provider with no embedded schema.
func TypeMajors(typ string) []int {
	source, ok := sourceOf(typ)
	if !ok || source == BuiltinSource {
		return []int{0}
	}
	if majors := Majors(source); len(majors) > 0 {
		return majors
	}
	return []int{0}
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

// FromAccount reports whether attribute attr of typ at major (LookupType),
// when an instance does not configure it, may be what its provider fills from
// the account or the region rather than from what the instance configures, as
// the vpc_id of a security
// group that writes none is the default VPC's: an Optional and Computed
// attribute that does not identify the instance (Identifies). A name the
// provider generates is the instance's own, not the account's: an attribute
// with a <attr>_prefix beside it, such as the name of an aws_security_group or
// an aws_sqs_queue, which the provider makes unique or from the prefix, and
// that prefix, which it derives from the name.
func FromAccount(typ string, major int, attr string) bool {
	r, ok := LookupType(typ, major)
	if !ok {
		return false
	}
	attrs := r.Block.Attributes
	a := attrs[attr]
	if a == nil || !a.Optional || !a.Computed || Identifies(typ, major, attr) {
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

// Names reports whether a known string of attribute attr of typ may name an
// instance of typ, so that an equal string in another resource is a candidate
// link to it: an attribute that identifies it, or the attribute the
// configuration sets to its own name (selfName). The parts of an identity
// that name a parent, such as resource_group_name, and the names of other
// things, such as parameter_group_name, are not its name. A candidate only
// adds to what may be linked.
func Names(typ string, major int, attr string) bool {
	return Identifies(typ, major, attr) || selfName(typ, major) == attr
}

// selfName is the attribute of typ that holds the name the configuration
// gives an instance: the first of name, identifier, <last>_name and
// <last>_identifier, <last> being the last word of the type, that is a string
// the configuration may set and is not sensitive, or else the one such
// attribute <x> with a <x>_prefix sibling, the pattern of a name the provider
// generates from a prefix (bucket of aws_s3_bucket, key_name of aws_key_pair).
// Another attribute named for the type is the instance's content or another
// instance, as the policy of aws_vpc_endpoint_policy, the member of
// google_project_iam_member or the virtual_machine_id of
// azurerm_mssql_virtual_machine, which the schema does not tell from a name;
// an identity schema tells it (Identifies). "" when there is none.
func selfName(typ string, major int) string {
	r, ok := LookupType(typ, major)
	if !ok {
		return ""
	}
	last := typ[strings.LastIndex(typ, "_")+1:]
	named := func(attr string) bool {
		a := r.Block.Attributes[attr]
		return a != nil && !a.Sensitive && a.ImpliedType() == cty.String && (a.Required || a.Optional)
	}
	for _, attr := range []string{"name", "identifier", last + "_name", last + "_identifier"} {
		if named(attr) {
			return attr
		}
	}
	// The one attribute with a <x>_prefix sibling.
	prefixed := ""
	for attr := range r.Block.Attributes {
		if named(attr) && named(attr+"_prefix") {
			if prefixed != "" {
				return ""
			}
			prefixed = attr
		}
	}
	return prefixed
}

// Identifies reports whether attribute attr of typ identifies an instance of
// typ at major, as LookupType names types and reads majors: id, a string only
// the provider sets, such as an arn, but not the output of terraform_data, of
// any type, which copies its input, or the one attribute of the block that the
// type's identity schema requires for import, as name for aws_iam_role. A
// major whose schema has no identity, as aws 5, takes it from the newest
// major whose schema has one, when that attribute is in its block too: what
// identifies an instance does not change with the provider's major. A type
// with no schema is identified by its id only.
func Identifies(typ string, major int, attr string) bool {
	if attr == "id" {
		return true
	}
	r, ok := LookupType(typ, major)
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
	id := identityAttribute(typ, major, r)
	return id != "" && id == attr
}

// identityAttribute is the one attribute of the block of r, typ at major,
// that the identity schema of typ requires for import, "" when there is none
// or more than one. The identity is that of r, or else that of the newest
// major of typ that has one, read against the block of that major.
func identityAttribute(typ string, major int, r *Resource) string {
	idr := r
	if r.Identity == nil {
		idr = nil
		majors := TypeMajors(typ)
		for i := len(majors) - 1; i >= 0; i-- {
			if o, ok := LookupType(typ, majors[i]); ok && majors[i] != major && o.Identity != nil {
				idr = o
				break
			}
		}
		if idr == nil {
			return ""
		}
	}
	// Identity attributes that are not in the block, such as account_id and
	// region on most aws types, come from the provider configuration.
	required := ""
	for name, ia := range idr.Identity.Attributes {
		if !ia.Required || idr.Block.Attributes[name] == nil {
			continue
		}
		if required != "" {
			return ""
		}
		required = name
	}
	if r.Block.Attributes[required] == nil {
		return ""
	}
	return required
}
