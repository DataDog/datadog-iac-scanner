/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

// Command gen writes providers.json.gz, the schemas of the providers pinned in
// versions.tf and of the other majors its schema_majors local names, from
// `terraform providers schema -json`. It runs the terraform
// version pinned there and needs network access to download the providers.
//
// It does nothing when the output records the digest of its sources (see
// wire.Digest), so `go generate` stays cheap; -force regenerates anyway. Use
// `make provider-schemas` after a change to the sources.
package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	tfjson "github.com/hashicorp/terraform-json"

	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/schema/wire"
)

const (
	registryHost = "registry.terraform.io/"
	dirPerm      = 0o750
	filePerm     = 0o600
)

func main() {
	versionsPath := flag.String("versions", "versions.tf", "the file that pins the providers and the terraform version")
	outPath := flag.String("out", "providers.json.gz", "the gzipped JSON file to write")
	tfBin := flag.String("terraform", "terraform", "the terraform binary")
	force := flag.Bool("force", false, "regenerate even when the output matches versions.tf")
	work := flag.String("work", "", "directory terraform runs in; a new temporary one when empty")
	flag.Parse()

	if err := run(*versionsPath, *outPath, *tfBin, *work, *force); err != nil {
		fmt.Fprintf(os.Stderr, "gen: %v\n", err)
		os.Exit(1)
	}
}

func run(versionsPath, outPath, tfBin, work string, force bool) error {
	pins, err := os.ReadFile(versionsPath) //nolint:gosec // the generator reads the file its flag names
	if err != nil {
		return err
	}
	digest, err := wire.Digest(filepath.Dir(versionsPath))
	if err != nil {
		return err
	}
	if !force {
		if prev, err := readFile(outPath); err == nil && prev.SourcesSHA256 == digest {
			return nil
		}
	}

	dir := work
	if dir == "" {
		if dir, err = os.MkdirTemp("", "provider-schemas-"); err != nil {
			return err
		}
		defer func() { _ = os.RemoveAll(dir) }()
	}
	tfVersion, providers, err := schemasOf(tfBin, filepath.Join(dir, "pinned"), pins)
	if err != nil {
		return err
	}
	file := &wire.File{
		TerraformVersion: tfVersion,
		SourcesSHA256:    digest,
		Providers:        providers,
		Majors:           map[string]map[string]*wire.Provider{},
	}
	if err := addMajors(tfBin, dir, pins, file); err != nil {
		return err
	}
	return writeFile(outPath, file)
}

// majorPins is the configuration that pins source at version, with the
// terraform version required.
const majorPins = "terraform {\n  required_version = %q\n  required_providers {\n    p = {\n      source  = %q\n      version = %q\n" +
	"    }\n  }\n}\n"

// addMajors adds to file the schemas of the other majors pins names, each
// generated in its own directory under dir.
func addMajors(tfBin, dir string, pins []byte, file *wire.File) error {
	majors, required, err := wire.OtherMajors(pins)
	if err != nil {
		return err
	}
	for source, versions := range majors {
		for _, v := range versions {
			major, _, _ := strings.Cut(v, ".")
			body := fmt.Sprintf(majorPins, required, source, v)
			_, ps, err := schemasOf(tfBin, filepath.Join(dir, strings.ReplaceAll(source, "/", "_")+"_"+major), []byte(body))
			if err != nil {
				return err
			}
			if ps[source] == nil || file.Providers[source] == nil || ps[source].Version != v {
				return fmt.Errorf("%s %s: no schema at that version, or no pin of the provider", source, v)
			}
			if file.Majors[source] == nil {
				file.Majors[source] = map[string]*wire.Provider{}
			}
			file.Majors[source][major] = ps[source]
		}
	}
	return nil
}

// schemasOf initializes the configuration body in dir and returns the
// terraform version and the schemas of its providers, by address without the
// registry host.
func schemasOf(tfBin, dir string, body []byte) (tfVersion string, providers map[string]*wire.Provider, err error) {
	if err := os.MkdirAll(dir, dirPerm); err != nil { //nolint:gosec // a directory under the work directory
		return "", nil, err
	}
	if err := os.WriteFile(filepath.Join(dir, "versions.tf"), body, filePerm); err != nil { //nolint:gosec // dir is under the work directory
		return "", nil, err
	}
	if _, err := terraform(tfBin, dir, "init", "-input=false", "-no-color"); err != nil {
		return "", nil, err
	}
	tfVersion, providerVersions, err := versionInfo(tfBin, dir)
	if err != nil {
		return "", nil, err
	}
	raw, err := providersSchema(tfBin, dir)
	if err != nil {
		return "", nil, err
	}
	var schemas tfjson.ProviderSchemas
	if err := json.Unmarshal(raw, &schemas); err != nil {
		return "", nil, fmt.Errorf("decode providers schema: %w", err)
	}
	out := map[string]*wire.Provider{}
	for addr, ps := range schemas.Schemas {
		out[strings.TrimPrefix(addr, registryHost)] = convertProvider(ps, providerVersions[addr])
	}
	return tfVersion, out, nil
}

// terraform runs the binary in dir and returns its standard output.
func terraform(bin, dir string, args ...string) ([]byte, error) {
	cmd := exec.Command(bin, args...) //nolint:gosec // bin is the terraform binary the flag names
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "TF_IN_AUTOMATION=1")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("terraform %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return out, nil
}

// providersSchema runs `terraform providers schema -json`. Terraform starts
// every provider plugin at once and a plugin sometimes fails its handshake under
// that load, which is not in the schema, so the command is retried.
func providersSchema(bin, dir string) ([]byte, error) {
	const attempts = 6
	var err error
	for i := range attempts {
		var raw []byte
		raw, err = terraform(bin, dir, "providers", "schema", "-json", "-no-color")
		if err == nil {
			return raw, nil
		}
		time.Sleep(time.Duration(i+1) * 2 * time.Second)
	}
	return nil, err
}

// versionInfo returns the terraform version and the provider versions that
// `terraform version -json` reports after init, keyed by provider address.
func versionInfo(bin, dir string) (tfVersion string, providerVersions map[string]string, err error) {
	raw, err := terraform(bin, dir, "version", "-json")
	if err != nil {
		return "", nil, err
	}
	var v struct {
		TerraformVersion  string            `json:"terraform_version"`
		ProviderSelection map[string]string `json:"provider_selections"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		return "", nil, fmt.Errorf("decode terraform version: %w", err)
	}
	return v.TerraformVersion, v.ProviderSelection, nil
}

// convertProvider keeps what the scanner reads from one provider's schemas.
func convertProvider(ps *tfjson.ProviderSchema, version string) *wire.Provider {
	p := &wire.Provider{
		Version:     version,
		Resources:   map[string]*wire.Resource{},
		DataSources: map[string]*wire.Resource{},
	}
	for name, s := range ps.ResourceSchemas {
		r := &wire.Resource{Block: convertBlock(s.Block)}
		if id := ps.ResourceIdentitySchemas[name]; id != nil {
			r.Identity = convertIdentity(id)
		}
		p.Resources[name] = r
	}
	for name, s := range ps.DataSourceSchemas {
		p.DataSources[name] = &wire.Resource{Block: convertBlock(s.Block)}
	}
	return p
}

func convertIdentity(id *tfjson.IdentitySchema) *wire.Identity {
	out := &wire.Identity{Attributes: map[string]*wire.IdentityAttribute{}}
	for name, a := range id.Attributes {
		if a != nil {
			out.Attributes[name] = &wire.IdentityAttribute{
				Type:     &a.IdentityType,
				Required: a.RequiredForImport,
				Optional: a.OptionalForImport,
			}
		}
	}
	return out
}

func convertBlock(b *tfjson.SchemaBlock) *wire.Block {
	out := &wire.Block{Attributes: map[string]*wire.Attribute{}, Blocks: map[string]*wire.NestedBlock{}}
	if b == nil {
		return out
	}
	for name, a := range b.Attributes {
		if a != nil {
			out.Attributes[name] = convertAttribute(a)
		}
	}
	for name, nb := range b.NestedBlocks {
		if nb != nil && nb.Block != nil {
			out.Blocks[name] = &wire.NestedBlock{Nesting: string(nb.NestingMode), Block: convertBlock(nb.Block)}
		}
	}
	return out
}

func convertAttribute(a *tfjson.SchemaAttribute) *wire.Attribute {
	out := &wire.Attribute{
		Required:  a.Required,
		Optional:  a.Optional,
		Computed:  a.Computed,
		Sensitive: a.Sensitive,
		WriteOnly: a.WriteOnly,
	}
	if a.AttributeNestedType != nil {
		out.Nested = convertNested(a.AttributeNestedType)
	} else {
		out.Type = &a.AttributeType
	}
	return out
}

func convertNested(n *tfjson.SchemaNestedAttributeType) *wire.Nested {
	out := &wire.Nested{Nesting: string(n.NestingMode), Attributes: map[string]*wire.Attribute{}}
	for name, a := range n.Attributes {
		if a != nil {
			out.Attributes[name] = convertAttribute(a)
		}
	}
	return out
}

// readFile decodes an existing output file.
func readFile(path string) (*wire.File, error) {
	f, err := os.Open(path) //nolint:gosec // the output file the flag names
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	zr, err := gzip.NewReader(f)
	if err != nil {
		return nil, err
	}
	defer func() { _ = zr.Close() }()
	var file wire.File
	if err := json.NewDecoder(zr).Decode(&file); err != nil {
		return nil, err
	}
	return &file, nil
}

// writeFile writes file as gzipped JSON. encoding/json sorts map keys and the
// gzip header carries no name or time, so equal input gives equal bytes.
func writeFile(path string, file *wire.File) error {
	body, err := json.Marshal(file)
	if err != nil {
		return err
	}
	var buf bytes.Buffer
	zw, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return err
	}
	if _, err := zw.Write(body); err != nil {
		return err
	}
	if err := zw.Close(); err != nil {
		return err
	}
	if err := os.WriteFile(path, buf.Bytes(), filePerm); err != nil {
		return err
	}
	fmt.Printf("%d providers, %d bytes\n", len(file.Providers), buf.Len())
	return nil
}
