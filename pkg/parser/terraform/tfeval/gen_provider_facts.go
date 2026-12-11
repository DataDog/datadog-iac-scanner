//go:build ignore

/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
// gen_provider_facts writes provider_schemas.json.gz, the attribute types of
// every resource and data source of the providers schemagen/versions.tf pins
// (hashicorp/aws, google, azurerm and kubernetes), from the output of
// `terraform providers schema -json`.
//
// Usage:
//
//	go run ./pkg/parser/terraform/tfeval/gen_provider_facts.go \
//	  -schema /path/to/providers-schema.json \
//	  -out pkg/parser/terraform/tfeval/provider_schemas.json.gz
package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"sort"

	tfjson "github.com/hashicorp/terraform-json"
	"github.com/zclconf/go-cty/cty"
)

// The providers whose schemas the scanner types attributes by.
var providers = []string{
	"registry.terraform.io/hashicorp/aws",
	"registry.terraform.io/hashicorp/google",
	"registry.terraform.io/hashicorp/azurerm",
	"registry.terraform.io/hashicorp/kubernetes",
}

func main() {
	schemaPath := flag.String("schema", "", "path to `terraform providers schema -json` output")
	outPath := flag.String("out", "pkg/parser/terraform/tfeval/provider_schemas.json.gz", "output file")
	flag.Parse()
	if *schemaPath == "" {
		fmt.Fprintln(os.Stderr, "-schema is required")
		os.Exit(2)
	}
	raw, err := os.ReadFile(*schemaPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "read schema: %v\n", err)
		os.Exit(1)
	}
	var schemas tfjson.ProviderSchemas
	if err := json.Unmarshal(raw, &schemas); err != nil {
		fmt.Fprintf(os.Stderr, "unmarshal schema: %v\n", err)
		os.Exit(1)
	}

	out := map[string]any{}
	for _, p := range providers {
		ps := schemas.Schemas[p]
		if ps == nil {
			fmt.Fprintf(os.Stderr, "schema for %s missing\n", p)
			os.Exit(1)
		}
		for name, s := range ps.ResourceSchemas {
			out[name] = blockSpec(s.Block)
		}
		for name, s := range ps.DataSourceSchemas {
			out["data."+name] = blockSpec(s.Block)
		}
	}
	keys := make([]string, 0, len(out))
	for k := range out {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	// encoding/json sorts map keys, so the output is deterministic.
	body, err := json.Marshal(out)
	if err != nil {
		fmt.Fprintf(os.Stderr, "marshal: %v\n", err)
		os.Exit(1)
	}
	// The gzip header carries no name or timestamp, so equal input gives equal bytes.
	var buf bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if _, err := zw.Write(body); err != nil {
		fmt.Fprintf(os.Stderr, "gzip: %v\n", err)
		os.Exit(1)
	}
	if err := zw.Close(); err != nil {
		fmt.Fprintf(os.Stderr, "gzip: %v\n", err)
		os.Exit(1)
	}
	if err := os.WriteFile(*outPath, buf.Bytes(), 0o600); err != nil {
		fmt.Fprintf(os.Stderr, "write %s: %v\n", *outPath, err)
		os.Exit(1)
	}
	fmt.Printf("%d schemas, %d bytes\n", len(keys), buf.Len())
}

// blockSpec encodes a schema block as {"a": {attr: type}, "b": {block: spec}},
// a nested block also holding "n", its nesting mode, when it is a list or set
// ("l") or a map ("m") of blocks.
func blockSpec(blk *tfjson.SchemaBlock) map[string]any {
	out := map[string]any{}
	if blk == nil {
		return out
	}
	attrs := map[string]any{}
	for name, a := range blk.Attributes {
		if a == nil {
			continue
		}
		if a.AttributeNestedType != nil {
			attrs[name] = nestedSpec(a.AttributeNestedType)
			continue
		}
		attrs[name] = typeSpec(a.AttributeType)
	}
	blocks := map[string]any{}
	for name, nb := range blk.NestedBlocks {
		if nb == nil || nb.Block == nil {
			continue
		}
		spec := blockSpec(nb.Block)
		switch nb.NestingMode {
		case tfjson.SchemaNestingModeList, tfjson.SchemaNestingModeSet:
			spec["n"] = "l"
		case tfjson.SchemaNestingModeMap:
			spec["n"] = "m"
		}
		blocks[name] = spec
	}
	if len(attrs) > 0 {
		out["a"] = attrs
	}
	if len(blocks) > 0 {
		out["b"] = blocks
	}
	return out
}

// typeSpec encodes a cty type as a primitive code ("s", "n", "b"), "d" for a
// dynamic type, ["l", element] for a list or set, ["m", element] for a map, or
// ["o", {attr: type}] for an object.
func typeSpec(t cty.Type) any {
	switch {
	case t == cty.String:
		return "s"
	case t == cty.Number:
		return "n"
	case t == cty.Bool:
		return "b"
	case t.IsListType() || t.IsSetType():
		return []any{"l", typeSpec(t.ElementType())}
	case t.IsMapType():
		return []any{"m", typeSpec(t.ElementType())}
	case t.IsObjectType():
		attrs := map[string]any{}
		for name, at := range t.AttributeTypes() {
			attrs[name] = typeSpec(at)
		}
		return []any{"o", attrs}
	default:
		return "d"
	}
}

// nestedSpec encodes a nested attribute type: an object, or a list, set or
// map of objects.
func nestedSpec(n *tfjson.SchemaNestedAttributeType) any {
	attrs := map[string]any{}
	for name, a := range n.Attributes {
		if a == nil {
			continue
		}
		if a.AttributeNestedType != nil {
			attrs[name] = nestedSpec(a.AttributeNestedType)
			continue
		}
		attrs[name] = typeSpec(a.AttributeType)
	}
	obj := []any{"o", attrs}
	switch n.NestingMode {
	case tfjson.SchemaNestingModeList, tfjson.SchemaNestingModeSet:
		return []any{"l", obj}
	case tfjson.SchemaNestingModeMap:
		return []any{"m", obj}
	default:
		return obj
	}
}
