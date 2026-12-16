/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package config

import (
	"maps"
	"slices"
	"sort"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"

	"github.com/DataDog/datadog-iac-scanner/pkg/tfpath"
)

// overrideFiles lists the override files that changed block, tfeval's
// effective block, in the order Terraform applies them: by name. tfeval keeps
// the range of each argument and nested block it merges, so an item written
// in another file than the declaration's comes from an override.
func overrideFiles(block *hclsyntax.Block) []string {
	decl := block.TypeRange.Filename
	files := map[string]bool{}
	for _, a := range block.Body.Attributes {
		files[a.SrcRange.Filename] = true
	}
	for _, b := range block.Body.Blocks {
		files[b.TypeRange.Filename] = true
	}
	var out []string
	for f := range files {
		if f != decl && tfpath.IsOverrideFile(f) {
			out = append(out, f)
		}
	}
	sort.Strings(out)
	return out
}

// mergedBody is base with override applied, as Terraform merges an override
// file into a resource or data block: each argument of override replaces
// base's, and the nested blocks of a type override writes, by itself or
// through a dynamic block, replace every block of that type in base.
type mergedBody struct {
	base, override hcl.Body
}

func (b mergedBody) Content(s *hcl.BodySchema) (*hcl.BodyContent, hcl.Diagnostics) {
	base, diags := b.base.Content(s)
	override, more := b.override.Content(optional(s))
	return mergeContent(base, override), append(diags, more...)
}

func (b mergedBody) PartialContent(s *hcl.BodySchema) (*hcl.BodyContent, hcl.Body, hcl.Diagnostics) {
	base, baseRest, diags := b.base.PartialContent(s)
	override, overrideRest, more := b.override.PartialContent(optional(s))
	return mergeContent(base, override), mergedBody{baseRest, overrideRest}, append(diags, more...)
}

func (b mergedBody) JustAttributes() (hcl.Attributes, hcl.Diagnostics) {
	base, diags := b.base.JustAttributes()
	override, more := b.override.JustAttributes()
	out := maps.Clone(base)
	if out == nil {
		out = hcl.Attributes{}
	}
	maps.Copy(out, override)
	return out, append(diags, more...)
}

func (b mergedBody) MissingItemRange() hcl.Range { return b.base.MissingItemRange() }

// optional is s without required arguments: an override writes only what it
// changes.
func optional(s *hcl.BodySchema) *hcl.BodySchema {
	out := &hcl.BodySchema{Attributes: slices.Clone(s.Attributes), Blocks: s.Blocks}
	for i := range out.Attributes {
		out.Attributes[i].Required = false
	}
	return out
}

func mergeContent(base, override *hcl.BodyContent) *hcl.BodyContent {
	if base == nil {
		base = &hcl.BodyContent{}
	}
	if override == nil {
		override = &hcl.BodyContent{}
	}
	out := &hcl.BodyContent{Attributes: hcl.Attributes{}, MissingItemRange: base.MissingItemRange}
	maps.Copy(out.Attributes, base.Attributes)
	maps.Copy(out.Attributes, override.Attributes)
	replaced := map[string]bool{}
	for _, blk := range override.Blocks {
		replaced[generatedType(blk)] = true
	}
	for _, blk := range base.Blocks {
		if !replaced[generatedType(blk)] {
			out.Blocks = append(out.Blocks, blk)
		}
	}
	out.Blocks = append(out.Blocks, override.Blocks...)
	return out
}

// generatedType is the type of the blocks blk gives: its label for a dynamic
// block.
func generatedType(blk *hcl.Block) string {
	if blk.Type == dynamicType && len(blk.Labels) > 0 {
		return blk.Labels[0]
	}
	return blk.Type
}
