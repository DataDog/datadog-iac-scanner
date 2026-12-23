/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package project

import (
	"maps"

	"github.com/zclconf/go-cty/cty"

	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/schema"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/unit"
)

// tagging is how a provider adds the tags of its configuration to those of a
// resource: in the attribute merged, which the provider sets to the tags
// of the resource, own, merged over the map at path of its configuration.
// owns are the names own may have, the first the schema of a type has.
type tagging struct {
	own, merged string
	owns        []string
	path        []string
	// added are tags the provider adds too, unless its configuration sets
	// off to false.
	added map[string]any
	off   string
	// emptyUnknown is set when the provider plans a tag whose value is
	// empty as unknown: the merged map wholly when the resource's own tags
	// hold one, that key alone when a default tag that the resource does not
	// set does.
	emptyUnknown bool
}

// taggings are the providers that add tags of their configuration: the AWS
// provider's default_tags, and Google Cloud's default_labels and attribution
// label.
var taggings = map[string]tagging{
	"registry.terraform.io/hashicorp/aws": {
		owns: []string{"tags"}, merged: "tags_all", path: []string{"default_tags", "tags"}, emptyUnknown: true,
	},
	"registry.terraform.io/hashicorp/google": {
		owns: []string{"labels", "resource_labels"}, merged: "effective_labels", path: []string{"default_labels"},
		added: map[string]any{"goog-terraform-provisioned": "true"}, off: "add_terraform_attribution_label",
	},
}

// effectiveTags sets computed.effective_tags, and its mask, for inst of the
// schema b: the tags the resource has once its provider adds its own. A plan
// has them in the merged attribute, which is wholly unknown as soon as one tag
// of the resource is, and may have a tag the provider adds unknown alone. A
// configuration has them unknown there, so they are merged from the
// provider's configuration (unit.Instance.ProviderConfig) as the provider
// does, with an unknown per tag; they are unknown when the configuration is,
// and when the AWS provider ignores tags of it (ignore_tags), which the
// merged attribute lacks. A type whose tags are tag blocks has them unknown.
// A type of another provider has its own tags, or its labels, and a type
// whose provider adds none at its major, its own (a Google Cloud type before
// 5, its labels); a type with neither has no key. No tags is an empty map.
func effectiveTags(inst *unit.Instance, b *schema.Block, computed, unknowns map[string]any) {
	t, blocks, ok := taggingOf(inst.Provider, b)
	if blocks {
		unknowns["effective_tags"] = true
	}
	if blocks || !ok {
		return
	}
	tags, mask := t.tags(inst)
	if mask == true {
		unknowns["effective_tags"] = true
		return
	}
	computed["effective_tags"] = tags
	if mask != nil {
		unknowns["effective_tags"] = mask
	}
}

// taggingOf is how the provider source adds tags to a type of schema b, ok
// when the type has effective tags: own is the first of the provider's owns
// b has, and merged is dropped when b lacks it. blocks is set when its tags
// are tag blocks, which give no map.
func taggingOf(source string, b *schema.Block) (t tagging, blocks, ok bool) {
	if b.Blocks["tag"] != nil && b.Attributes["tags"] == nil {
		return tagging{}, true, true
	}
	t, tagged := taggings[source]
	if !tagged {
		t = tagging{owns: []string{"tags", "labels"}}
	}
	for _, name := range t.owns {
		if b.Attributes[name] != nil {
			t.own = name
			break
		}
	}
	if b.Attributes[t.merged] == nil {
		// Before 5, a Google Cloud type's tags are network tags, not labels.
		t = tagging{own: t.own}
	}
	return t, false, t.own != "" || t.merged != ""
}

// TagAttribute is the attribute of schema b, a type of the provider source,
// that holds the tags of its configuration (tags, labels, resource_labels),
// or "" when its tags are tag blocks or it has none.
func TagAttribute(source string, b *schema.Block) string {
	t, blocks, _ := taggingOf(source, b)
	if blocks {
		return ""
	}
	return t.own
}

// tags are the effective tags of inst under t, with their mask.
func (t *tagging) tags(inst *unit.Instance) (tags map[string]any, mask any) {
	if t.merged != "" {
		if merged := at(inst.Value, []string{t.merged}); merged.IsKnown() || inst.ProviderConfig == cty.NilVal {
			return tagsOf(merged)
		}
	}
	own, ownMask := tagsOf(at(inst.Value, []string{t.own}))
	if t.merged == "" || ownMask == true {
		return own, ownMask
	}
	cfg := inst.ProviderConfig
	if !cfg.IsWhollyKnown() || t.path[0] == "default_tags" && hasArgument(cfg, "ignore_tags") {
		return nil, true
	}
	return t.merge(cfg, own, ownMask)
}

// merge merges own, the tags of a resource with their mask, over those the
// provider configured by cfg adds.
func (t *tagging) merge(cfg cty.Value, own map[string]any, ownMask any) (tags map[string]any, mask any) {
	tags, masks := map[string]any{}, map[string]any{}
	if t.off == "" || !hasArgument(cfg, t.off) || !cfg.GetAttr(t.off).RawEquals(cty.False) {
		maps.Copy(tags, t.added)
	}
	defaults, _ := tagsOf(at(cfg, t.path))
	for _, v := range own {
		if t.emptyUnknown && v == "" {
			return nil, true
		}
	}
	maps.Copy(tags, defaults)
	maps.Copy(tags, own)
	for k, v := range defaults {
		if _, set := own[k]; t.emptyUnknown && v == "" && !set {
			delete(tags, k)
			masks[k] = true
		}
	}
	if m, ok := ownMask.(map[string]any); ok {
		for k := range m {
			delete(tags, k)
			masks[k] = true
		}
	}
	return tags, maskOf(masks)
}

// tagsOf is the payload of v, a map of tags, and its mask: an empty map for a
// null one.
func tagsOf(v cty.Value) (tags map[string]any, mask any) {
	out, mask := convert(v)
	if mask == true {
		return nil, true
	}
	if tags, _ = out.(map[string]any); tags == nil {
		tags = map[string]any{}
	}
	return tags, mask
}

// at is the value at the attribute names path of v, a provider configuration
// in which a block is an object, or a tuple of objects when it is written more
// than once; null when it is not there.
func at(v cty.Value, path []string) cty.Value {
	for _, name := range path {
		if v.Type().IsTupleType() && v.LengthInt() == 1 {
			v = v.Index(cty.NumberIntVal(0))
		}
		if !hasArgument(v, name) {
			return cty.NullVal(cty.DynamicPseudoType)
		}
		v = v.GetAttr(name)
	}
	return v
}

// hasArgument reports whether the configuration object v sets name.
func hasArgument(v cty.Value, name string) bool {
	return v.Type().IsObjectType() && v.Type().HasAttribute(name) && !v.GetAttr(name).IsNull()
}
