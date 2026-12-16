/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package project

import (
	"strings"

	"github.com/zclconf/go-cty/cty"

	"github.com/DataDog/datadog-iac-scanner/pkg/parser/jsonfilter"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/schema"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/unit"
)

// unitIndex is what the derived keys of an instance read of the rest of its
// unit: the instances by address, the gaps and the settled types.
type unitIndex struct {
	byAddr             map[string]*unit.Instance
	gaps, settledTypes map[string]bool
}

// valuesIncomplete reports whether the values of the instances of typ may be
// incomplete, as scoped.rego reads _incomplete.types: typ is a gap, or "*" is
// and typ is not settled.
func (idx *unitIndex) valuesIncomplete(typ string) bool {
	return idx.gaps[typ] || idx.gaps["*"] && !idx.settledTypes[typ]
}

// derive sets the keys of computed, and their masks in unknowns, that the
// unit gives inst, a resource or data source of the schema b. The keys are
// values Terraform has in another form than the rules read, or not in the
// plan at all, each computed alike from a plan and a configuration: the
// policy documents of policyDocs, the tags of effectiveTags, the
// filter_expr of filterExpr, and the provisioners of a managed resource: a
// list of the arguments of each, with its type.
func derive(inst *unit.Instance, b *schema.Block, idx *unitIndex, computed, unknowns map[string]any) {
	if !inst.Value.IsKnown() || inst.Value.IsNull() {
		return
	}
	policyDocs(inst, b, idx, computed, unknowns)
	effectiveTags(inst, b, computed, unknowns)
	filterExpr(inst, computed, unknowns)
	if len(inst.Provisioners) > 0 {
		var list, masks []any
		for _, p := range inst.Provisioners {
			args, mask := convert(p.Value)
			obj, _ := args.(map[string]any)
			obj["type"] = p.Type
			list, masks = append(list, obj), append(masks, mask)
		}
		computed["provisioners"] = list
		if m := wrapList(masks, any(false), anyList); m != nil {
			unknowns["provisioners"] = m
		}
	}
}

// filterPatterns are the attributes of the types whose value is a CloudWatch
// Logs filter pattern.
var filterPatterns = map[string]string{logMetricFilter: "pattern"}

// filterExpr sets computed.filter_expr to the tree of the JSON filter
// pattern of inst (jsonfilter.ParseExpr), when it is a known string; a plan
// that drifts from the schema may hold another kind. It is unknown when the
// pattern is, and absent when the pattern is not a JSON filter pattern.
func filterExpr(inst *unit.Instance, computed, unknowns map[string]any) {
	name, ok := filterPatterns[inst.Addr.TypeKey()]
	if !ok {
		return
	}
	switch v := at(inst.Value, []string{name}); {
	case !v.IsKnown():
		unknowns["filter_expr"] = true
	case !v.IsNull() && v.Type() == cty.String:
		if expr, ok := jsonfilter.ParseExpr(v.AsString()); ok {
			computed["filter_expr"] = expr
		}
	}
}

// ComputedKeys returns the keys of computed derive may give an instance of
// typ, a resource type or data.<type>, by the schema of its type: what a rule
// may read under computed, at the version the scanner pins. A type without a
// schema has none.
func ComputedKeys(typ string) []string {
	res, ok := schema.LookupType(typ, 0)
	if !ok {
		return nil
	}
	b := res.Block
	var keys []string
	for _, name := range policyAttributes {
		if a := b.Attributes[name]; a != nil && a.ImpliedType() == cty.String {
			keys = append(keys, name+"_doc")
		}
	}
	name := strings.TrimPrefix(typ, "data.")
	t, tagged := taggings[schema.ProviderAddress(name)]
	blocks := typ == autoscalingGroup
	if blocks || tagged && b.Attributes[t.merged] != nil || b.Attributes["tags"] != nil || b.Attributes["labels"] != nil {
		keys = append(keys, "effective_tags")
	}
	if _, ok := filterPatterns[typ]; ok {
		keys = append(keys, "filter_expr")
	}
	if !strings.HasPrefix(typ, "data.") {
		keys = append(keys, "provisioners")
	}
	return keys
}
