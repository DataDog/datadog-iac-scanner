/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package tfeval

import (
	"strings"

	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/address"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/resourcemeta"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/unknownval"
	"github.com/zclconf/go-cty/cty"
)

// unknownIndex is the partial form of an instance key that is not known.
var unknownIndex = "[" + string(unknownval.PartialRune) + "]"

// metaTarget describes the instance of r for its _dd_meta object. Module
// segments and the instance key follow PartialAddress, except that an unknown
// key is written as the partial rune rather than left out.
func metaTarget(r *ResolvedResource) resourcemeta.Target {
	t := resourcemeta.Target{Data: r.Data, Type: r.Type, Name: ResourceBaseName(r.Name)}
	var module strings.Builder
	for i := range r.CallChain {
		call := &r.CallChain[i]
		if i > 0 {
			module.WriteByte('.')
		}
		module.WriteString("module." + call.ModuleName)
		if call.InstanceKey != cty.NilVal {
			if key, ok := address.FormatIndexKey(call.InstanceKey); ok {
				module.WriteString(key)
			} else {
				module.WriteString(unknownIndex)
				t.Unknown = true
			}
		}
	}
	t.Module = module.String()
	if len(r.CallChain) == 0 && r.ModuleAddress != "" {
		// The chain is not recorded, so the module is known only by its address.
		t.Module, t.Unknown = r.ModuleAddress, true
	}
	switch {
	case r.InstanceKey != cty.NilVal:
		if key, ok := address.FormatIndexKey(r.InstanceKey); ok {
			t.Index = key
		} else {
			t.Index, t.Unknown = unknownIndex, true
		}
	case r.Body != nil && (r.Body.Attributes["count"] != nil || r.Body.Attributes["for_each"] != nil):
		t.Index, t.Unknown = unknownIndex, true
	}
	return t
}

// attachResourceMeta adds _dd_meta to the evaluated document doc of r. It runs
// after the sentinel text is finalized, so the object holds only markers.
func attachResourceMeta(doc map[string]interface{}, r *ResolvedResource) {
	if !unknownval.Enabled.Load() {
		return
	}
	doc[unknownval.MetaKey] = resourcemeta.Build(r.Body, metaTarget(r))
}
