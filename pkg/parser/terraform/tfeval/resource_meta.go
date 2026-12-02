/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package tfeval

import (
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/address"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/resourcemeta"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/unknownval"
	"github.com/zclconf/go-cty/cty"
)

// unknownIndex is the partial form of an instance key that is not known.
var unknownIndex = "[" + string(unknownval.PartialRune) + "]"

// metaTarget describes the instance of r for its _dd_meta object. The address
// is local to the declaring module instance: the type, the name and the
// instance key of the resource. The module call chain is not part of it. An
// unknown key is written as the partial rune rather than left out.
//
// The existence of the instance is unknown when its own count or for_each is
// unknown, or when an enclosing module call's is. Two callers whose content is
// equal therefore differ only when that existence differs, which is a
// difference a rule must see.
func metaTarget(r *ResolvedResource) resourcemeta.Target {
	t := resourcemeta.Target{Data: r.Data, Type: r.Type, Name: ResourceBaseName(r.Name)}
	for i := range r.CallChain {
		if call := &r.CallChain[i]; call.InstanceKey != cty.NilVal {
			if _, ok := address.FormatIndexKey(call.InstanceKey); !ok {
				t.Unknown = true
			}
		}
	}
	if len(r.CallChain) == 0 && r.ModuleAddress != "" {
		// The chain is not recorded, so the enclosing calls cannot be checked
		// and the instance is taken as unknown.
		t.Unknown = true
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
	// The locals are those of the module declaring the resource: a local
	// reference names what that module's local is written as.
	var locals resourcemeta.Locals
	if r.Scope != nil {
		locals = resourcemeta.Locals(r.Scope.Locals)
	}
	doc[unknownval.MetaKey] = resourcemeta.BuildIn(r.Body, metaTarget(r), locals)
}
