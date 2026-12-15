/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package config

import (
	"github.com/zclconf/go-cty/cty"

	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/unit"
)

// standsFor reports whether the address a of the configuration's unit is b or,
// with an unknown key, stands for b.
func standsFor(a, b unit.Addr) bool {
	if a.Mode != b.Mode || a.Type != b.Type || a.Name != b.Name || len(a.Module) != len(b.Module) || !keyStandsFor(a.Key, b.Key) {
		return false
	}
	for i := range a.Module {
		if a.Module[i].Name != b.Module[i].Name || !keyStandsFor(a.Module[i].Key, b.Module[i].Key) {
			return false
		}
	}
	return true
}

func keyStandsFor(a, b *cty.Value) bool {
	switch {
	case a == nil || b == nil:
		return a == nil && b == nil
	case !a.IsKnown():
		return true
	}
	return a.RawEquals(*b)
}
