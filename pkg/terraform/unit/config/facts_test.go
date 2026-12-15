/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package config

import (
	"strings"

	"github.com/zclconf/go-cty/cty"
)

// attrAt returns the attribute at the dotted path of names in v, an object,
// and false when an object on its way is null, unknown or lacks it.
func attrAt(v cty.Value, path string) (cty.Value, bool) {
	for _, name := range strings.Split(path, ".") {
		if !v.IsKnown() || v.IsNull() || !v.Type().IsObjectType() || !v.Type().HasAttribute(name) {
			return cty.NilVal, false
		}
		v = v.GetAttr(name)
	}
	return v, true
}
