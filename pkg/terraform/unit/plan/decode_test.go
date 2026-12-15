/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package plan

import (
	"testing"
)

func TestDecodeRejectsOtherFormats(t *testing.T) {
	if _, err := Decode([]byte(`{"format_version":"2.0","planned_values":{}}`)); err == nil {
		t.Fatal("format 2.0 was accepted")
	}
}

// TestDecodeRejectsNullEntries checks that a list of the plan that holds null
// is an error, not a panic. Terraform never writes one, and fuzzing the decoder
// found a resource of null that it dereferenced.
func TestDecodeRejectsNullEntries(t *testing.T) {
	rows := []struct {
		name, plan string
	}{
		{
			name: "null resource",
			plan: `{"format_version":"1.0","planned_values":{"root_module":{"resources":[null]}}}`,
		},
		{
			name: "null resource change",
			plan: `{"format_version":"1.0","planned_values":{},"resource_changes":[null]}`,
		},
		{
			name: "null child module",
			plan: `{"format_version":"1.0","planned_values":{"root_module":{"child_modules":[null]}}}`,
		},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			if _, err := Decode([]byte(r.plan)); err == nil {
				t.Error("a null entry was accepted, want an error")
			}
		})
	}
}
