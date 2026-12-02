/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package tfeval

import (
	"context"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/unknownval"
	"github.com/stretchr/testify/require"
)

// Test_ResourceMetaResolvesLocalsOfItsModule: a local reference is resolved
// through the locals of the module declaring the resource, on the evaluated
// path, and the reference of a child module's resource names the child's own
// address.
func Test_ResourceMetaResolvesLocalsOfItsModule(t *testing.T) {
	prev := unknownval.Enabled.Load()
	unknownval.Enabled.Store(true)
	t.Cleanup(func() { unknownval.Enabled.Store(prev) })

	root := t.TempDir()
	writeModule(t, root, "child", map[string]string{
		"main.tf": `
locals {
  sg_ids = [aws_security_group.a.id]
}
resource "aws_security_group" "a" {}
resource "aws_instance" "i" {
  vpc_security_group_ids = local.sg_ids
}
`,
	})
	stack := writeModule(t, root, "stack", map[string]string{
		"main.tf": `
module "c" {
  source = "../child"
}
`,
	})
	e := New()
	resources, _, _, err := e.EvaluateModule(context.Background(), stack, nil)
	require.NoError(t, err)
	found := false
	for _, r := range resources {
		if r.Type != "aws_instance" {
			continue
		}
		found = true
		doc := AttributesToDocument(&r)
		meta := doc[unknownval.MetaKey].(map[string]interface{})
		refs := meta["references"].(map[string]interface{})
		list := refs["vpc_security_group_ids"].([]interface{})
		require.Len(t, list, 1)
		entry := list[0].(map[string]interface{})
		require.Equal(t, "aws_security_group.a", entry["address"])
		require.Equal(t, "id", entry["attr"])
	}
	require.True(t, found, "aws_instance not evaluated")
}
