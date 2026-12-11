/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package tfengine

import (
	"sync"
	"sync/atomic"
	"testing"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/stretchr/testify/require"
)

// Plans load their roots concurrently, from the scan's services: each root
// and set of plan variables is evaluated once, and every load gets that
// evaluation, a failed one included.
func TestPlanHCLRootsLoadEvaluatesEachKeyOnce(t *testing.T) {
	var roots planHCLRoots
	keys := []string{
		planHCLRootKey("/repo/app", "vars-1"),
		planHCLRootKey("/repo/app", "vars-2"),
		planHCLRootKey("/repo/other", "vars-1"),
	}
	evaluations := make(map[string]*atomic.Int32, len(keys))
	for _, key := range keys {
		evaluations[key] = &atomic.Int32{}
	}
	results := make([][]*hclRootEdges, len(keys))
	var wg sync.WaitGroup
	for i, key := range keys {
		results[i] = make([]*hclRootEdges, 16)
		for j := range results[i] {
			wg.Add(1)
			go func() {
				defer wg.Done()
				results[i][j] = roots.load(key, func() *hclRootEdges {
					evaluations[key].Add(1)
					if key == keys[2] {
						return nil
					}
					return &hclRootEdges{declared: map[string]bool{key: true}}
				})
			}()
		}
	}
	wg.Wait()
	for i, key := range keys {
		require.Equal(t, int32(1), evaluations[key].Load(), key)
		for _, got := range results[i] {
			require.Same(t, results[i][0], got, key)
		}
	}
	require.NotSame(t, results[0][0], results[1][0], "other plan variables are another evaluation")
	require.Nil(t, results[2][0], "a root that cannot be built on stays so")
}

// Only a reference to the block itself, at most indexed then followed by
// attributes, is plain: a conditional, a function call, a template or a splat
// may be possible for another reason than the block's unknown count.
func TestPlainBlockReference(t *testing.T) {
	for _, tc := range []struct {
		expr, block, key string
		plain            bool
	}{
		{expr: `aws_network_acl.database[0].id`, block: "aws_network_acl.database", key: "[0]", plain: true},
		{expr: `aws_s3_bucket.b["logs"].arn`, block: "aws_s3_bucket.b", key: `["logs"]`, plain: true},
		{expr: `aws_subnet.s[count.index].id`, block: "aws_subnet.s", plain: true},
		{expr: `aws_subnet.s.id`, block: "aws_subnet.s", plain: true},
		{expr: `(aws_subnet.s[0].id)`, block: "aws_subnet.s", key: "[0]", plain: true},
		{expr: `[aws_security_group.g[0].id]`, block: "aws_security_group.g", key: "[0]", plain: true},
		{expr: `data.aws_ami.a[0].id`, block: "data.aws_ami.a", key: "[0]", plain: true},
		{expr: `aws_subnet.other[0].id`, block: "aws_subnet.s"},
		{expr: `var.on ? aws_subnet.s[0].id : null`, block: "aws_subnet.s"},
		{expr: `try(aws_subnet.s[0].id, null)`, block: "aws_subnet.s"},
		{expr: `"${aws_subnet.s[0].id}-x"`, block: "aws_subnet.s"},
		{expr: `aws_subnet.s[*].id`, block: "aws_subnet.s"},
		{expr: `[aws_subnet.s[0].id, aws_subnet.s[1].id]`, block: "aws_subnet.s"},
		{expr: `aws_subnet.s[0].tags["Name"]`, block: "aws_subnet.s"},
	} {
		t.Run(tc.expr, func(t *testing.T) {
			expr, diags := hclsyntax.ParseExpression([]byte(tc.expr), "", hcl.InitialPos)
			require.False(t, diags.HasErrors())
			key, plain := plainBlockReference(expr, tc.block)
			require.Equal(t, tc.plain, plain)
			require.Equal(t, tc.key, key)
		})
	}
}
