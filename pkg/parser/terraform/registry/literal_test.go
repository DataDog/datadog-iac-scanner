/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package registry

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/zclconf/go-cty/cty"
)

func TestLiterals(t *testing.T) {
	for _, tc := range []struct {
		hcl  cty.Value
		json interface{}
	}{
		{cty.StringVal("logs"), "logs"},
		{cty.NumberIntVal(8080), float64(8080)},
		{cty.NumberFloatVal(0.5), 0.5},
		{cty.True, true},
	} {
		h, ok := Literal(tc.hcl)
		require.True(t, ok)
		j, ok := JSONLiteral(tc.json)
		require.True(t, ok)
		require.Equal(t, h, j)
	}
	_, ok := Literal(cty.UnknownVal(cty.String))
	require.False(t, ok)
	_, ok = JSONLiteral(map[string]interface{}{})
	require.False(t, ok)
}
