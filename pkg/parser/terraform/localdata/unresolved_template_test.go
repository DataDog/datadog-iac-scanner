/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package localdata

import (
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/partial"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/unknownval"
	"github.com/stretchr/testify/require"
)

// A policy field counts as unresolved in legacy text, as sentinel text before
// finalizing, and as a partly known string holding PartialRune after it.
func TestUnresolvedTemplate(t *testing.T) {
	require.True(t, unresolvedTemplate("${var.x}"))
	require.True(t, unresolvedTemplate(partial.Open+"var.x"+partial.Close))
	require.True(t, unresolvedTemplate("arn:"+string(unknownval.PartialRune)))
	require.False(t, unresolvedTemplate("arn:aws:s3:::bucket"))
	require.False(t, unresolvedTemplate("Allow"))
}
