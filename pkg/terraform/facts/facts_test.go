/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package facts

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/zclconf/go-cty/cty"
)

// TestParse reads the rows of the input data of the terraform_policy library,
// and refuses a row that does not hold with an error that names it: the rows
// are data of the rules, which a scan is given.
func TestParse(t *testing.T) {
	for _, data := range []string{`{}`, `{"other": 1}`} {
		table, err := Parse([]byte(data))
		require.NoError(t, err, data)
		assert.Empty(t, table, data)
	}
	table, err := Parse([]byte(`{"terraform_facts": [
		{"types": ["aws_s3_bucket_acl", "aws_s3_bucket_versioning"], "path": "expected_bucket_owner", "value": null, "majors": [6]},
		{"types": ["aws_ebs_volume"], "path": "encrypted", "unknown": true, "majors": [6], "reason": "the region decides it"},
		{"types": ["aws_security_group"], "path": "ingress.protocol", "required": true, "majors": [6], "reason": "refused without it"}
	]}`))
	require.NoError(t, err)
	assert.Len(t, table, 4)
	assert.True(t, table.Has("aws_s3_bucket_versioning", "expected_bucket_owner", 6))
	assert.True(t, table.Has("aws_security_group", "ingress.protocol", 6))
	assert.False(t, table.Has("aws_ebs_volume", "encrypted", 5))
	for name, row := range map[string]string{
		"a field rows do not have":       `{"types": ["aws_ebs_volume"], "path": "encrypted", "value": true, "majors": [6], "default": true}`,
		"a type with no schema":          `{"types": ["aws_nothing"], "path": "x", "value": null, "majors": [6]}`,
		"a provider with no schema":      `{"provider": "hashicorp/nothing", "path": "tags", "value": null, "majors": [6]}`,
		"a Required attribute":           `{"types": ["aws_s3_bucket_acl"], "path": "bucket", "value": "b", "majors": [6]}`,
		"a value of another type":        `{"types": ["aws_ebs_volume"], "path": "encrypted", "value": "yes", "majors": [6]}`,
		"no major":                       `{"types": ["aws_ebs_volume"], "path": "encrypted", "value": true}`,
		"no value":                       `{"types": ["aws_ebs_volume"], "path": "encrypted", "majors": [6]}`,
		"an unknown row with a value":    `{"types": ["aws_ebs_volume"], "path": "encrypted", "unknown": true, "value": true, "majors": [6], "reason": "r"}`,
		"an unknown row with no reason":  `{"types": ["aws_ebs_volume"], "path": "encrypted", "unknown": true, "majors": [6]}`,
		"a required top-level attribute": `{"types": ["aws_ebs_volume"], "path": "encrypted", "required": true, "majors": [6], "reason": "r"}`,
		"a type Terraform plans":         `{"types": ["terraform_data"], "path": "input", "value": null, "majors": [1]}`,
		"a condition on no sibling":      `{"types": ["aws_ebs_volume"], "path": "encrypted", "value": true, "majors": [6], "when": {"nothing": 1}}`,
	} {
		_, err := Parse([]byte(`{"terraform_facts": [` + row + `]}`))
		assert.Error(t, err, name)
	}
}

// TestApplyPartlyUnknownCondition leaves an omitted attribute unknown when
// the sibling a condition of its row reads holds an unknown value.
func TestApplyPartlyUnknownCondition(t *testing.T) {
	table, err := Parse([]byte(`{"terraform_facts": [
		{"types": ["aws_security_group"], "path": "revoke_rules_on_delete", "value": false, "majors": [6], "when": {"tags": {"k": "v"}}}
	]}`))
	require.NoError(t, err)
	attrs := map[string]cty.Value{
		"revoke_rules_on_delete": cty.NullVal(cty.Bool),
		"tags":                   cty.MapVal(map[string]cty.Value{"k": cty.UnknownVal(cty.String)}),
	}
	table.ApplyAttrs("aws_security_group", 6, attrs)
	assert.False(t, attrs["revoke_rules_on_delete"].IsKnown())
}
