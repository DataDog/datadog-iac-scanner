/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package engine

import (
	"testing"

	"github.com/open-policy-agent/opa/v1/ast"
)

const singleDocLib = `package generic.common

import rego.v1

valid_key(obj, key) if {
	_ = obj[key]
	not is_null(obj[key])
}

some_doc_has(t) if {
	some doc in input.document
	doc.resource[t]
}

calls_reader(t) if {
	some_doc_has(t)
}

refs_by_doc contains [t, n] if {
	some doc in input.document
	some t, byName in doc.resource
	some n, _ in byName
}

has_ref(t, n) if {
	[t, n] in refs_by_doc
}
`

func TestRuleSingleDoc(t *testing.T) {
	lib := ast.MustParseModuleWithOpts(singleDocLib, ast.ParserOptions{RegoVersion: ast.RegoV1})
	cases := []struct {
		name, rule string
		want       bool
	}{
		{"reads its document, calls a pure helper", `package datadog
import rego.v1
import data.generic.common as common_lib
DatadogPolicy contains result if {
	resource := input.document[i].resource.aws_s3_bucket[name]
	not common_lib.valid_key(resource, "logging")
	result := {"documentId": input.document[i].id, "resourceType": "aws_s3_bucket", "resourceName": name, "searchKey": name}
}`, true},
		{"calls a helper that loops over documents", `package datadog
import rego.v1
import data.generic.common as common_lib
DatadogPolicy contains result if {
	resource := input.document[i].resource.aws_s3_bucket[name]
	not common_lib.some_doc_has("aws_s3_bucket_logging")
	result := {"documentId": input.document[i].id, "resourceType": "aws_s3_bucket", "resourceName": name, "searchKey": name}
}`, false},
		{"calls a helper that calls one that loops over documents", `package datadog
import rego.v1
import data.generic.common as common_lib
DatadogPolicy contains result if {
	resource := input.document[i].resource.aws_s3_bucket[name]
	not common_lib.calls_reader("aws_s3_bucket_logging")
	result := {"documentId": input.document[i].id, "resourceType": "aws_s3_bucket", "resourceName": name, "searchKey": name}
}`, false},
		{"calls a helper that reads a sibling rule built from all documents", `package datadog
import rego.v1
import data.generic.common as common_lib
DatadogPolicy contains result if {
	resource := input.document[i].resource.aws_s3_bucket[name]
	not common_lib.has_ref("aws_s3_bucket_logging", name)
	result := {"documentId": input.document[i].id, "resourceType": "aws_s3_bucket", "resourceName": name, "searchKey": name}
}`, false},
		{"documentId from elsewhere", `package datadog
import rego.v1
DatadogPolicy contains result if {
	resource := input.document[i].resource.aws_s3_bucket[name]
	not resource.logging
	result := {"documentId": resource.doc, "resourceType": "aws_s3_bucket", "resourceName": name, "searchKey": name}
}`, false},
		{"two documents", `package datadog
import rego.v1
DatadogPolicy contains result if {
	resource := input.document[i].resource.aws_s3_bucket[name]
	input.document[j].resource.aws_s3_bucket_logging[_].bucket == name
	result := {"documentId": input.document[i].id, "resourceType": "aws_s3_bucket", "resourceName": name, "searchKey": name}
}`, false},
		{"helper rule reads input", `package datadog
import rego.v1
buckets contains b if { some d in input.document; b := d.resource.aws_s3_bucket[_] }
DatadogPolicy contains result if {
	resource := input.document[i].resource.aws_s3_bucket[name]
	count(buckets) > 1
	result := {"documentId": input.document[i].id, "resourceType": "aws_s3_bucket", "resourceName": name, "searchKey": name}
}`, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			mod := ast.MustParseModuleWithOpts(c.rule, ast.ParserOptions{RegoVersion: ast.RegoV1})
			if got := ruleSingleDoc("", mod, []*ast.Module{lib}); got != c.want {
				t.Fatalf("ruleSingleDoc = %v, want %v", got, c.want)
			}
		})
	}
}
