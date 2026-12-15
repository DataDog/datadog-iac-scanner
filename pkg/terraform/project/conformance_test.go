/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package project

import (
	"github.com/open-policy-agent/opa/v1/ast"

	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/unit"
)

// Payload is the document of u, Value(u), as Go values.
func Payload(u *unit.Unit) map[string]any {
	v, err := Value(u)
	if err != nil {
		panic(err)
	}
	doc, _ := jsonOf(ast.NewTerm(v)).(map[string]any)
	return doc
}
