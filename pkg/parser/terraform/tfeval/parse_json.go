/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package tfeval

import (
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/jsonhcl"
	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
)

// jsonConfigSchema lists the top-level blocks of a .tf.json file the evaluator reads.
var jsonConfigSchema = jsonhcl.Schema

// parseJSONAsHCLBody reads a .tf.json file as an hclsyntax body.
func parseJSONAsHCLBody(src []byte, filename string) (*hclsyntax.Body, bool) {
	return jsonhcl.ParseBody(src, filename)
}

func jsonBlockToHCL(block *hcl.Block, src []byte) *hclsyntax.Block {
	return jsonhcl.Block(block, src)
}

func jsonBodyToHCL(body hcl.Body, src []byte, defRange hcl.Range) *hclsyntax.Body {
	return jsonhcl.Body(body, src, defRange)
}

func jsonExprToHCL(expr hcl.Expression, src []byte) hclsyntax.Expression {
	return jsonhcl.Expr(expr, src)
}
