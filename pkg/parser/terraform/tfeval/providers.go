/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package tfeval

import (
	"context"

	"github.com/DataDog/datadog-iac-scanner/pkg/ctyutil"
	tfaddress "github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/address"
	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
)

// ProviderConfig holds an evaluated Terraform provider block for legacy root
// document projection.
type ProviderConfig struct {
	Name          string
	Alias         string
	DefinedIn     string
	DefLine       int
	Attributes    map[string]cty.Value
	DynamicCounts DynamicCounts
	documentScope *documentScope
	Body          *hclsyntax.Body
	Scope         *ModuleScope
}

// ProviderToDocument renders an evaluated provider block into the document
// shape rules read under `doc.provider.<name>`.
func ProviderToDocument(ctx context.Context, p *ProviderConfig) map[string]interface{} {
	if p == nil {
		return nil
	}
	r := &ResolvedResource{
		Type:          p.Name,
		Name:          p.Alias,
		Attributes:    p.Attributes,
		DynamicCounts: p.DynamicCounts,
		documentScope: p.documentScope,
		Body:          p.Body,
		Scope:         p.Scope,
		DefinedIn:     p.DefinedIn,
		DefLine:       p.DefLine,
	}
	return AttributesToDocumentWithContext(ctx, r)
}

func hasProviderBlocks(bodies []*hclsyntax.Body) bool {
	for _, body := range bodies {
		for _, block := range body.Blocks {
			if block.Type == tfaddress.KindProvider && len(block.Labels) >= 1 && block.Labels[0] != "" {
				return true
			}
		}
	}
	return false
}

// evalRawFileProviderBlocks evaluates every written provider block in bodies
// without cross-file override merging so legacy document projection preserves
// both evaluated expressions and per-file attribution/suppression provenance.
func (e *Evaluator) evalRawFileProviderBlocks(
	ctx context.Context,
	bodies []*hclsyntax.Body,
	evalCtx *hcl.EvalContext,
	scope *ModuleScope,
) []*ProviderConfig {
	var raw []*hclsyntax.Block
	for _, body := range bodies {
		for _, block := range body.Blocks {
			if block.Type == tfaddress.KindProvider && len(block.Labels) >= 1 && block.Labels[0] != "" {
				raw = append(raw, block)
			}
		}
	}
	if len(raw) == 0 {
		return nil
	}
	out := make([]*ProviderConfig, 0, len(raw))
	for _, block := range raw {
		views := e.fileViews(ctx, evalCtx, block.Body, scope.fileInputs)
		state := &bodyState{dynamic: &dynamicRecorder{}}
		state.setFileInputs(views)
		attrs := e.evalBodyWith(ctx, block.Body, evalCtx, nil, state)
		alias := ""
		if v, ok := attrs["alias"]; ok {
			alias, _ = ctyutil.ConcreteString(v)
		}
		out = append(out, &ProviderConfig{
			Name:          block.Labels[0],
			Alias:         alias,
			DefinedIn:     block.TypeRange.Filename,
			DefLine:       block.TypeRange.Start.Line,
			Attributes:    attrs,
			DynamicCounts: state.dynamic.counts,
			documentScope: state.document,
			Body:          block.Body,
			Scope:         scope,
		})
	}
	return out
}
