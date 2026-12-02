/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package provider

import (
	"slices"

	"github.com/DataDog/datadog-iac-scanner/pkg/model"
)

// ExtractedPath holds the local scan paths and a map from extracted or fetched
// directory paths (such as resolved remote Terraform modules) to their
// canonical source metadata.
type ExtractedPath struct {
	Path          []string
	ExtractionMap map[string]model.ExtractedPathObject
}

// GetSources wraps local scan paths into an ExtractedPath with an empty
// ExtractionMap ready for remote module provenance entries.
func GetSources(source []string) ExtractedPath {
	return ExtractedPath{
		Path:          slices.Clone(source),
		ExtractionMap: make(map[string]model.ExtractedPathObject),
	}
}
