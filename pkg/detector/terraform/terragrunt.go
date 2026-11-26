/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package terraform

import (
	"context"
	"path/filepath"

	"github.com/DataDog/datadog-iac-scanner/pkg/detector"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
)

// detectUnitLine locates a finding on the translation of a Terragrunt unit:
// the key is searched in the translation's text, and the line found is mapped
// to the file that sets it (the unit file, or one it reads) through the line
// table. ok is false when the translation does not hold the key.
func (d *DetectKindLine) detectUnitLine(
	ctx context.Context, file *model.FileMetadata, searchKey string, outputLines int,
) (model.VulnerabilityLines, bool) {
	tr := file.TerragruntTranslation
	// The unit file's path is not a directory, so no real file can have this
	// name and share its cache entry.
	virtual := &model.FileMetadata{
		FilePath:     filepath.Join(file.FilePath, tr.FileName),
		Kind:         file.Kind,
		OriginalData: tr.Text,
	}
	found := d.DetectLine(ctx, virtual, searchKey, outputLines)
	if found.Line < 1 {
		return model.VulnerabilityLines{}, false
	}
	mapping, ok := tr.Lines.LookupOrAnchor(found.Line)
	if !ok {
		return model.VulnerabilityLines{}, false
	}
	target := file
	if name := mapping.Real.Filename; name != "" && name != file.FilePath {
		inc, has := tr.Included[name]
		if !has {
			return model.VulnerabilityLines{}, false
		}
		target = &model.FileMetadata{FilePath: name, Kind: file.Kind, OriginalData: inc.Content}
	}
	lines := target.Lines()
	line := mapping.Real.LineStart
	if line < 1 || line > len(lines) {
		return model.VulnerabilityLines{}, false
	}
	got := syntheticVulnerabilityLines(line, lines)
	got.Line = line
	got.VulnLines = detector.GetAdjacentVulnLines(line-1, outputLines, lines)
	got.ResolvedFile = target.FilePath
	got.FileSource = lines
	return got, true
}
