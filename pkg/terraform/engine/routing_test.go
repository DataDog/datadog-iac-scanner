/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package tfengine

import (
	"path/filepath"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/engine"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/stretchr/testify/require"
)

func TestNewFindingRouting_IndexesRootCallersOnly(t *testing.T) {
	repo := t.TempDir()
	files := model.FileMetadatas{
		{FilePath: filepath.Join(repo, "stack", "main.tf")},
		{FilePath: filepath.Join(repo, "modules", "app", "main.tf"), ModuleCallChain: "stack/main.tf|module.app"},
		nil,
	}
	routing := newFindingRouting(nil, nil, files, repo, nil)
	require.Len(t, routing.callers, 1)
	require.Contains(t, routing.callers, "stack/main.tf")
}

// openIngressRule fires once per ingress block open to the internet, mirroring
// the shape of production rules such as unknown_port_exposed_to_internet: one
// result per violating block of a resource, not one per resource.
func TestFindingRouting_ResolvesOnlyScannedRepositoryCallSites(t *testing.T) {
	repo, outside := t.TempDir(), t.TempDir()
	cache := filepath.Join(repo, ".cache", "modules")
	external := func(path string) bool { return pathWithinRoot(path, cache) }
	caller := "stack/main.tf"
	files := model.FileMetadatas{
		{FilePath: filepath.Join(repo, caller)},
		{FilePath: filepath.Join(cache, "main.tf")},
		{FilePath: filepath.Join(outside, "main.tf")},
	}
	for _, predicate := range []func(string) bool{nil, external} {
		routing := newFindingRouting(nil, nil, files, repo, predicate)
		for _, tc := range []struct {
			name string
			file string
			call string
			want bool
		}{
			{name: "scanned caller", file: filepath.Join(outside, "resource.tf"), call: caller, want: true},
			{name: "unscanned caller", file: filepath.Join(outside, "resource.tf"), call: "absent/main.tf"},
			{name: "escaping caller", file: filepath.Join(outside, "resource.tf"), call: "../outside/main.tf"},
			{name: "absolute caller", file: filepath.Join(outside, "resource.tf"), call: filepath.Join(outside, "main.tf")},
			{name: "unreached file", file: filepath.Join(outside, "resource.tf")},
			{name: "ordinary repository finding", file: filepath.Join(repo, caller), want: true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				v := model.Vulnerability{FileName: tc.file, Line: 20}
				if tc.call != "" {
					v.ModuleAttribution = &model.ModuleAttribution{CallSite: model.SourceLocation{Filename: tc.call, LineStart: 3}}
				}
				_, ok := routing.resolveLocation(&v)
				require.Equal(t, tc.want, ok)
				require.Equal(t, tc.file, v.FileName, "detected location and identity are preserved")
				require.Equal(t, 20, v.Line)
				if tc.want && tc.call != "" {
					require.Equal(t, &model.SourceLocation{
						Filename: caller, LineStart: 3, LineEnd: 3, ColumnStart: 1, ColumnEnd: 2,
					}, v.ReportLocation)
				} else {
					require.Nil(t, v.ReportLocation)
				}
			})
		}
	}
	// A finding without module attribution keeps the location its platform
	// gave it, a Kustomize root entry say.
	routing := newFindingRouting(nil, nil, files, repo, external)
	entry := &model.SourceLocation{Filename: "overlays/dev/kustomization.yaml", LineStart: 4}
	kept := model.Vulnerability{FileName: filepath.Join(repo, caller), ReportLocation: entry}
	_, ok := routing.resolveLocation(&kept)
	require.True(t, ok)
	require.Same(t, entry, kept.ReportLocation)

	// A cache inside the checkout still cannot act as a scanned caller.
	v := model.Vulnerability{ModuleAttribution: &model.ModuleAttribution{
		CallSite: model.SourceLocation{Filename: ".cache/modules/main.tf"},
	}}
	_, ok = routing.resolveLocation(&v)
	require.False(t, ok)
}

// One base line rendered by two kustomizations is two findings that both
// survive compaction and storage.
func TestExpandModuleFindings_NoExtrasUnchanged(t *testing.T) {
	vulns := []model.Vulnerability{{FileID: "primary", QueryName: "rule-a"}}
	got := expandModuleFindings(vulns, nil, nil)
	require.Equal(t, vulns, got)
}

func TestExpandModuleFindings_ClonesPerExtraCaller(t *testing.T) {
	primaryID := "primary\x00stack-a|module.app\x00this"
	extraID := "extra\x00stack-b|module.app\x00this"
	extras := map[string][]extraCallerInfo{
		primaryID: {{callChain: "stack-b|module.app", docID: extraID}},
	}
	path := model.SourcePath{{Key: "resource"}, {Key: "aws_s3_bucket"}, {Key: "this"}}
	primary := &model.ResourceOccurrence{DocumentID: "primary", StructuralPath: path}
	extra := &model.ResourceOccurrence{DocumentID: "extra", StructuralPath: path}
	vulns := []model.Vulnerability{{
		FileID:              primaryID,
		FileName:            "modules/app/main.tf",
		Line:                5,
		QueryName:           "rule-a",
		ResourceOccurrences: []*model.ResourceOccurrence{primary},
	}}
	got := expandModuleFindings(vulns, extras, engine.DocumentOccurrenceIndex{extraID: {extra}})
	require.Len(t, got, 2)
	require.Equal(t, primaryID, got[0].FileID)
	require.Equal(t, extraID, got[1].FileID)
	require.Equal(t, "stack-b|module.app", got[1].ModuleCallChain)
	require.Equal(t, got[0].Line, got[1].Line)
	require.Equal(t, got[0].FileName, got[1].FileName)
	require.Equal(t, got[0].QueryName, got[1].QueryName)
	require.Equal(t, []*model.ResourceOccurrence{primary}, got[0].ResourceOccurrences)
	require.Equal(t, []*model.ResourceOccurrence{extra}, got[1].ResourceOccurrences)
}
