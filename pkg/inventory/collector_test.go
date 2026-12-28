/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package inventory

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/platforms"

	"github.com/stretchr/testify/require"
	"github.com/xeipuuv/gojsonschema"
)

func testMetadata() *Metadata {
	return &Metadata{
		ScanID:           "scan",
		ScannerVersion:   "development",
		ScannedAt:        time.Date(2026, 11, 19, 10, 0, 0, 0, time.FixedZone("CET", 3600)),
		Repository:       Repository{URL: "https://example.invalid/repo.git", CommitSHA: "abc", Branch: "main"},
		PlatformsScanned: []string{"terraform", "kubernetes", "terraform"},
	}
}

// requireValid checks inv against the published schema.
func requireValid(t *testing.T, inv *Inventory) {
	t.Helper()
	doc, err := json.Marshal(inv)
	require.NoError(t, err)
	result, err := gojsonschema.Validate(gojsonschema.NewBytesLoader(Schema), gojsonschema.NewBytesLoader(doc))
	require.NoError(t, err)
	require.Truef(t, result.Valid(), "schema errors: %v", result.Errors())
}

func TestBuildEmpty(t *testing.T) {
	inv := NewCollector(t.TempDir()).Build(testMetadata())

	require.Equal(t, SchemaVersion, inv.SchemaVersion)
	require.Equal(t, StatusComplete, inv.Status)
	require.Equal(t, time.UTC, inv.ScannedAt.Location())
	require.Equal(t, []string{"kubernetes", "terraform"}, inv.PlatformsScanned)
	requireValid(t, inv)

	doc, err := json.Marshal(inv)
	require.NoError(t, err)
	var raw map[string]any
	require.NoError(t, json.Unmarshal(doc, &raw))
	for _, key := range []string{"files", "unresolved_sources", "resources", "finding_links"} {
		require.Equalf(t, []any{}, raw[key], "%s must be an empty list, not null", key)
	}
}

func TestRecordFileMergesAttempts(t *testing.T) {
	tests := []struct {
		name     string
		attempts [][3]string // platform, status, reason
		want     File
	}{
		{
			name:     "one success wins over failures",
			attempts: [][3]string{{"kubernetes", FileFailed, "parse_error"}, {"kubernetes", FileScanned, ""}},
			want:     File{Path: "a.yaml", Platform: "kubernetes", Status: FileScanned},
		},
		{
			name:     "failures keep the first reason in sort order",
			attempts: [][3]string{{"", FileFailed, "parse_error"}, {"", FileFailed, "no_documents"}},
			want:     File{Path: "a.yaml", Status: FileFailed, Reason: "no_documents"},
		},
		{
			name:     "a known platform replaces an unknown one",
			attempts: [][3]string{{"", FileFailed, "parse_error"}, {"dockercompose", FileFailed, "parse_error"}},
			want:     File{Path: "a.yaml", Platform: "dockercompose", Status: FileFailed, Reason: "parse_error"},
		},
		{
			name:     "a scanned file has no reason",
			attempts: [][3]string{{"kubernetes", FileScanned, "ignored"}},
			want:     File{Path: "a.yaml", Platform: "kubernetes", Status: FileScanned},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Both orders give the same outcome.
			for _, reversed := range []bool{false, true} {
				c := NewCollector(t.TempDir())
				for i := range tt.attempts {
					a := tt.attempts[i]
					if reversed {
						a = tt.attempts[len(tt.attempts)-1-i]
					}
					c.RecordFile("a.yaml", a[0], a[1], a[2])
				}
				inv := c.Build(testMetadata())
				require.Equal(t, []File{tt.want}, inv.Files)
			}
		})
	}
}

func TestBuildStatus(t *testing.T) {
	c := NewCollector(t.TempDir())
	c.RecordFile("main.tf", "terraform", FileScanned, "")
	require.Equal(t, StatusComplete, c.Build(testMetadata()).Status)

	c = NewCollector(t.TempDir())
	c.RecordFile("main.tf", "terraform", FileScanned, "")
	c.AddUnresolvedSource(UnresolvedSource{Platform: "terraform", Source: "git::https://example.invalid/m.git", Reason: "git_repo_not_found"})
	inv := c.Build(testMetadata())
	require.Equal(t, StatusPartial, inv.Status)
	require.Zero(t, inv.Stats.FilesFailed)

	c = NewCollector(t.TempDir())
	c.RecordFile("broken.yaml", "", FileFailed, "parse_error")
	inv = c.Build(testMetadata())
	require.Equal(t, StatusPartial, inv.Status)
	require.Equal(t, 1, inv.Stats.FilesFailed)
}

func TestBuildIsFinal(t *testing.T) {
	c := NewCollector(t.TempDir())
	var second *model.ResourceOccurrence
	for _, line := range []int{1, 8} {
		o := &model.ResourceOccurrence{ResourcePath: "v1/ConfigMap//cm", Platform: platforms.Kubernetes, ResourceType: "ConfigMap",
			ResourceName: "cm", File: "k8s/dup.yaml", Source: model.ResourceLocation{Start: model.ResourceLine{Line: line}}}
		row := ProjectResource(o)
		c.AddResource(&row)
		second = o
	}
	c.AddFinding(&Finding{Fingerprint: "kept-once", Occurrences: []*model.ResourceOccurrence{second}})

	first := c.Build(testMetadata())
	require.Equal(t, []FindingLink{{FindingFingerprint: "kept-once", ResourceRef: "k8s/dup.yaml|v1/ConfigMap//cm#2"}}, first.FindingLinks)

	c.AddResource(&Resource{ResourceAddress: "v1/Secret//late", Platform: platforms.Kubernetes, CodeLocationFilename: "k8s/late.yaml",
		CodeLocationLineStart: 1, Completeness: CompletenessComplete})
	again := c.Build(testMetadata())
	require.Equal(t, []FindingLink{{FindingFingerprint: "kept-once", ResourceRef: "k8s/dup.yaml|v1/ConfigMap//cm#2"}}, again.FindingLinks,
		"building again does not move the link")
	require.Same(t, first, again, "a collector builds once")
	require.Len(t, again.Resources, 2, "a row added after Build is not in the inventory")
}

func TestBuildIsSortedAndDeduplicated(t *testing.T) {
	c := NewCollector(t.TempDir())
	rows := []Resource{
		{ResourceRef: "b.yaml|v1/Service//web", ResourceAddress: "v1/Service//web", Platform: "kubernetes",
			ResourceType: "Service", ResourceName: "web", CodeLocationFilename: "b.yaml", CodeLocationLineStart: 1, Completeness: CompletenessComplete},
		{ResourceRef: ".|aws_s3_bucket.b", ResourceAddress: "aws_s3_bucket.b", Platform: "terraform",
			ResourceType: "aws_s3_bucket", ResourceName: "b", CodeLocationFilename: "main.tf", CodeLocationLineStart: 9, Completeness: CompletenessComplete},
		{ResourceRef: ".|aws_s3_bucket.a", ResourceAddress: "aws_s3_bucket.a", Platform: "terraform",
			ResourceType: "aws_s3_bucket", ResourceName: "a", CodeLocationFilename: "main.tf", CodeLocationLineStart: 1, Completeness: CompletenessComplete},
	}
	a, b := &model.ResourceOccurrence{}, &model.ResourceOccurrence{}
	rows[1].occurrence, rows[2].occurrence = b, a
	for i := range rows {
		c.AddResource(&rows[i])
	}
	c.AddFinding(&Finding{Fingerprint: "f2", Occurrences: []*model.ResourceOccurrence{a}})
	c.AddFinding(&Finding{Fingerprint: "f1", Occurrences: []*model.ResourceOccurrence{b}})
	c.AddFinding(&Finding{Fingerprint: "f1", Occurrences: []*model.ResourceOccurrence{b}})
	c.AddUnresolvedSource(UnresolvedSource{Platform: "terraform", Source: "s", Reason: "timeout"})
	c.AddUnresolvedSource(UnresolvedSource{Platform: "terraform", Source: "s", Reason: "timeout"})
	c.AddFindingsUnlinked(2)
	c.AddFindingsUnlinked(1)

	inv := c.Build(testMetadata())

	// By file, then by line.
	require.Equal(t, []string{"b.yaml|v1/Service//web", ".|aws_s3_bucket.a", ".|aws_s3_bucket.b"},
		[]string{inv.Resources[0].ResourceRef, inv.Resources[1].ResourceRef, inv.Resources[2].ResourceRef})
	require.Equal(t, []FindingLink{
		{FindingFingerprint: "f1", ResourceRef: ".|aws_s3_bucket.b"},
		{FindingFingerprint: "f2", ResourceRef: ".|aws_s3_bucket.a"},
	}, inv.FindingLinks)
	require.Len(t, inv.UnresolvedSources, 1)
	require.Equal(t, Stats{Resources: 3, FindingsUnlinked: 3}, inv.Stats)
	requireValid(t, inv)
}

func TestRelPath(t *testing.T) {
	root := t.TempDir()
	c := NewCollector(root)

	rel, ok := c.RelPath(filepath.Join(root, "envs", "prod", "main.tf"))
	require.True(t, ok)
	require.Equal(t, "envs/prod/main.tf", rel)

	rel, ok = c.RelPath(filepath.Join("charts", "api", "values.yaml"))
	require.True(t, ok)
	require.Equal(t, "charts/api/values.yaml", rel)

	rel, ok = c.RelPath(root)
	require.True(t, ok)
	require.Equal(t, ".", rel)

	_, ok = c.RelPath(filepath.Join(filepath.Dir(root), "elsewhere", "main.tf"))
	require.False(t, ok)
}

func TestRelPathThroughSymlinkedRoot(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privileges on Windows")
	}
	real := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(real, "k8s"), 0o755))
	file := filepath.Join(real, "k8s", "web.yaml")
	require.NoError(t, os.WriteFile(file, []byte("kind: Service\n"), 0o600))
	alias := filepath.Join(t.TempDir(), "alias")
	require.NoError(t, os.Symlink(real, alias))

	// The root was found through the symlink, the file was not.
	rel, ok := NewCollector(alias).RelPath(file)
	require.True(t, ok)
	require.Equal(t, "k8s/web.yaml", rel)

	// And the reverse.
	rel, ok = NewCollector(real).RelPath(filepath.Join(alias, "k8s", "web.yaml"))
	require.True(t, ok)
	require.Equal(t, "k8s/web.yaml", rel)
}

func TestSchemaAcceptsAFullRow(t *testing.T) {
	c := NewCollector(t.TempDir())
	c.RecordFile("infra/main.tf", "terraform", FileScanned, "")
	c.RecordFile("k8s/worker.yaml", "", FileFailed, "parse_error")
	c.AddResource(&Resource{
		ResourceRef:                   `infra|module.logging["prod"].aws_s3_bucket.this`,
		ResourceAddress:               `module.logging["prod"].aws_s3_bucket.this`,
		Platform:                      "terraform",
		ResourceType:                  "aws_s3_bucket",
		ResourceName:                  "this",
		Provider:                      "aws",
		CodeLocationFilename:          "infra/main.tf",
		CodeLocationLineStart:         16,
		CodeLocationLineEnd:           20,
		CodeLocationColumnStart:       1,
		CodeLocationColumnEnd:         2,
		TerraformRootModule:           "infra",
		ModuleSource:                  "infra/modules/logging",
		ModuleSourceType:              "local",
		ModuleDependencyType:          "direct",
		ModulePath:                    `[{"name":"logging","source":"infra/modules/logging","source_type":"local"}]`,
		ModuleCodeLocationFilename:    "infra/modules/logging/main.tf",
		ModuleCodeLocationLineStart:   5,
		ModuleCodeLocationLineEnd:     7,
		ModuleCodeLocationColumnStart: 1,
		ModuleCodeLocationColumnEnd:   2,
		Completeness:                  CompletenessComplete,
	})
	c.AddResource(&Resource{
		ResourceRef:           "charts/api/templates/deployment.yaml|apps/v1/Deployment//dd-helm-api",
		ResourceAddress:       "apps/v1/Deployment//dd-helm-api",
		Platform:              "kubernetes",
		ResourceType:          "Deployment",
		ResourceName:          "dd-helm-api",
		CodeLocationFilename:  "charts/api/templates/deployment.yaml",
		CodeLocationLineStart: 1,
		Completeness:          CompletenessComplete,
		HelmChartPath:         "charts/api",
		HelmChartName:         "api",
		HelmChartVersion:      "0.1.0",
	})
	requireValid(t, c.Build(testMetadata()))
}

func TestVocabularyDoesNotReorderReferenceSuffixes(t *testing.T) {
	for _, field := range []string{"type", "provider"} {
		t.Run(field, func(t *testing.T) {
			c := NewCollector(t.TempDir())
			for _, original := range []string{"z", "a"} {
				o := &model.ResourceOccurrence{
					ResourcePath: "tasks[0]", Platform: platforms.Ansible, ResourceName: "task", File: "tasks.yml",
					Source: model.ResourceLocation{Start: model.ResourceLine{Line: 1}},
				}
				if field == "type" {
					o.ResourceType = original
				} else {
					o.Provider = original
				}
				row := ProjectResource(o)
				projected := map[string]string{"z": "alpha", "a": "zeta"}[original]
				if field == "type" {
					row.ResourceType = projected
				} else {
					row.Provider = projected
				}
				c.AddResource(&row)
				c.AddFinding(&Finding{Fingerprint: original, Occurrences: []*model.ResourceOccurrence{o}})
			}
			inv := c.Build(testMetadata())
			require.Len(t, inv.Resources, 2)
			require.ElementsMatch(t, []FindingLink{
				{ResourceRef: "tasks.yml|tasks[0]", FindingFingerprint: "a"},
				{ResourceRef: "tasks.yml|tasks[0]#2", FindingFingerprint: "z"},
			}, inv.FindingLinks)
		})
	}
}

func TestBuildMakesReferencesUnique(t *testing.T) {
	occurrences := make(map[string]*model.ResourceOccurrence)
	row := func(file, name string, line, index int, document string) Resource {
		o := &model.ResourceOccurrence{ResourcePath: "v1/ConfigMap//" + name, Platform: platforms.Kubernetes, ResourceType: "ConfigMap",
			ResourceName: name, File: file, Source: model.ResourceLocation{Start: model.ResourceLine{Line: line}},
			DocumentID: document, DocumentIndex: index}
		occurrences[document] = o
		return ProjectResource(o)
	}
	c := NewCollector(t.TempDir())
	for _, r := range []Resource{
		row("k8s/dup.yaml", "cm", 8, 1, "second"),
		row("k8s/dup.yaml", "cm", 15, 2, "third"),
		row("k8s/dup.yaml", "cm", 1, 0, "first"),
		// Rows equal but for their document keep the order of the documents.
		row("chart/templates/cm.yaml", "same", 1, 1, "loop-1"),
		row("chart/templates/cm.yaml", "same", 1, 0, "loop-0"),
	} {
		c.AddResource(&r)
	}
	// A reference that already ends like a suffix is not reused.
	taken := row("k8s/dup.yaml", "cm", 20, 3, "taken")
	taken.ResourceRef = "k8s/dup.yaml|v1/ConfigMap//cm#2"
	c.AddResource(&taken)
	for document, o := range occurrences {
		c.AddFinding(&Finding{Fingerprint: document, Occurrences: []*model.ResourceOccurrence{o}})
	}
	c.AddFinding(&Finding{Fingerprint: "kept-once", Occurrences: []*model.ResourceOccurrence{occurrences["third"]}})
	c.AddFinding(&Finding{Fingerprint: "no-line", Occurrences: []*model.ResourceOccurrence{occurrences["second"]}})

	inv := c.Build(testMetadata())

	var refs []string
	for i := range inv.Resources {
		refs = append(refs, inv.Resources[i].ResourceRef)
	}
	require.Equal(t, []string{
		"chart/templates/cm.yaml|v1/ConfigMap//same",
		"chart/templates/cm.yaml|v1/ConfigMap//same#2",
		"k8s/dup.yaml|v1/ConfigMap//cm",
		"k8s/dup.yaml|v1/ConfigMap//cm#3",
		"k8s/dup.yaml|v1/ConfigMap//cm#4",
		"k8s/dup.yaml|v1/ConfigMap//cm#2",
	}, refs)
	require.Equal(t, []FindingLink{
		{FindingFingerprint: "first", ResourceRef: "k8s/dup.yaml|v1/ConfigMap//cm"},
		{FindingFingerprint: "kept-once", ResourceRef: "k8s/dup.yaml|v1/ConfigMap//cm#4"},
		// Rows with the same lines are told apart by their document.
		{FindingFingerprint: "loop-0", ResourceRef: "chart/templates/cm.yaml|v1/ConfigMap//same"},
		{FindingFingerprint: "loop-1", ResourceRef: "chart/templates/cm.yaml|v1/ConfigMap//same#2"},
		{FindingFingerprint: "no-line", ResourceRef: "k8s/dup.yaml|v1/ConfigMap//cm#3"},
		{FindingFingerprint: "second", ResourceRef: "k8s/dup.yaml|v1/ConfigMap//cm#3"},
		{FindingFingerprint: "taken", ResourceRef: "k8s/dup.yaml|v1/ConfigMap//cm#2"},
		{FindingFingerprint: "third", ResourceRef: "k8s/dup.yaml|v1/ConfigMap//cm#4"},
	}, inv.FindingLinks, "a finding links to its own document's row among repeated ones")
	requireValid(t, inv)
	require.Equal(t, refs[2:], func() []string {
		var again []string
		for _, r := range c.Build(testMetadata()).Resources {
			again = append(again, r.ResourceRef)
		}
		return again[2:]
	}(), "building again keeps the references")
}

func TestKustomizeRowsAreAtTheirCallerAndScopedByRoot(t *testing.T) {
	repo := t.TempDir()
	abs := func(path string) string { return filepath.Join(repo, path) }
	row := func(root, document string, site *model.SourceLocation, line int) (*model.ResourceOccurrence, Resource) {
		o := &model.ResourceOccurrence{ResourcePath: "apps/v1/Deployment//web", Platform: platforms.Kubernetes,
			ResourceType: "Deployment", ResourceName: "web", File: abs("base/deploy.yaml"), DocumentID: document,
			Source: model.ResourceLocation{Start: model.ResourceLine{Line: line}, End: model.ResourceLine{Line: line + 5}},
			Kustomize: &model.KustomizeResourceOccurrence{Root: abs(root), CallSite: site,
				Chain: []string{abs(root + "/kustomization.yaml"), abs("base/kustomization.yaml")}}}
		return o, ProjectResource(o)
	}
	site := func(line int) *model.SourceLocation {
		return &model.SourceLocation{Filename: "dev/kustomization.yaml", LineStart: line, LineEnd: line, ColumnStart: 3, ColumnEnd: 9}
	}
	// One base object rendered by two overlays, each with its own entry.
	dev, devRow := row("dev", "dev", site(4), 10)
	prod, prodRow := row("prod", "prod", &model.SourceLocation{Filename: "prod/kustomization.yaml", LineStart: 7, LineEnd: 7}, 10)
	c := NewCollector(repo)
	c.AddResource(&devRow)
	c.AddResource(&prodRow)
	for _, o := range []*model.ResourceOccurrence{dev, prod} {
		c.AddFinding(&Finding{Fingerprint: o.DocumentID, Occurrences: []*model.ResourceOccurrence{o}})
	}
	inv := c.Build(testMetadata())

	require.Len(t, inv.Resources, 2)
	d := inv.Resources[0]
	require.Equal(t, "dev|apps/v1/Deployment//web", d.ResourceRef)
	require.Equal(t, "prod|apps/v1/Deployment//web", inv.Resources[1].ResourceRef)
	require.Equal(t, "dev", d.KustomizeRoot)
	require.Equal(t, `["dev/kustomization.yaml","base/kustomization.yaml"]`, d.KustomizePath)
	require.Equal(t, "dev/kustomization.yaml", d.CodeLocationFilename)
	require.Equal(t, [4]int{4, 4, 3, 9}, [4]int{d.CodeLocationLineStart, d.CodeLocationLineEnd, d.CodeLocationColumnStart, d.CodeLocationColumnEnd})
	require.Equal(t, "base/deploy.yaml", d.KustomizeSourceFilename)
	require.Equal(t, [2]int{10, 15}, [2]int{d.KustomizeSourceLineStart, d.KustomizeSourceLineEnd})
	require.Equal(t, []FindingLink{
		{FindingFingerprint: "dev", ResourceRef: "dev|apps/v1/Deployment//web"},
		{FindingFingerprint: "prod", ResourceRef: "prod|apps/v1/Deployment//web"},
	}, inv.FindingLinks)
	requireValid(t, inv)

	// Written by the root itself, the object stays at its source, which the
	// row does not repeat; unknown source lines are omitted, never zero.
	_, ownRow := row("dev", "own", nil, 10)
	require.Equal(t, abs("base/deploy.yaml"), ownRow.CodeLocationFilename)
	require.Empty(t, ownRow.KustomizeSourceFilename)
	_, unknown := row("dev", "unknown", site(4), 0)
	require.Zero(t, unknown.KustomizeSourceLineStart)
	require.Zero(t, unknown.KustomizeSourceLineEnd)
	require.Equal(t, abs("base/deploy.yaml"), unknown.KustomizeSourceFilename)
}
