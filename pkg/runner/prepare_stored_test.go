/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package runner

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/internal/tracker"
	"github.com/DataDog/datadog-iac-scanner/pkg/config"
	"github.com/DataDog/datadog-iac-scanner/pkg/engine"
	"github.com/DataDog/datadog-iac-scanner/pkg/engine/provider"
	"github.com/DataDog/datadog-iac-scanner/pkg/engine/source"
	"github.com/DataDog/datadog-iac-scanner/pkg/featureflags"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/scope"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
	"github.com/stretchr/testify/require"
)

// scanOnDisk writes files under a new directory and prepares the charts at the
// roots, relative to it, as a disk scan does. It returns the services and the
// directory.
func scanOnDisk(t *testing.T, files map[string]string, roots ...string) ([]*Service, string) {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	for rel, body := range files {
		writeFile(t, filepath.Join(dir, filepath.FromSlash(rel)), body)
	}
	paths := make([]string, 0, len(roots))
	for _, root := range roots {
		paths = append(paths, filepath.Join(dir, root))
	}
	fsp, err := provider.NewFileSystemSourceProvider(ctx, paths, nil, nil)
	require.NoError(t, err)
	services, _ := buildServices(t, ctx, vfs.DiskFS{}, fsp, paths...)
	src, ok := DiskSourceProvider(services)
	require.True(t, ok)
	require.NoError(t, PrepareDiskSources(ctx, src, services, "scan", 5))
	return services, dir
}

// scanInMemory prepares files pushed to the server, every chart in them, as a
// server scan does. It returns the services.
func scanInMemory(t *testing.T, files map[string]string) []*Service {
	t.Helper()
	return scanInMemoryOnly(t, files, nil, nil)
}

// scanInMemoryOnly is scanInMemory with findings kept only under only, when set.
func scanInMemoryOnly(t *testing.T, files map[string]string, only []string,
	rules map[string]config.IacRuleConfig) []*Service {
	t.Helper()
	ctx := context.Background()
	pushed := make(map[string][]byte, len(files))
	for rel, body := range files {
		pushed[rel] = []byte(body)
	}
	memfs := vfs.NewMemFS(pushed)
	mp := provider.NewMemorySourceProvider(memfs, memfs.Paths(), nil, nil)
	services, _ := buildServices(t, ctx, memfs, mp, provider.ChartRoots(memfs.Paths())...)
	if only != nil {
		for _, s := range services {
			s.Scope = scope.New(provider.NewLexicalPathFilter(nil, only), nil, nil, nil, "")
		}
	}
	if rules != nil {
		trk, err := tracker.NewTracker(1)
		require.NoError(t, err)
		inspector, err := engine.NewInspector(ctx, &engine.InspectorOptions{
			QueriesSource: &emptyQuerySource{},
			VulnBuilder:   engine.DefaultVulnerabilityBuilder,
			Tracker:       trk,
			QueryParams:   &source.QueryInspectorParameters{},
			RepoPath:      ".",
			NumWorkers:    1,
			FlagEvaluator: featureflags.NewLocalEvaluator(),
			FS:            memfs,
			RuleConfigs:   rules,
		})
		require.NoError(t, err)
		for _, s := range services {
			s.Inspector = inspector
		}
	}
	src, ok := MemorySourceProvider(services)
	require.True(t, ok)
	require.NoError(t, PrepareMemorySources(ctx, src, services, "scan", 5))
	return services
}

// A parent's render stores the rendered template of its dependency. A template
// the parent leaves empty, here disabled by a condition, is stored by no render,
// and its raw text is not YAML, so no copy of it is stored or reported.
// plain.yaml is valid YAML even raw, so only the raw copy being withheld keeps
// it from being stored twice.
func TestPrepareDiskSources_TemplateNoRenderStoredIsNotReported(t *testing.T) {
	files := map[string]string{
		"lib/Chart.yaml": "apiVersion: v2\nname: lib\nversion: 1.0.0\n",
		"lib/templates/cm.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata:\n" +
			"  name: {{ required \"name is required\" .Values.name }}\n",
		"lib/templates/disabled.yaml": "{{- if .Values.enabled }}\napiVersion: v1\nkind: ConfigMap\n" +
			"metadata:\n  name: off\n{{- end }}\n",
		"lib/templates/plain.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: plain\n",
		"app/Chart.yaml": "apiVersion: v2\nname: app\nversion: 1.0.0\n" +
			"dependencies:\n- name: lib\n  version: 1.0.0\n  repository: file://../lib\n",
		"app/values.yaml":       "lib:\n  name: web\n",
		"app/templates/cm.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: app\n",
	}
	want := map[string]int{
		"app/templates/cm.yaml":    1,
		"lib/templates/cm.yaml":    1,
		"lib/templates/plain.yaml": 1,
	}

	t.Run("disk", func(t *testing.T) {
		services, dir := scanOnDisk(t, files, "app", "lib")
		require.Equal(t, want, templatesStored(t, services, dir))
	})

	t.Run("memory", func(t *testing.T) {
		services := scanInMemory(t, files)
		require.Equal(t, want, templatesStored(t, services, "."))
	})
}

// A file a template outputs unchanged through .Files is not scanned raw on top
// of its rendered copy, unless the copy cannot stand for it: the path filters
// drop the findings on the template, or the raw file belongs to another platform.
func TestPrepareMemorySources_EmittedFilesAreNotScannedTwice(t *testing.T) {
	chart := func(template, payload, body string) map[string]string {
		return map[string]string{
			"web/Chart.yaml":            "apiVersion: v2\nname: web\nversion: 1.0.0\n",
			"web/templates/" + template: "{{ .Files.Get \"files/" + payload + "\" }}\n",
			"web/files/" + payload:      body,
		}
	}
	const podYAML = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: a\n"
	pod := chart("emit.yaml", "pod.yaml", podYAML)
	tests := []struct {
		name     string
		files    map[string]string
		only     []string
		rules    map[string]config.IacRuleConfig
		raw      string
		rendered int
	}{
		{name: "emitted unchanged", files: pod, rendered: 1},
		{name: "template outside only-paths", files: pod, only: []string{"web/files"}, raw: "web/files/pod.yaml",
			rendered: 1},
		{name: "template outside a rule's path filters", files: pod, raw: "web/files/pod.yaml", rendered: 1,
			rules: map[string]config.IacRuleConfig{"rule": {IgnorePaths: []string{"**/templates/**"}}}},
		{name: "a rule's path filters exclude the raw file too", files: pod, rendered: 1,
			rules: map[string]config.IacRuleConfig{"rule": {OnlyPaths: []string{"terraform/**"}}}},
		{name: "another platform", files: chart("emit.yaml", "compose.yaml", "services:\n  web:\n    image: nginx\n"),
			raw: "web/files/compose.yaml", rendered: 1},
		{name: "template no parser reads", files: chart("emit.tpl", "pod.yaml", podYAML), raw: "web/files/pod.yaml"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stored := storedFiles(t, scanInMemoryOnly(t, tt.files, tt.only, tt.rules), ".")
			require.Equal(t, tt.rendered, stored["web/templates/emit.yaml"])
			for rel := range stored {
				if strings.HasPrefix(rel, "web/files/") {
					require.Equal(t, tt.raw, rel, "only a file the render cannot stand for is scanned raw")
				}
			}
			if tt.raw != "" {
				require.Positive(t, stored[tt.raw])
			}
		})
	}
}

// app renders lib, its dependency, first: lib's own render drops the
// repeated rendered template, which app's render stored, and that copy still
// stands for lib's payload.
func TestPrepareMemorySources_EmittedFileStoredByAnEarlierRender(t *testing.T) {
	files := map[string]string{
		"app/Chart.yaml": "apiVersion: v2\nname: app\nversion: 1.0.0\n" +
			"dependencies:\n- name: lib\n  version: 1.0.0\n  repository: file://../lib\n",
		"lib/Chart.yaml":          "apiVersion: v2\nname: lib\nversion: 1.0.0\n",
		"lib/templates/emit.yaml": "{{ .Files.Get \"files/pod.yaml\" }}\n",
		"lib/files/pod.yaml":      "apiVersion: v1\nkind: Pod\nmetadata:\n  name: a\n",
	}
	stored := storedFiles(t, scanInMemory(t, files), ".")
	require.Equal(t, map[string]int{"lib/templates/emit.yaml": 1}, stored)
}

// withoutRaw keeps every raw file that no render stored, and drops the others.
func TestRenderCoverageWithoutRaw(t *testing.T) {
	stored := &renderCoverage{}
	require.Equal(t, []provider.InventoryFile{{Path: "a.yaml"}},
		stored.withoutRaw([]provider.InventoryFile{{Path: "a.yaml"}}), "nothing stored keeps every file")

	stored.add([]string{filepath.FromSlash("lib/templates/cm.yaml")})
	files := []provider.InventoryFile{
		{Path: "lib/templates/cm.yaml"},
		{Path: "lib/templates/disabled.yaml"},
		{Path: "app/templates/cm.yaml"},
	}
	require.Equal(t, []provider.InventoryFile{
		{Path: "lib/templates/disabled.yaml"},
		{Path: "app/templates/cm.yaml"},
	}, stored.withoutRaw(files))
}

// lib's template is disabled by a condition inside a YAML comment, so its raw
// text is valid YAML and no render stores it. The app render covers it, so its
// raw text is not scanned: lib alone does not render, and the raw copy would be
// reported as a template that was never rendered.
func TestPrepareSources_DisabledTemplateIsNotScannedRaw(t *testing.T) {
	files := map[string]string{
		"lib/Chart.yaml": "apiVersion: v2\nname: lib\nversion: 1.0.0\n",
		"lib/templates/cm.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata:\n" +
			"  name: {{ required \"name is required\" .Values.name }}\n",
		"lib/templates/off.yaml": "# {{- if .Values.enabled }}\napiVersion: v1\nkind: ConfigMap\nmetadata:\n" +
			"  name: off\n# {{- end }}\n",
		"app/Chart.yaml": "apiVersion: v2\nname: app\nversion: 1.0.0\n" +
			"dependencies:\n- name: lib\n  version: 1.0.0\n  repository: file://../lib\n",
		"app/values.yaml":       "lib:\n  name: web\n",
		"app/templates/cm.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: app\n",
	}
	want := map[string]int{
		"app/templates/cm.yaml": 1,
		"lib/templates/cm.yaml": 1,
	}

	t.Run("disk", func(t *testing.T) {
		services, dir := scanOnDisk(t, files, "app", "lib")
		require.Equal(t, want, templatesStored(t, services, dir))
	})

	t.Run("memory", func(t *testing.T) {
		services := scanInMemory(t, files)
		require.Equal(t, want, templatesStored(t, services, "."))
	})
}

// Two scan paths that both hold the same Helm chart store its render once, in
// either order: the rendered copy of lib's template is not listed twice.
func TestPrepareDiskSources_RenderedFileNotDuplicatedAcrossScanPaths(t *testing.T) {
	files := map[string]string{
		"lib/Chart.yaml": "apiVersion: v2\nname: lib\nversion: 1.0.0\n",
		"lib/templates/cm.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata:\n" +
			"  name: {{ required \"name is required\" .Values.name }}\n",
		"app/Chart.yaml": "apiVersion: v2\nname: app\nversion: 1.0.0\n" +
			"dependencies:\n- name: lib\n  version: 1.0.0\n  repository: file://../lib\n",
		"app/values.yaml":       "lib:\n  name: web\n",
		"app/templates/cm.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: app\n",
	}
	want := map[string]int{"app/templates/cm.yaml": 1, "lib/templates/cm.yaml": 1}

	for _, order := range [][]string{{"app", "lib"}, {"lib", "app"}} {
		t.Run(order[0]+" first", func(t *testing.T) {
			services, dir := scanOnDisk(t, files, order...)
			require.Equal(t, want, templatesStored(t, services, dir))
		})
	}
}

func TestPrepareSources_UnrenderedTemplatesKnowTheirChart(t *testing.T) {
	files := map[string]string{
		"web/Chart.yaml":           "apiVersion: v2\nname: web\nversion: 1.0.0\n",
		"web/templates/broken.tpl": "{{ define \"x\" }}{{ .Values.a ( }}{{ end }}\n",
		"web/templates/cm.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata:\n" +
			"  name: \"{{ .Release.Name }}-cm\"\n",
		// A render leaves a test-only hook out, so the raw scan does too.
		"web/templates/test.yaml": "apiVersion: v1\nkind: Pod\nmetadata:\n  name: test\n" +
			"  annotations:\n    helm.sh/hook: test\n",
		// Unless a condition may leave the annotation out.
		"web/templates/maybe.yaml": "apiVersion: v1\nkind: Pod\nmetadata:\n  name: maybe\n" +
			"  annotations:\n    # {{- if .Values.test }}\n    helm.sh/hook: test\n    # {{- end }}\n",
	}
	check := func(t *testing.T, services []*Service, dir string) {
		t.Helper()
		found, conditional := false, false
		for _, service := range services {
			for _, file := range service.files {
				r, err := filepath.Rel(dir, file.FilePath)
				require.NoError(t, err)
				require.NotEqual(t, "web/templates/test.yaml", filepath.ToSlash(r))
				conditional = conditional || filepath.ToSlash(r) == "web/templates/maybe.yaml"
				if filepath.ToSlash(r) != "web/templates/cm.yaml" {
					continue
				}
				found = true
				require.Equal(t, &model.UnrenderedChart{Chart: "web", Release: "web", Namespace: "dd-namespace"}, file.UnrenderedHelm)
			}
		}
		require.True(t, found, "raw template should be scanned when chart render fails")
		require.True(t, conditional, "a conditional test hook is scanned raw")
	}

	t.Run("disk", func(t *testing.T) {
		services, dir := scanOnDisk(t, files, "web")
		check(t, services, dir)
	})

	t.Run("memory", func(t *testing.T) {
		check(t, scanInMemory(t, files), ".")
	})
}
