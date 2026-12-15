/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package helm

import (
	"bytes"
	"context"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/logger"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
	"github.com/stretchr/testify/require"
	"helm.sh/helm/v3/pkg/chart"
	"helm.sh/helm/v3/pkg/chart/loader"
)

func TestSilenceStdLogRestoresAfterLastRender(t *testing.T) {
	var out bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&out)
	defer log.SetOutput(prev)

	endFirst := logger.SilenceStdLog()
	endSecond := logger.SilenceStdLog()
	endFirst()
	log.Print("while a render is still running")
	require.Empty(t, out.String())
	endSecond()
	log.Print("after every render")
	require.Contains(t, out.String(), "after every render")
}

// writeChartDir creates a chart directory with the given Chart.yaml body and
// returns its path.
func writeChartDir(t *testing.T, dir, chartYAML string) string {
	t.Helper()
	require.NoError(t, os.MkdirAll(dir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "Chart.yaml"), []byte(chartYAML), 0o600))
	return dir
}

func TestLoadChart_DropsNonTemplateFiles(t *testing.T) {
	dir := writeChartDir(t, filepath.Join(t.TempDir(), "app"), "apiVersion: v2\nname: app\nversion: 1.0.0\n")
	tpl := filepath.Join(dir, "templates")
	require.NoError(t, os.MkdirAll(filepath.Join(tpl, "docs"), 0o755))
	for name, body := range map[string]string{
		"cm.yaml":                "kind: ConfigMap\n",
		"_helpers.tpl":           "{{/* h */}}",
		"NOTES.txt":              "hi",
		"deployment.yaml.gotmpl": "kind: Deployment\n",
		"_create_buckets.sh":     "#!/bin/sh\n",
		"_README.md":             "{{/* partial */}}",
		"BUILD.bazel":            "filegroup(name = \"x\")",
		"BUILD":                  "filegroup(name = \"y\")",
		"defs.bzl":               "x = 1",
		"OWNERS":                 "me",
		"docs/README.md":         "# docs",
	} {
		require.NoError(t, os.WriteFile(filepath.Join(tpl, name), []byte(body), 0o600))
	}

	kept := []string{
		"cm.yaml", "_helpers.tpl", "NOTES.txt", "deployment.yaml.gotmpl", "_create_buckets.sh", "_README.md",
	}
	templateNames := func(ch *chart.Chart) []string {
		var names []string
		for _, f := range ch.Templates {
			names = append(names, strings.TrimPrefix(f.Name, "templates/"))
		}
		return names
	}

	raw, err := loader.LoadDir(dir)
	require.NoError(t, err)
	require.ElementsMatch(t, []string{
		"templates/BUILD.bazel", "templates/BUILD", "templates/defs.bzl", "templates/OWNERS", "templates/docs/README.md",
	}, dropNonTemplateFiles(raw))
	require.ElementsMatch(t, kept, templateNames(raw), "templates with any extension and partials are kept")

	ch, err := loadChart(context.Background(), vfs.DiskFS{}, dir)
	require.NoError(t, err)
	require.ElementsMatch(t, kept, templateNames(ch), "loadChart drops the same files")
}

// TestInflate renders a chart as `helm template` does for a Kustomize
// helmCharts entry: the release and namespace of the entry, its values over the
// chart's own, hooks and CRDs as asked, and no scanner marker in the output.
func TestInflate(t *testing.T) {
	dir := t.TempDir()
	for name, content := range map[string]string{
		"Chart.yaml":          "apiVersion: v2\nname: web\nversion: 0.1.0\n",
		"values.yaml":         "replicas: 1\nlabels: {a: b, c: d}\n",
		"crds/crd.yaml":       "apiVersion: apiextensions.k8s.io/v1\nkind: CustomResourceDefinition\nmetadata:\n  name: widgets.example.com\n",
		"templates/a.yaml":    "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: {{ .Release.Name }}\n  namespace: {{ .Release.Namespace }}\n  labels: {{ toJson .Values.labels }}\ndata:\n  replicas: {{ .Values.replicas | quote }}\n",
		"templates/hook.yaml": "apiVersion: batch/v1\nkind: Job\nmetadata:\n  name: migrate\n  annotations:\n    helm.sh/hook: pre-install\n",
	} {
		path := filepath.Join(dir, filepath.FromSlash(name))
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
		require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	}
	inflate := func(in *Inflation) string {
		manifest, err := NewResolver(vfs.Default()).Inflate(context.Background(), dir, in)
		require.NoError(t, err)
		for _, line := range strings.Split(string(manifest), "\n") {
			if strings.HasPrefix(line, "#") {
				require.True(t, strings.HasPrefix(line, "# Source: "), "scanner marker %q", line)
			}
		}
		return string(manifest)
	}

	got := inflate(&Inflation{})
	require.Contains(t, got, "name: web\n", "the release is named after the chart")
	require.Contains(t, got, "namespace: default")
	require.Contains(t, got, `replicas: "1"`)
	require.Contains(t, got, "kind: Job", "hooks are rendered")
	require.NotContains(t, got, "CustomResourceDefinition", "CRDs only with includeCRDs")

	got = inflate(&Inflation{
		ReleaseName: "rel", Namespace: "prod", IncludeCRDs: true, SkipHooks: true,
		Values: map[string]interface{}{"replicas": 7, "labels": map[string]interface{}{"c": "e"}},
	})
	require.Contains(t, got, "name: rel\n")
	require.Contains(t, got, "namespace: prod")
	require.Contains(t, got, `replicas: "7"`)
	require.Contains(t, got, `{"a":"b","c":"e"}`, "values merge over the chart's own")
	require.Contains(t, got, "CustomResourceDefinition")
	require.NotContains(t, got, "kind: Job", "skipHooks")

	_, err := NewResolver(vfs.Default()).Inflate(context.Background(), filepath.Join(dir, "missing"), &Inflation{})
	require.Error(t, err)
}
