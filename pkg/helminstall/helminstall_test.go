/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package helminstall

import (
	"context"
	"fmt"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
	"github.com/stretchr/testify/require"
)

func TestGlobMatch(t *testing.T) {
	tests := []struct {
		pattern, name string
		want          bool
	}{
		{"", "a", false},
		{"values/prod.yaml", "values/prod.yaml", true},
		{"values/prod.yaml", "values/dev.yaml", false},
		{"values/*.yaml", "values/prod.yaml", true},
		{"values/*.yaml", "values/sub/prod.yaml", false},
		{"values/**/*.yaml", "values/prod.yaml", true},
		{"values/**/*.yaml", "values/a/b/prod.yaml", true},
		{"**/Chart.yaml", "Chart.yaml", true},
		{"**/Chart.yaml", "a/b/Chart.yaml", true},
		{"charts/**", "charts", true},
		{"charts/**", "charts/a/b", true},
		{"charts/**", "other/a", false},
		{"values/env-?.yaml", "values/env-1.yaml", true},
		{"values/env-?.yaml", "values/env-12.yaml", false},
		{"values/env-?.yaml", "values/env-/.yaml", false},
		{"a**b", "a/x/y/b", true},
	}
	for _, tt := range tests {
		t.Run(tt.pattern+"_"+tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, globMatch(tt.pattern, tt.name))
		})
	}
}

func TestMatchUnderscoreWildcard(t *testing.T) {
	tests := []struct {
		pattern, target string
		want            bool
	}{
		{"exact", "exact", true},
		{"exact", "other", false},
		{"_.us1.prod", "svc.ns.c1.us1.prod", true},
		{"_.us1.prod", "svc.ns.c1.eu1.prod", false},
		{"svc._.prod", "svc.ns.c1.us1.prod", true},
		{"svc._.us1._", "svc.ns.c1.us1.prod", true},
		{"svc._.eu1._", "svc.ns.c1.us1.prod", false},
		{"_", "anything.at.all", true},
		{"svc._", "svc.a", true},
		{"svc._", "other.a", false},
	}
	for _, tt := range tests {
		t.Run(tt.pattern+"_"+tt.target, func(t *testing.T) {
			require.Equal(t, tt.want, matchUnderscoreWildcard(tt.pattern, tt.target))
		})
	}
}

func TestDiscoverSkipsWorkWithoutChartRoots(t *testing.T) {
	fsys := vfs.NewMemFS(map[string][]byte{
		"repo/main.tf":            []byte(`resource "helm_release" "x" { name = "x" }`),
		"repo/BUILD.bazel":        []byte(`helm_installation(name = "x")`),
		"repo/kustomization.yaml": []byte("helmCharts:\n- name: web\n"),
	})
	idx := Discover(context.Background(), fsys, &Inputs{
		Root:       "repo",
		Files:      []string{"repo/main.tf", "repo/BUILD.bazel", "repo/kustomization.yaml"},
		ChartRoots: nil,
	})
	require.Empty(t, idx.charts)
	require.Empty(t, idx.declared)
	require.Nil(t, idx.configs)
}

func TestSelectInstallationsBoundsAndPrioritizesReleases(t *testing.T) {
	var installs []Installation
	// Many variants for one release followed by distinct releases.
	for i := 0; i < 10; i++ {
		installs = append(installs, Installation{
			Release:   "svc",
			Namespace: "ns",
			Layers:    []Layer{{File: fmt.Sprintf("values/c%02d.yaml", i)}},
		})
	}
	for i := 0; i < 4; i++ {
		installs = append(installs, Installation{
			Release:   fmt.Sprintf("other-%d", i),
			Namespace: "ns",
			Layers:    []Layer{{File: fmt.Sprintf("values/o%d.yaml", i)}},
		})
	}
	// Exact duplicate of the first entry.
	installs = append(installs, installs[0])

	selected := selectInstallations(installs)
	require.LessOrEqual(t, len(selected), maxInstallationsPerChart)

	counts := map[releaseKey]int{}
	for _, inst := range selected {
		counts[releaseKey{inst.Release, inst.Namespace}]++
	}
	// Every distinct release is represented before adding variants.
	for i := 0; i < 4; i++ {
		require.Equal(t, 1, counts[releaseKey{fmt.Sprintf("other-%d", i), "ns"}])
	}
	// Same-release variants are bounded by maxVariantsPerRelease.
	require.Equal(t, maxVariantsPerRelease, counts[releaseKey{"svc", "ns"}])
}

func TestFromParentsOrderIsDeterministic(t *testing.T) {
	files := map[string][]byte{
		"repo/charts/shared/Chart.yaml": []byte("apiVersion: v2\nname: shared\nversion: 1.0.0\n"),
	}
	roots := []string{"repo/charts/shared"}
	for _, parent := range []string{"alpha", "beta", "gamma", "delta"} {
		dir := "repo/charts/" + parent
		roots = append(roots, dir)
		files[dir+"/Chart.yaml"] = []byte(fmt.Sprintf(
			"apiVersion: v2\nname: %s\nversion: 1.0.0\ndependencies:\n- name: shared\n  version: 1.0.0\n  repository: file://../shared\n",
			parent,
		))
		files[dir+"/values.yaml"] = []byte(fmt.Sprintf("shared:\n  owner: %s\n", parent))
	}
	fsys := vfs.NewMemFS(files)
	var baseline []string
	for run := 0; run < 20; run++ {
		idx := Discover(context.Background(), fsys, &Inputs{Root: "repo", ChartRoots: roots})
		got := idx.For("repo/charts/shared")
		releases := make([]string, len(got))
		for i, inst := range got {
			releases[i] = inst.Release
		}
		if run == 0 {
			baseline = releases
			require.Equal(t, []string{"alpha", "beta", "delta", "gamma"}, baseline)
		} else {
			require.Equal(t, baseline, releases)
		}
	}
}

func TestDeployConfigPrioritizesDistinctDatacenters(t *testing.T) {
	files := map[string][]byte{
		"repo/MODULE.bazel":        []byte("module(name = \"repo\")\n"),
		"repo/svc/Chart.yaml":      []byte("apiVersion: v2\nname: svc\nversion: 1.0.0\n"),
		"repo/svc/BUILD.bazel":     []byte("helm_chart(name = \"chart\", srcs = glob([\"**\"]))\nchart_bundle(name = \"bundle\", chart = \":chart\")\n"),
		"repo/svc/values/us1.yaml": []byte("dc: us1\n"),
		"repo/svc/values/eu1.yaml": []byte("dc: eu1\n"),
		"repo/svc/values/ap1.yaml": []byte("dc: ap1\n"),
		"repo/svc/deploy.yaml": []byte(`config:
  k8s:
    name: svc
    namespace: ns
  extensions:
    valuesFilesJs: |
      (req) => glob(["values/" + req.datacenter.name.split(".")[0]])
    valuesMapJs: |
      (req) => ({ cluster: req.cluster.name })
  targets:
  - name: prod
    selector: cluster.name in ["c1.us1.prod.example", "c2.us1.prod.example", "c3.us1.prod.example", "c4.eu1.prod.example", "c5.ap1.prod.example"]
`),
	}
	fsys := vfs.NewMemFS(files)
	idx := Discover(context.Background(), fsys, &Inputs{
		Root:       "repo",
		Files:      []string{"repo/svc/BUILD.bazel", "repo/svc/deploy.yaml"},
		ChartRoots: []string{"repo/svc"},
	})
	got := idx.For("repo/svc")
	require.Len(t, got, maxVariantsPerRelease)
	var dcs []string
	for _, inst := range got {
		vals, _ := inst.Resolve(fsys, func(error) {})
		dcs = append(dcs, fmt.Sprint(vals["dc"]))
	}
	require.ElementsMatch(t, []string{"us1", "eu1", "ap1"}, dcs)
}
