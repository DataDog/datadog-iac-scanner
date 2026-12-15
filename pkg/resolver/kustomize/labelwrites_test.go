package kustomize

import (
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"sigs.k8s.io/kustomize/api/krusty"
	kusttest "sigs.k8s.io/kustomize/api/testutils/kusttest"
	"sigs.k8s.io/kustomize/api/types"
	"sigs.k8s.io/kustomize/kyaml/filesys"
	kyaml "sigs.k8s.io/kustomize/kyaml/yaml"
	sigsyaml "sigs.k8s.io/yaml"
)

// kustomizeSpecs returns Kustomize's own default field specs of the label and
// annotation transformers, as its test harness writes them.
func kustomizeSpecs(t *testing.T) (specs struct {
	CommonLabels      types.FsSlice `json:"commonLabels"`
	TemplateLabels    types.FsSlice `json:"templateLabels"`
	CommonAnnotations types.FsSlice `json:"commonAnnotations"`
}) {
	t.Helper()
	fs := filesys.MakeFsInMemory()
	kusttest.MakeHarnessWithFs(t, fs).WriteLegacyConfigs("/specs.yaml")
	content, err := fs.ReadFile("/specs.yaml")
	require.NoError(t, err)
	require.NoError(t, sigsyaml.Unmarshal(content, &specs))
	sort.Sort(specs.CommonLabels)
	sort.Sort(specs.TemplateLabels)
	sort.Sort(specs.CommonAnnotations)
	return specs
}

// TestMetadataFieldSpecsMatchKustomize checks the copied field specs against
// Kustomize's own, and the replay against its render: for every kind they
// name, under its group and under another, an object holding none of the
// paths they write, or every one, is rendered by each label and annotation
// field, and the replay must leave the same strings where Kustomize did. An
// empty mapping kyaml's bookkeeping leaves is no write.
func TestMetadataFieldSpecsMatchKustomize(t *testing.T) {
	want := kustomizeSpecs(t)
	require.Equal(t, want.CommonLabels, metadataSpecs.commonLabels)
	require.Equal(t, want.TemplateLabels, metadataSpecs.templateLabels)
	require.Equal(t, want.CommonAnnotations, metadataSpecs.commonAnnotations)

	all := slices.Concat(want.CommonLabels, want.TemplateLabels, want.CommonAnnotations)
	apiVersions := map[string]string{
		"Service": "v1", "ReplicationController": "v1", "Deployment": "apps/v1", "ReplicaSet": "apps/v1",
		"DaemonSet": "apps/v1", "StatefulSet": "apps/v1", "Job": "batch/v1", "CronJob": "batch/v1",
		"PodDisruptionBudget": "policy/v1", "NetworkPolicy": "networking.k8s.io/v1", "ConfigMap": "v1",
	}
	for _, fs := range all {
		require.True(t, fs.Kind == "" || apiVersions[fs.Kind] != "", fs.Kind)
	}
	fields := map[string]string{
		"commonLabels":      "commonLabels: {probe: x}\n",
		"selector labels":   "labels:\n- pairs: {probe: x}\n  includeSelectors: true\n",
		"template labels":   "labels:\n- pairs: {probe: x}\n  includeTemplates: true\n",
		"metadata labels":   "labels:\n- pairs: {probe: x}\n",
		"commonAnnotations": "commonAnnotations: {probe: x}\n",
	}
	for kind, apiVersion := range apiVersions {
		for _, version := range []string{apiVersion, "example.com/v1"} {
			for shape, paths := range map[string]types.FsSlice{"bare": nil, "full": all} {
				obj := objectWithPaths(paths, kind, version)
				for name, field := range fields {
					t.Run(strings.Join([]string{kind, version, shape, name}, " "), func(t *testing.T) {
						k := &types.Kustomization{}
						require.NoError(t, sigsyaml.Unmarshal([]byte(field), k))
						var entries []metadataEntry
						for i := range k.Labels {
							specs, err := labelEntrySpecs(&k.Labels[i])
							require.NoError(t, err)
							entries = append(entries, metadataEntry{pairs: k.Labels[i].Pairs, specs: specs})
						}
						if len(k.CommonLabels) > 0 { //nolint:staticcheck // legacy commonLabels
							entries = append(entries, metadataEntry{pairs: k.CommonLabels, specs: metadataSpecs.commonLabels}) //nolint:staticcheck // legacy commonLabels
						}
						if len(k.CommonAnnotations) > 0 {
							entries = append(entries, metadataEntry{pairs: k.CommonAnnotations, specs: metadataSpecs.commonAnnotations, annotations: true})
						}
						require.Equal(t, stringLeaves(kustomizeRender(t, obj, field), "", nil), stringLeaves(replayed(t, obj, entries), "", nil))
					})
				}
			}
		}
	}
}

// TestReplayMetadataRefusesKeysNotStrings checks that the replay fails on an
// object holding a mapping with a key that is not a string, which it cannot
// walk. Kustomize renders one only when built with a newer Go than go.mod's.
func TestReplayMetadataRefusesKeysNotStrings(t *testing.T) {
	rn, err := kyaml.Parse(identityDeployment + "    metadata:\n      labels: {1: a}\n")
	require.NoError(t, err)
	obj, err := rn.Map()
	require.NoError(t, err)
	_, ok := replayMetadata(obj, []metadataEntry{{pairs: map[string]string{"app": "x"}, specs: metadataSpecs.commonLabels}})
	require.False(t, ok)
}

// objectWithPaths returns an object of kind and apiVersion holding a mapping
// at every path of specs, a list of one where a path says so.
func objectWithPaths(specs types.FsSlice, kind, apiVersion string) map[string]any {
	obj := map[string]any{"apiVersion": apiVersion, "kind": kind, "metadata": map[string]any{"name": "o"}}
	for _, fs := range specs {
		at := obj
		for _, field := range strings.Split(fs.Path, "/") {
			name, list := strings.CutSuffix(field, "[]")
			if list {
				items, _ := at[name].([]any)
				if items == nil {
					items = []any{map[string]any{}}
					at[name] = items
				}
				at, _ = items[0].(map[string]any)
				continue
			}
			next, _ := at[name].(map[string]any)
			if next == nil {
				next = map[string]any{}
				at[name] = next
			}
			at = next
		}
	}
	return obj
}

// kustomizeRender renders obj with the kustomization fields.
func kustomizeRender(t *testing.T, obj map[string]any, fields string) map[string]any {
	t.Helper()
	content, err := sigsyaml.Marshal(obj)
	require.NoError(t, err)
	fs := filesys.MakeFsInMemory()
	require.NoError(t, fs.WriteFile("/app/obj.yaml", content))
	require.NoError(t, fs.WriteFile("/app/kustomization.yaml", []byte("resources: [obj.yaml]\n"+fields)))
	m, err := krusty.MakeKustomizer(krusty.MakeDefaultOptions()).Run(fs, "/app")
	require.NoError(t, err)
	require.Equal(t, 1, m.Size())
	out, err := m.Resources()[0].Map()
	require.NoError(t, err)
	return out
}

// replayed applies entries to obj as the replay does, with their own values.
func replayed(t *testing.T, obj map[string]any, entries []metadataEntry) map[string]any {
	t.Helper()
	content, err := sigsyaml.Marshal(obj)
	require.NoError(t, err)
	var copied map[string]any
	require.NoError(t, sigsyaml.Unmarshal(content, &copied))
	rn, err := kyaml.FromMap(copied)
	require.NoError(t, err)
	for _, e := range entries {
		require.NoError(t, applyMetadata(rn, e.pairs, &e))
	}
	out, err := rn.Map()
	require.NoError(t, err)
	return out
}

// stringLeaves returns the strings of obj by path.
func stringLeaves(obj any, path string, out map[string]string) map[string]string {
	if out == nil {
		out = map[string]string{}
	}
	switch v := obj.(type) {
	case map[string]any:
		for key, value := range v {
			stringLeaves(value, path+"/"+key, out)
		}
	case []any:
		for i, value := range v {
			stringLeaves(value, path+"/"+strconv.Itoa(i), out)
		}
	case string:
		out[path] = v
	}
	return out
}
