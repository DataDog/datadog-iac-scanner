package kustomize

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// TestWithoutNameDigestsDisablesEveryGenerator: however a kustomization turns
// hashing on, explicitly, by an alias or by leaving it to the default, the copy
// Kustomize reads disables it, and nothing else changes.
func TestWithoutNameDigestsDisablesEveryGenerator(t *testing.T) {
	for name, content := range map[string]string{
		"default": "configMapGenerator:\n- name: a\n  literals: [A=b]\nsecretGenerator:\n- name: b\n  literals: [A=b]\n",
		"explicit": "generatorOptions: {disableNameSuffixHash: false, immutable: true}\nconfigMapGenerator:\n- name: a\n  options: {disableNameSuffixHash: false}\n  literals: [A=b]\n" +
			"secretGenerator:\n- name: b\n  options: {immutable: true}\n  literals: [A=b]\n",
		"null options": "configMapGenerator:\n- name: a\n  options:\n  literals: [A=b]\nsecretGenerator: []\n",
		"aliases":      "configMapGenerator:\n- &gen\n  name: a\n  options: &opts {disableNameSuffixHash: false}\n  literals: [A=b]\n- name: b\n  options: *opts\n  literals: [A=b]\n",
		"no generator": "resources: [a.yaml]\nnamePrefix: dev-\n",
	} {
		t.Run(name, func(t *testing.T) {
			got := withoutNameDigests([]byte(content))
			require.NotNil(t, got)
			k, err := decodeKustomization(got)
			require.NoError(t, err)
			require.NotNil(t, k.GeneratorOptions)
			require.True(t, k.GeneratorOptions.DisableNameSuffixHash)
			for _, g := range k.ConfigMapGenerator {
				require.NotNil(t, g.Options, g.Name)
				require.True(t, g.Options.DisableNameSuffixHash, g.Name)
			}
			for _, g := range k.SecretGenerator {
				require.NotNil(t, g.Options, g.Name)
				require.True(t, g.Options.DisableNameSuffixHash, g.Name)
			}
			original, err := decodeKustomization([]byte(content))
			require.NoError(t, err)
			require.Equal(t, original.NamePrefix, k.NamePrefix)
			require.Equal(t, original.Resources, k.Resources)
			require.Len(t, k.ConfigMapGenerator, len(original.ConfigMapGenerator))
			for i := range original.ConfigMapGenerator {
				require.Equal(t, original.ConfigMapGenerator[i].LiteralSources, k.ConfigMapGenerator[i].LiteralSources)
			}
			if original.GeneratorOptions != nil {
				require.Equal(t, original.GeneratorOptions.Immutable, k.GeneratorOptions.Immutable)
			}
		})
	}
	for name, content := range map[string]string{
		"not a mapping":           "- a\n- b\n",
		"entry not a mapping":     "configMapGenerator:\n- a\n",
		"options not a mapping":   "configMapGenerator:\n- name: a\n  options: [x]\n",
		"generatorOptions a list": "generatorOptions: [x]\n",
		"empty":                   "",
	} {
		require.Nil(t, withoutNameDigests([]byte(content)), name)
	}
}

// TestRenderNeverAppendsNameDigests: a generated object is named as its entry
// writes it, wherever hashing is turned on, and the objects that refer to it
// follow, so no report can show a digest of its data.
func TestRenderNeverAppendsNameDigests(t *testing.T) {
	dep := "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  template:\n    spec:\n      containers:\n      - name: c\n        image: i\n" +
		"        envFrom:\n        - configMapRef: {name: cfg}\n"
	for name, files := range map[string]map[string]string{
		"default": {
			"o/kustomization.yaml": "resources: [deploy.yaml]\nconfigMapGenerator:\n- name: cfg\n  literals: [A=b]\nsecretGenerator:\n- name: sec\n  literals: [A=b]\n",
		},
		"enabled everywhere": {
			"o/kustomization.yaml": "resources: [deploy.yaml]\ngeneratorOptions: {disableNameSuffixHash: false}\n" +
				"configMapGenerator:\n- name: cfg\n  options: {disableNameSuffixHash: false}\n  literals: [A=b]\n" +
				"secretGenerator:\n- name: sec\n  options: {disableNameSuffixHash: false}\n  literals: [A=b]\n",
		},
		"base and component": {
			"o/kustomization.yaml":      "resources: [deploy.yaml, ../base]\ncomponents: [comp]\nconfigMapGenerator:\n- name: cfg\n  literals: [A=b]\n",
			"base/kustomization.yaml":   "secretGenerator:\n- name: sec\n  literals: [A=b]\n",
			"o/comp/kustomization.yaml": "apiVersion: kustomize.config.k8s.io/v1alpha1\nkind: Component\nsecretGenerator:\n- name: extra\n  literals: [A=b]\n",
		},
		"kind changed by a patch": {
			"o/kustomization.yaml": "resources: [deploy.yaml]\nconfigMapGenerator:\n- name: cfg\n  literals: [A=b]\nsecretGenerator:\n- name: sec\n  literals: [A=b]\n" +
				"patches:\n- target: {kind: ConfigMap, name: cfg}\n  patch: |-\n    - op: replace\n      path: /kind\n      value: Secret\n",
		},
		"annotations replaced by a patch": {
			"o/kustomization.yaml": "resources: [deploy.yaml]\nbuildMetadata: [originAnnotations]\nconfigMapGenerator:\n- name: cfg\n  literals: [A=b]\nsecretGenerator:\n- name: sec\n  literals: [A=b]\n" +
				"patches:\n- target: {kind: Secret, name: sec}\n  patch: |-\n    - op: replace\n      path: /metadata/annotations\n      value: {a: b}\n",
		},
		"variable substituted in the data": {
			"o/kustomization.yaml": "resources: [deploy.yaml, svc.yaml]\nconfigMapGenerator:\n- name: cfg\n  literals: [A=$(V)]\nsecretGenerator:\n- name: sec\n  literals: [A=b]\n" +
				"vars:\n- name: V\n  objref: {kind: Service, name: s, apiVersion: v1}\n  fieldref: {fieldpath: metadata.name}\n",
			"o/svc.yaml": "apiVersion: v1\nkind: Service\nmetadata:\n  name: s\n",
		},
	} {
		t.Run(name, func(t *testing.T) {
			files["o/deploy.yaml"] = dep
			res, err := render(t, writeTree(t, files), "o")
			require.NoError(t, err)
			generated := map[string]bool{}
			for _, d := range res.Documents {
				a := d.Kustomize
				require.NotRegexp(t, hashSuffix, a.RenderedName)
				require.NotRegexp(t, hashSuffix, a.ResourceID)
				require.NotRegexp(t, hashSuffix, string(d.Content), "no reference to a digest either")
				if a.Kind == "ConfigMap" || a.Kind == "Secret" {
					generated[a.RenderedName] = true
				}
			}
			require.True(t, generated["cfg"] || generated["sec"], "something was generated: %v", generated)
			for n := range generated {
				require.Contains(t, []string{"cfg", "sec", "extra"}, n, "a generated object keeps the name its entry writes")
			}
		})
	}
}
