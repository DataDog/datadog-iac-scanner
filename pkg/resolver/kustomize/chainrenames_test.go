package kustomize

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// TestRenderPatchWritesUnderRenames checks that a patch is recorded as applying
// to an object exactly when Kustomize applied it, through the namespaces and
// name affixes of the chain: each kustomization's patches select the object
// under the identities it had there.
func TestRenderPatchWritesUnderRenames(t *testing.T) {
	deploy := strings.Replace(identityDeployment, "spec:\n", "spec:\n  replicas: 1\n", 1)
	json := func(field, target string) string {
		return field + ":\n- target: " + target + "\n  patch: |-\n    - op: replace\n      path: /spec/replicas\n      value: 7\n"
	}
	smp := func(name string) string {
		return "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: " + name + "\nspec:\n  replicas: 7\n"
	}
	ingress := "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: i\n  annotations: {nginx.ingress.kubernetes.io/auth-secret: s}\nspec: {}\n"
	authSecret := func(value string) string {
		return "patches:\n- target: {kind: Ingress, annotationSelector: nginx.ingress.kubernetes.io/auth-secret=" + value +
			"}\n  patch: |-\n    - op: add\n      path: /spec/ingressClassName\n      value: x\n"
	}
	tree := func(files map[string]string) map[string]string {
		out := map[string]string{"base/kustomization.yaml": "resources: [deploy.yaml]\n", "base/deploy.yaml": deploy}
		for k, v := range files {
			out[k] = v
		}
		return out
	}
	for name, tc := range map[string]struct {
		files   map[string]string
		applies bool
	}{
		"a target naming the source under a prefix": {
			files: tree(map[string]string{"o/kustomization.yaml": "resources: [../base]\nnamePrefix: dev-\n" + json("patches", "{kind: Deployment, name: web}")}), applies: true,
		},
		"a target naming what the kustomization's own prefix gives": {
			files: tree(map[string]string{"o/kustomization.yaml": "resources: [../base]\nnamePrefix: dev-\n" + json("patches", "{kind: Deployment, name: dev-web}")}),
		},
		"a legacy JSON patch naming what the kustomization's own prefix gives": {
			files: tree(map[string]string{"o/kustomization.yaml": "resources: [../base]\nnamePrefix: dev-\n" + json("patchesJson6902", "{group: apps, version: v1, kind: Deployment, name: dev-web}")}), applies: true,
		},
		"a legacy JSON patch naming the source under a suffix": {
			files: tree(map[string]string{"o/kustomization.yaml": "resources: [../base]\nnameSuffix: -dev\n" + json("patchesJson6902", "{group: apps, version: v1, kind: Deployment, name: web}")}), applies: true,
		},
		"a strategic merge patch under a namespace": {
			files: tree(map[string]string{"o/kustomization.yaml": "resources: [../base]\nnamespace: prod\npatches:\n- path: fix.yaml\n", "o/fix.yaml": smp("web")}), applies: true,
		},
		"a target naming the namespace the kustomization's own namespace gives": {
			files: tree(map[string]string{"o/kustomization.yaml": "resources: [../base]\nnamespace: prod\n" + json("patches", "{kind: Deployment, namespace: prod}")}),
		},
		"a target naming a base's namespace": {
			files: tree(map[string]string{
				"base/kustomization.yaml": "resources: [deploy.yaml]\nnamespace: basens\n",
				"o/kustomization.yaml":    "resources: [../base]\nnamespace: overns\n" + json("patches", "{kind: Deployment, namespace: basens}"),
			}), applies: true,
		},
		"a target naming the name a base's prefix gives": {
			files: tree(map[string]string{
				"base/kustomization.yaml": "resources: [deploy.yaml]\nnamePrefix: b-\n",
				"o/kustomization.yaml":    "resources: [../base]\n" + json("patches", "{kind: Deployment, name: b-web}"),
			}), applies: true,
		},
		"a target naming a name between the source's and the current one": {
			files: tree(map[string]string{
				"base/kustomization.yaml": "resources: [deploy.yaml]\nnamePrefix: a-\n",
				"mid/kustomization.yaml":  "resources: [../base]\nnamePrefix: b-\n",
				"o/kustomization.yaml":    "resources: [../mid]\nnamePrefix: c-\n" + json("patches", "{kind: Deployment, name: a-web}"),
			}),
		},
		"a strategic merge patch naming a name between the source's and the current one": {
			files: tree(map[string]string{
				"base/kustomization.yaml": "resources: [deploy.yaml]\nnamePrefix: a-\n",
				"mid/kustomization.yaml":  "resources: [../base]\nnamePrefix: b-\n",
				"o/kustomization.yaml":    "resources: [../mid]\npatches:\n- path: fix.yaml\n",
				"o/fix.yaml":              smp("a-web"),
			}), applies: true,
		},
		"a strategic merge patch naming a namespace between the source's and the current one": {
			files: tree(map[string]string{
				"base/kustomization.yaml": "resources: [deploy.yaml]\nnamespace: basens\n",
				"mid/kustomization.yaml":  "resources: [../base]\nnamespace: midns\n",
				"o/kustomization.yaml":    "resources: [../mid]\npatches:\n- path: fix.yaml\n",
				"o/fix.yaml":              strings.Replace(smp("web"), "  name: web\n", "  name: web\n  namespace: basens\n", 1),
			}), applies: true,
		},
		"a base's patch under an overlay's prefix and namespace": {
			files: tree(map[string]string{
				"base/kustomization.yaml": "resources: [deploy.yaml]\n" + json("patches", "{kind: Deployment, name: web}"),
				"o/kustomization.yaml":    "resources: [../base]\nnamePrefix: dev-\nnamespace: prod\n",
			}), applies: true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			res, err := render(t, writeTree(t, tc.files), "o")
			require.NoError(t, err)
			var d *model.ResolvedHelm
			for i := range res.Documents {
				if res.Documents[i].Kustomize.Kind == "Deployment" {
					d = &res.Documents[i]
				}
			}
			require.NotNil(t, d)
			require.Equal(t, tc.applies, strings.Contains(string(d.Content), "replicas: 7"), "Kustomize's own render")
			require.False(t, d.Kustomize.Writers.Any, "the patches are followed")
			written := slices.ContainsFunc(patchedNodes(d.Kustomize), func(n string) bool { return strings.HasPrefix(n, "spec.replicas set ") })
			require.Equal(t, tc.applies, written, "%v", patchedNodes(d.Kustomize))
		})
	}

	// Other objects and transformers: the nodes recorded, nil when the patches
	// are not followed.
	for name, tc := range map[string]struct {
		files map[string]string
		kind  string
		want  []string
	}{
		"a cluster-scoped object keeps no namespace": {
			files: map[string]string{
				"base/kustomization.yaml": "resources: [role.yaml]\n",
				"base/role.yaml":          "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata:\n  name: r\nrules: []\n",
				"o/kustomization.yaml": "resources: [../base]\nnamespace: prod\nnamePrefix: dev-\npatches:\n- target: {kind: ClusterRole, name: r}\n" +
					"  patch: |-\n    - op: add\n      path: /aggregationRule\n      value: {}\n",
			},
			kind: "ClusterRole", want: []string{"aggregationRule set o/kustomization.yaml:9 root"},
		},
		// Kustomize rewrites an annotation naming a renamed object once the
		// patches selected by it, whether they matched it as written or as
		// rendered.
		"an annotation selector on the name a prefix rewrites": {
			files: map[string]string{
				"base/kustomization.yaml": "resources: [ing.yaml]\n", "base/ing.yaml": "apiVersion: v1\nkind: Secret\nmetadata:\n  name: s\n---\n" + ingress,
				"o/kustomization.yaml": "resources: [../base]\nnamePrefix: dev-\n" + authSecret("s"),
			},
			kind: "Ingress",
		},
		"an annotation selector on the name a prefix gives": {
			files: map[string]string{
				"base/kustomization.yaml": "resources: [ing.yaml]\n", "base/ing.yaml": "apiVersion: v1\nkind: Secret\nmetadata:\n  name: s\n---\n" + ingress,
				"o/kustomization.yaml": "resources: [../base]\nnamePrefix: dev-\n" + authSecret("dev-s"),
			},
			kind: "Ingress",
		},
		"an annotation selector on the name a generator's hash rewrites": {
			files: map[string]string{
				"o/ing.yaml":           ingress,
				"o/kustomization.yaml": "resources: [ing.yaml]\nsecretGenerator:\n- name: s\n  literals: [a=b]\n" + authSecret("s"),
			},
			kind: "Ingress",
		},
		"an annotation selector beside a generator that cannot hash": {
			files: map[string]string{
				"o/ing.yaml": ingress,
				"o/kustomization.yaml": "resources: [ing.yaml]\nsecretGenerator:\n- name: s\n  literals: [a=b]\n" +
					"  options: {disableNameSuffixHash: true}\n" + authSecret("s"),
			},
			kind: "Ingress", want: []string{"spec.ingressClassName set o/kustomization.yaml:11 root"},
		},
		"a label selector under a prefix and a generator": {
			files: tree(map[string]string{
				"base/deploy.yaml": strings.Replace(deploy, "  name: web\n", "  name: web\n  labels: {app: web}\n", 1),
				"o/kustomization.yaml": "resources: [../base]\nnamePrefix: dev-\nconfigMapGenerator:\n- name: cfg\n  literals: [a=b]\n" +
					json("patches", "{labelSelector: app=web}"),
			}),
			want: []string{"spec.replicas set o/kustomization.yaml:11 root"},
		},
		"root replicas naming the source": {
			files: tree(map[string]string{"o/kustomization.yaml": "resources: [../base]\nnamePrefix: dev-\nreplicas:\n- name: web\n  count: 7\n"}),
			want:  []string{"spec.replicas set o/kustomization.yaml:5 root"},
		},
		"root replicas naming the prefixed name": {
			files: tree(map[string]string{"o/kustomization.yaml": "resources: [../base]\nnamePrefix: dev-\nreplicas:\n- name: dev-web\n  count: 7\n"}),
			want:  []string{"spec.replicas set o/kustomization.yaml:5 root"},
		},
		// Kustomize reads previous identities from build annotations a
		// source may write, which the replay does not see.
		"a source declaring a previous name": {
			files: tree(map[string]string{
				"base/deploy.yaml": strings.Replace(deploy, "  name: web\n", "  name: web\n  annotations:\n    internal.config.kubernetes.io/previousNames: api\n"+
					"    internal.config.kubernetes.io/previousNamespaces: default\n    internal.config.kubernetes.io/previousKinds: Deployment\n", 1),
				"o/kustomization.yaml": "resources: [../base]\nnamespace: prod\n" + json("patches", "{kind: Deployment, name: api}"),
			}),
		},
	} {
		t.Run(name, func(t *testing.T) {
			kind := tc.kind
			if kind == "" {
				kind = "Deployment"
			}
			a := objectOf(t, tc.files, kind)
			if tc.want == nil {
				require.Nil(t, a.Patches)
				require.True(t, a.Writers.Any)
				return
			}
			require.Equal(t, tc.want, patchedNodes(a))
			require.False(t, a.Writers.Replicas)
		})
	}
}

// TestPatchWritesEndOnTheRenderedIdentity checks that the patches are not
// followed when the replay of the chain's renames does not explain the
// rendered identity.
func TestPatchWritesEndOnTheRenderedIdentity(t *testing.T) {
	dir := writeTree(t, map[string]string{"o/kustomization.yaml": "resources: [deploy.yaml]\nnamePrefix: dev-\nnamespace: prod\n", "o/deploy.yaml": identityDeployment})
	r := NewRenderer(vfs.Default(), dir, 5<<20)
	res, err := r.Render(context.Background(), filepath.Join(dir, "o"), nil)
	require.NoError(t, err)
	require.Len(t, res.Documents, 1)
	attr := *res.Documents[0].Kustomize
	rs, err := resourceFactory.FromBytes(res.Documents[0].Content)
	require.NoError(t, err)
	chain := []string{filepath.Join(dir, "o", "kustomization.yaml")}
	object := sourceRef{r: r, file: res.Documents[0].FileName, index: res.Documents[0].SourceDocumentIndex}
	follow := func(a *model.KustomizeAttribution) bool {
		_, _, ok := r.patchWrites(rs, a, chain, nil, map[string]*model.KustomizePatchSource{}, map[string][]string{}, model.KustomizeWriters{}, object)
		return ok
	}

	require.True(t, follow(&attr))
	for name, edit := range map[string]func(a *model.KustomizeAttribution){
		"another source name":        func(a *model.KustomizeAttribution) { a.SourceName = "api" },
		"no source":                  func(a *model.KustomizeAttribution) { a.SourceName = "" },
		"another rendered namespace": func(a *model.KustomizeAttribution) { a.RenderedNamespace = "dev" },
	} {
		edited := attr
		edit(&edited)
		require.False(t, follow(&edited), name)
	}
}

// TestRenderPatchWritesBesideAChartsObjects checks that a chart inflated beside
// an overlay's own resources leaves their patches followed under its renames,
// while the chart's objects answer at their helmCharts entry.
func TestRenderPatchWritesBesideAChartsObjects(t *testing.T) {
	files := helmTree("namePrefix: dev-\nnamespace: prod\nresources: [own.yaml]\nhelmCharts:\n  - name: web\n"+
		"patches:\n- target: {kind: Deployment, name: own}\n  patch: |-\n    - op: replace\n      path: /spec/replicas\n      value: 7\n",
		map[string]string{"o/own.yaml": strings.Replace(identityDeployment, "name: web", "name: own", 1)})
	res, err := render(t, writeTree(t, files), "o")
	require.NoError(t, err)
	require.Len(t, res.Documents, 2)
	for _, d := range res.Documents {
		a := d.Kustomize
		if a.Generator != nil {
			require.Equal(t, helmGeneratorKind, a.Generator.Kind)
			require.Nil(t, a.Patches, "a chart's object has no source to patch")
			continue
		}
		require.Equal(t, "dev-own", a.RenderedName)
		require.False(t, a.Writers.Any)
		require.Equal(t, []string{"spec.replicas set o/kustomization.yaml:11 root"}, patchedNodes(a))
	}
}

// TestAnnotationsReadLikeKustomize reads annotations through aliases and merge
// keys, in time linear in the document.
func TestAnnotationsReadLikeKustomize(t *testing.T) {
	doc := func(src string) *yaml.Node {
		var n yaml.Node
		require.NoError(t, yaml.Unmarshal([]byte(src), &n))
		return &n
	}
	previous := "internal.config.kubernetes.io/previousNames"
	for name, tc := range map[string]struct {
		src      string
		previous bool
	}{
		"plain":       {"kind: Secret\nmetadata:\n  annotations: {" + previous + ": old}\n", true},
		"a merge key": {"kind: Secret\nx: &p {" + previous + ": old}\nmetadata:\n  annotations:\n    <<: *p\n", true},
		"an aliased metadata": {
			"kind: Secret\nx: &m {annotations: {" + previous + ": old}}\nmetadata: *m\n", true,
		},
		"another annotation":  {"kind: Secret\nmetadata:\n  annotations: {a: " + previous + "}\n", false},
		"a JSON patch":        {"- op: add\n  path: /metadata/annotations\n  value: {" + previous + ": old}\n", false},
		"items of a non-list": {"kind: Bundle\nitems:\n- metadata: {annotations: {" + previous + ": old}}\n", false},
		"items of a list":     {"kind: SecretList\nitems:\n- metadata: {annotations: {" + previous + ": old}}\n", true},
	} {
		require.Equal(t, tc.previous, declaresPreviousIdentity(doc(tc.src)), name)
	}
	hash := "internal.config.kubernetes.io/needsHashSuffix"
	anchors := "on: &on {" + hash + ": enabled}\noff: &off {" + hash + ": disabled}\n"
	// Any enabled occurrence counts: Kustomize's precedence is not reproduced.
	for name, tc := range map[string]struct {
		annotations string
		hashes      bool
	}{
		"enabled":                    {"{" + hash + ": enabled}", true},
		"disabled":                   {"{" + hash + ": disabled}", false},
		"merged":                     {"{<<: *on}", true},
		"merged, then its own":       {"{<<: *on, " + hash + ": disabled}", true},
		"merged in either order":     {"{<<: [*off, *on]}", true},
		"repeated":                   {"{" + hash + ": disabled, " + hash + ": enabled}", true},
		"through a nested merge":     {"{<<: [{<<: *off}, *on]}", true},
		"only disabled, merged":      {"{<<: [*off, {<<: *off}]}", false},
		"a merge that merges itself": {"&self {<<: *self}", false},
	} {
		require.Equal(t, tc.hashes, declaresHash(doc(anchors+"metadata:\n  annotations: "+tc.annotations+"\n")), name)
	}
	// One mapping read as metadata, through a merge, then as annotations.
	require.True(t, declaresHash(doc("m: &m {"+hash+": enabled}\nkind: Secret\n<<: {metadata: *m}\nmetadata: {annotations: *m}\n")))
	// A list that holds itself through an alias ends.
	require.False(t, declaresPreviousIdentity(doc("&l {kind: List, items: [*l, {metadata: {name: a}}]}\n")))
	require.True(t, declaresPreviousIdentity(doc("&l {kind: List, items: [*l, {metadata: {annotations: {"+previous+": old}}}]}\n")))

	// Nested aliases that would expand exponentially: each mapping is walked once.
	var bomb strings.Builder
	bomb.WriteString("a0: &a0 {k: v}\n")
	for i := 1; i < 40; i++ {
		fmt.Fprintf(&bomb, "a%d: &a%d {<<: [*a%d, *a%d]}\n", i, i, i-1, i-1)
	}
	bomb.WriteString("kind: Secret\nmetadata:\n  annotations: *a39\n")
	// Many annotations: decoding them would compare every pair of keys.
	var many strings.Builder
	many.WriteString("kind: Secret\nmetadata:\n  annotations:\n")
	for i := 0; i < 50000; i++ {
		fmt.Fprintf(&many, "    a%d: v\n", i)
	}
	// Many fields aliasing one large annotations map: it is read once.
	var aliased strings.Builder
	aliased.WriteString("big: &big\n")
	for i := 0; i < 20000; i++ {
		fmt.Fprintf(&aliased, "  a%d: v\n", i)
	}
	aliased.WriteString("kind: Secret\nmetadata:\n")
	for i := 0; i < 2000; i++ {
		fmt.Fprintf(&aliased, "  annotations: *big\n")
	}
	for name, src := range map[string]string{"aliases": bomb.String(), "annotations": many.String(), "aliased annotations": aliased.String()} {
		n := doc(src)
		start := time.Now()
		require.False(t, declaresPreviousIdentity(n), name)
		require.Less(t, time.Since(start), 2*time.Second, name)
	}
}
