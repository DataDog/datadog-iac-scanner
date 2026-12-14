package kustomize

import (
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"sigs.k8s.io/kustomize/api/resmap"
	"sigs.k8s.io/kustomize/api/resource"
	"sigs.k8s.io/kustomize/api/types"
)

// chainTargets are the object as the kustomizations of its chain select it.
// Kustomize applies a kustomization's patches to what the kustomizations below
// it left, before its own namespace, name prefix and suffix, and its legacy
// JSON 6902 patches and replicas after them. A patch target matches the object
// by its original or its current identity, a strategic merge patch without
// target and a replicas entry by any identity it had (see resmap's Select and
// GetMatchingResourcesByAnyId), so each holds the identities before it.
type chainTargets struct {
	// seen[i] is the object as the patches of chain[i] select it, and after[i]
	// as its legacy JSON 6902 patches do: nil where it declares none.
	seen, after []resmap.ResMap
	// names are the names the object had once the render root's namespace and
	// affixes applied, as the root's replicas match it.
	names []string
}

// chainTargets replays on rs, from the identity of its source document, the
// namespace, name prefix and suffix of each kustomization of chain, deepest
// first, storing each identity it leaves as Kustomize's transformers do. A
// chain that sets none of them leaves rs as rendered. ok is false when the
// source is unknown, or the replay does not end on the rendered identity:
// what it does not model is not guessed.
func (r *Renderer) chainTargets(rs *resource.Resource, chain []string, attr *model.KustomizeAttribution) (chainTargets, bool) {
	ks, renamed, ok := r.chainKustomizations(chain)
	if !ok {
		return chainTargets{}, false
	}
	obj, ok := sourceIdentity(rs, attr, renamed)
	if !ok {
		return chainTargets{}, false
	}
	t := chainTargets{seen: make([]resmap.ResMap, len(chain)), after: make([]resmap.ResMap, len(chain))}
	for i := len(ks) - 1; i >= 0; i-- {
		k := ks[i]
		if len(k.Patches)+len(k.PatchesStrategicMerge) > 0 { //nolint:staticcheck // legacy patchesStrategicMerge
			if t.seen[i] = snapshot(obj, renamed); t.seen[i] == nil {
				return chainTargets{}, false
			}
		}
		if !renameAs(obj, k, attr.Kind) {
			return chainTargets{}, false
		}
		if len(k.PatchesJson6902) > 0 { //nolint:staticcheck // legacy patchesJson6902
			if t.after[i] = snapshot(obj, renamed); t.after[i] == nil {
				return chainTargets{}, false
			}
		}
	}
	if obj.GetName() != attr.RenderedName || obj.GetNamespace() != attr.RenderedNamespace {
		return chainTargets{}, false
	}
	for _, id := range append(obj.PrevIds(), obj.CurId()) {
		t.names = append(t.names, id.Name)
	}
	return t, true
}

// sourceIdentity returns a copy of rs under its source's name and namespace
// when the chain renames, else as rendered.
func sourceIdentity(rs *resource.Resource, attr *model.KustomizeAttribution, renamed bool) (*resource.Resource, bool) {
	// An unmatched source has no identity to replay from, which the final
	// check would refuse: the copy is not made.
	if renamed && attr.SourceName == "" {
		return nil, false
	}
	obj := rs.DeepCopy()
	if renamed && (obj.SetName(attr.SourceName) != nil || obj.SetNamespace(attr.SourceNamespace) != nil) {
		return nil, false
	}
	return obj, true
}

// chainKustomizations returns the kustomizations of chain, and whether one
// sets a namespace, a name prefix or a suffix.
func (r *Renderer) chainKustomizations(chain []string) (ks []*types.Kustomization, renamed, ok bool) {
	ks = make([]*types.Kustomization, len(chain))
	for i, p := range chain {
		if ks[i], ok = r.Kustomization(p); !ok {
			return nil, false, false
		}
		renamed = renamed || ks[i].Namespace != "" || ks[i].NamePrefix != "" || ks[i].NameSuffix != ""
	}
	return ks, renamed, true
}

// renameAs applies to obj, of kind, the namespace, name prefix and suffix of
// k, in Kustomize's order, storing the identity each leaves. The namespace
// transformer sets the namespace of a kind Kustomize does not know as
// cluster-scoped, and stores the identity either way.
func renameAs(obj *resource.Resource, k *types.Kustomization, kind string) bool {
	if k.Namespace != "" {
		obj.StorePreviousId()
		if !obj.GetGvk().IsClusterScoped() && obj.SetNamespace(k.Namespace) != nil {
			return false
		}
	}
	if affixSkipped[kind] {
		return true
	}
	for _, affix := range [][2]string{{k.NamePrefix, ""}, {"", k.NameSuffix}} {
		if affix == [2]string{} {
			continue
		}
		obj.StorePreviousId()
		if obj.SetName(affix[0]+obj.GetName()+affix[1]) != nil {
			return false
		}
	}
	return true
}

// snapshot returns obj alone in a resource map: a copy when a later
// kustomization may still change its identity.
func snapshot(obj *resource.Resource, renamed bool) resmap.ResMap {
	if renamed {
		obj = obj.DeepCopy()
	}
	m := resmap.New()
	if m.Append(obj) != nil {
		return nil
	}
	return m
}
