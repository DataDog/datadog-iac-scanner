package kustomize

import (
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"sigs.k8s.io/kustomize/api/resmap"
	"sigs.k8s.io/kustomize/api/resource"
	"sigs.k8s.io/kustomize/api/types"
)

// Edits are what an Argo CD Application or a Flux Kustomization changes in
// what a directory builds. Neither tool builds the kustomization on disk: each
// writes another one first, Argo CD by running `kustomize edit` commands on it
// and Flux's kustomize-controller with its kustomization generator, and builds
// that one. The scanner runs the same code (see argoBuild and fluxBuild), so
// Kustomization is the file the tool builds, as the tool writes it; a finding
// is then about what is deployed, at the place of the source file that defines
// it.
type Edits struct {
	// Kustomization is the kustomization file the tool builds in place of the
	// one on disk; empty when the declaration changes nothing in it.
	Kustomization []byte
	// Labels and Annotations are set on each object once the build is done, as
	// Flux does with its commonMetadata: after every transformer, and on the
	// objects' own metadata alone.
	Labels, Annotations map[string]string
	// Namespace is the Argo CD Application's destination namespace: Argo CD
	// deploys there each namespaced object that names none, and clears the
	// namespace a cluster-scoped one names (controller state normalization).
	Namespace string
	// ClusterScoped clears the namespace a cluster-scoped object names, as
	// Argo CD does whatever the destination. It changes only manifests that
	// name a namespace no such object has, so it does not count as an edit.
	ClusterScoped bool
	// RootOnly builds with kustomize's default load restriction, which Argo CD
	// keeps: no file outside a kustomization's directory, but its bases.
	RootOnly bool
}

// IsZero reports whether the edits change none of the objects built. RootOnly
// only decides whether the build succeeds.
func (e *Edits) IsZero() bool {
	return len(e.Kustomization) == 0 && len(e.Labels) == 0 && len(e.Annotations) == 0 && e.Namespace == ""
}

// Key identifies the edits, so two declarations that change a directory the
// same way render it once.
func (e *Edits) Key() string {
	var b strings.Builder
	b.Write(e.Kustomization)
	b.WriteString("\x00" + e.Namespace)
	if e.ClusterScoped {
		b.WriteString("\x00cluster-scoped")
	}
	if e.RootOnly {
		b.WriteString("\x00root-only")
	}
	for _, m := range []map[string]string{e.Labels, e.Annotations} {
		b.WriteString("\x00")
		for _, k := range slices.Sorted(maps.Keys(m)) {
			b.WriteString(k + "=" + m[k] + "\x00")
		}
	}
	return b.String()
}

// kustomization decodes the kustomization the tool builds; nil when the edits
// leave the one on disk as it is.
func (e *Edits) kustomization() (*types.Kustomization, error) {
	if len(e.Kustomization) == 0 {
		return nil, nil
	}
	return decodeKustomization(e.Kustomization)
}

// applyAfterBuild writes what the tools write once the build is done: Flux's
// commonMetadata, as its ssa utils.SetCommonMetadata does, and Argo CD's
// destination namespace. A kind's scope is kustomize's knowledge of the
// built-in kinds; one it does not know is taken as namespaced, as kustomize
// does.
func (e *Edits) applyAfterBuild(m resmap.ResMap) (resmap.ResMap, error) {
	if len(e.Labels) == 0 && len(e.Annotations) == 0 && e.Namespace == "" && !e.ClusterScoped {
		return m, nil
	}
	for _, rs := range m.Resources() {
		if err := e.setMetadata(rs); err != nil {
			return nil, err
		}
		if err := e.setNamespace(rs); err != nil {
			return nil, err
		}
	}
	if e.ClusterScoped {
		return lastOfEachObject(m)
	}
	return m, nil
}

// lastOfEachObject keeps, of the objects that are one once their namespaces
// are normalized, the last, as Argo CD does (NormalizeTargetObjects keeps the
// last target of a resource key: group, kind, namespace and name).
func lastOfEachObject(m resmap.ResMap) (resmap.ResMap, error) {
	resources := m.Resources()
	// An object named only by generateName is one of its own, as Argo CD
	// keys it by its place.
	key := func(i int, rs *resource.Resource) string {
		name := rs.GetName()
		if name == "" {
			name = "\x00" + strconv.Itoa(i)
		}
		return rs.GetGvk().Group + "/" + rs.GetKind() + "|" + rs.GetNamespace() + "|" + name
	}
	last := make(map[string]int, len(resources))
	for i, rs := range resources {
		last[key(i, rs)] = i
	}
	if len(last) == len(resources) {
		return m, nil
	}
	kept := resmap.New()
	for i, rs := range resources {
		if last[key(i, rs)] == i {
			if err := kept.Append(rs); err != nil {
				return nil, err
			}
		}
	}
	return kept, nil
}

// setMetadata merges the labels and annotations into the object's own.
func (e *Edits) setMetadata(rs *resource.Resource) error {
	if len(e.Labels) > 0 {
		if err := rs.SetLabels(mergeMaps(rs.GetLabels(), e.Labels)); err != nil {
			return err
		}
	}
	if len(e.Annotations) > 0 {
		return rs.SetAnnotations(mergeMaps(rs.GetAnnotations(), e.Annotations))
	}
	return nil
}

// setNamespace normalizes the object's namespace for the destination.
func (e *Edits) setNamespace(rs *resource.Resource) error {
	switch {
	case rs.GetGvk().IsClusterScoped():
		if (e.ClusterScoped || e.Namespace != "") && rs.GetNamespace() != "" {
			return rs.SetNamespace("")
		}
	case e.Namespace != "" && rs.GetNamespace() == "":
		return rs.SetNamespace(e.Namespace)
	}
	return nil
}

// writtenAfterBuild returns w with what applyAfterBuild may write.
func (e *Edits) writtenAfterBuild(w model.KustomizeWriters) model.KustomizeWriters {
	if len(e.Labels) > 0 || len(e.Annotations) > 0 {
		w.ObjectMetadata = true
	}
	if e.Namespace != "" || e.ClusterScoped {
		w.ObjectNamespace = true
	}
	return w
}

// mergeMaps returns base overlaid with over, never sharing base's storage.
func mergeMaps(base, over map[string]string) map[string]string {
	if len(base) == 0 && len(over) == 0 {
		return base
	}
	out := maps.Clone(base)
	if out == nil {
		out = map[string]string{}
	}
	maps.Copy(out, over)
	return out
}
