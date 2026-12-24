package kustomize

import (
	"slices"
	"strings"

	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"gopkg.in/yaml.v3"
	"sigs.k8s.io/kustomize/api/konfig"
	"sigs.k8s.io/kustomize/api/resmap"
	"sigs.k8s.io/kustomize/api/resource"
	"sigs.k8s.io/kustomize/api/types"
)

// sourceTarget returns a copy of rs alone in a resource map, as the patches of
// the deepest kustomization of chain select it: under the name and namespace
// of its source document when the chain renames, else as rendered. The
// patches of each kustomization then select it as Kustomize's do, once
// renameAs applied the ones below. Kustomize reads the identities an object
// had from build annotations, so a source that declares one, which the replay
// would not see, is not followed.
func (r *Renderer) sourceTarget(rs *resource.Resource, chain []string, attr *model.KustomizeAttribution,
	object sourceRef) (resmap.ResMap, *resource.Resource, bool) {
	renamed := false
	for _, p := range chain {
		k, ok := r.Kustomization(p)
		if !ok {
			return nil, nil, false
		}
		renamed = renamed || k.Namespace != "" || k.NamePrefix != "" || k.NameSuffix != ""
	}
	if object.declaresIdentity() {
		return nil, nil, false
	}
	// An unmatched source has no identity to replay from, which the final
	// check would refuse: the copy is not made.
	if renamed && attr.SourceName == "" {
		return nil, nil, false
	}
	obj := rs.DeepCopy()
	if renamed && (obj.SetName(attr.SourceName) != nil || obj.SetNamespace(attr.SourceNamespace) != nil) {
		return nil, nil, false
	}
	m := resmap.New()
	if m.Append(obj) != nil {
		return nil, nil, false
	}
	return m, obj, true
}

// previousIdentityAnnotations are the annotations Kustomize reads an object's
// previous identities from, which it resolves references under.
var previousIdentityAnnotations = []string{
	konfig.ConfigAnnoDomain + "/previousNames", konfig.ConfigAnnoDomain + "/previousNamespaces", previousKindsAnnotation,
}

// previousKindsAnnotation declares an object's previous kinds, which can make
// Kustomize skip its name affixes.
const previousKindsAnnotation = konfig.ConfigAnnoDomain + "/previousKinds"

// needsHashAnnotation makes Kustomize hash the name of the object that
// carries it with the value enabled, as a generator's are.
const (
	needsHashAnnotation = konfig.ConfigAnnoDomain + "/needsHashSuffix"
	hashEnabled         = "enabled"
)

// declaresPreviousIdentity reports whether a document, or an item of a
// collection Kustomize flattens, declares a previous identity. Another
// annotation of Kustomize's domain, such as Helm's generated marker, does not.
func declaresPreviousIdentity(doc *yaml.Node) bool {
	return annotates(doc, func(key, _ string) bool { return slices.Contains(previousIdentityAnnotations, key) })
}

// declaresPreviousKind reports whether a document, or an item of a collection
// Kustomize flattens, declares a previous kind other than kind.
func declaresPreviousKind(doc *yaml.Node, kind string) bool {
	return annotates(doc, func(key, value string) bool {
		return key == previousKindsAnnotation && slices.ContainsFunc(strings.Split(value, ","), func(k string) bool { return k != kind })
	})
}

// declaresHash reports whether a document, or an item of a collection
// Kustomize flattens, asks Kustomize to hash its name.
func declaresHash(doc *yaml.Node) bool {
	return annotates(doc, func(key, value string) bool { return key == needsHashAnnotation && value == hashEnabled })
}

// annotates reports whether an annotation of a document, or of an item of a
// collection Kustomize flattens (a kind ending in List), matches. An alias, a
// merge key or a repeated field on the way, which Kustomize resolves, counts
// as a match. A document that is not a mapping, such as a JSON patch, is no
// object.
func annotates(doc *yaml.Node, match func(key, value string) bool) bool {
	if doc.Kind == yaml.DocumentNode && len(doc.Content) == 1 {
		doc = doc.Content[0]
	}
	if doc.Kind != yaml.MappingNode {
		return doc.Kind == yaml.AliasNode
	}
	metadata, unread := plainField(doc, metadataField)
	annotations, unreadAnnotations := plainField(metadata, "annotations")
	if unread || unreadAnnotations {
		return true
	}
	if annotationMatches(annotations, match) {
		return true
	}
	kind, unreadKind := plainField(doc, kindField)
	items, unreadItems := plainField(doc, "items")
	if unreadKind || kind == nil || !strings.HasSuffix(kind.Value, "List") {
		return unreadKind
	}
	return unreadItems || items != nil && slices.ContainsFunc(items.Content, func(item *yaml.Node) bool { return annotates(item, match) })
}

// annotationMatches reports whether an annotation of mapping annotations
// matches, an alias resolved; a merge key, or a key that is not text, counts
// as one.
func annotationMatches(annotations *yaml.Node, match func(key, value string) bool) bool {
	for i := 0; annotations != nil && i+1 < len(annotations.Content); i += 2 {
		key, value := unaliased(annotations.Content[i]), unaliased(annotations.Content[i+1])
		if key.Kind != yaml.ScalarNode || isMergeKey(key) || value.Kind == yaml.ScalarNode && match(key.Value, value.Value) {
			return true
		}
	}
	return false
}

// unaliased returns the node alias n names, or n.
func unaliased(n *yaml.Node) *yaml.Node {
	if n.Kind == yaml.AliasNode && n.Alias != nil {
		return n.Alias
	}
	return n
}

// plainField returns the value of key in mapping m, and whether it may be
// other than read: an alias, a repeated key, or a merge key, which may bring
// it in.
func plainField(m *yaml.Node, key string) (value *yaml.Node, unread bool) {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil, m != nil && m.Kind == yaml.AliasNode
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		k := m.Content[i]
		switch {
		case isMergeKey(k) || k.Kind != yaml.ScalarNode:
			return nil, true
		case k.Value != key:
		case value != nil || m.Content[i+1].Kind == yaml.AliasNode:
			return nil, true
		default:
			value = m.Content[i+1]
		}
	}
	return value, false
}

func isMergeKey(k *yaml.Node) bool {
	return k.Tag == mergeTag || k.Value == mergeKey
}

// declaresIdentity reports whether a source document writes an annotation
// that steers Kustomize's identity of it, such as a previous name.
func declaresIdentity(doc *yaml.Node) bool {
	if doc.Kind == yaml.DocumentNode && len(doc.Content) == 1 {
		doc = doc.Content[0]
	}
	annotations := mappingValue(mappingValue(doc, metadataField), "annotations")
	if annotations == nil || annotations.Kind != yaml.MappingNode {
		return false
	}
	for i := 0; i < len(annotations.Content); i += 2 {
		if steersIdentity(annotations.Content[i].Value) {
			return true
		}
	}
	return false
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
	// affixSkipped is broader than Kustomize's skip list, which names
	// APIService only in apiregistration.k8s.io, and lacks Namespace, which
	// mapping never follows under a rename: a difference ends the replay off
	// the rendered name, and the patches are not followed.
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
