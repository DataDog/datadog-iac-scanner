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
	konfig.ConfigAnnoDomain + "/previousNames", konfig.ConfigAnnoDomain + "/previousNamespaces",
	konfig.ConfigAnnoDomain + "/previousKinds",
}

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

// declaresHash reports whether a document, or an item of a collection
// Kustomize flattens, asks Kustomize to hash its name.
func declaresHash(doc *yaml.Node) bool {
	return annotates(doc, func(key, value string) bool { return key == needsHashAnnotation && value == hashEnabled })
}

// annotates reports whether an annotation of a document, or of an item of a
// collection Kustomize flattens (a kind ending in List with items), matches.
// Fields are read through aliases and merge keys, in one pass over the
// nodes: decoding would compare every pair of keys. Every occurrence of a
// field counts, whichever one Kustomize keeps: its merge and duplicate-key
// precedence is not reproduced. A document that is not a mapping, such as a
// JSON patch, is no object.
func annotates(doc *yaml.Node, match func(key, value string) bool) bool {
	return annotatesNode(doc, match, map[*yaml.Node]bool{})
}

// annotatesNode is annotates, each document once: an alias may make a list
// hold itself.
func annotatesNode(doc *yaml.Node, match func(key, value string) bool, seen map[*yaml.Node]bool) bool {
	doc = resolvedNode(doc)
	if doc == nil || doc.Kind != yaml.MappingNode || seen[doc] {
		return false
	}
	seen[doc] = true
	fields := allFields(doc)
	// A mapping several fields alias is read once in each role.
	seenMetadata, seenAnnotations := map[*yaml.Node]bool{}, map[*yaml.Node]bool{}
	for _, metadata := range fields[metadataField] {
		if seenMetadata[metadata] {
			continue
		}
		seenMetadata[metadata] = true
		for _, annotations := range allFields(metadata)["annotations"] {
			if seenAnnotations[annotations] {
				continue
			}
			seenAnnotations[annotations] = true
			for key, values := range allFields(annotations) {
				if slices.ContainsFunc(values, func(v *yaml.Node) bool { return v.Kind == yaml.ScalarNode && match(key, v.Value) }) {
					return true
				}
			}
		}
	}
	if !slices.ContainsFunc(fields[kindField], func(k *yaml.Node) bool { return strings.HasSuffix(k.Value, "List") }) {
		return false
	}
	for _, items := range fields["items"] {
		if items.Kind == yaml.SequenceNode &&
			slices.ContainsFunc(items.Content, func(item *yaml.Node) bool { return annotatesNode(item, match, seen) }) {
			return true
		}
	}
	return false
}

// resolvedNode returns n, through a document and an alias.
func resolvedNode(n *yaml.Node) *yaml.Node {
	if n != nil && n.Kind == yaml.DocumentNode && len(n.Content) == 1 {
		n = n.Content[0]
	}
	for n != nil && n.Kind == yaml.AliasNode {
		n = n.Alias
	}
	return n
}

// allFields returns every value of every field of mapping m, values
// resolved, those its merge keys bring in included. Each mapping is read once.
func allFields(m *yaml.Node) map[string][]*yaml.Node {
	fields := map[string][]*yaml.Node{}
	collectFields(resolvedNode(m), fields, map[*yaml.Node]bool{})
	return fields
}

func collectFields(m *yaml.Node, fields map[string][]*yaml.Node, seen map[*yaml.Node]bool) {
	if m == nil || m.Kind != yaml.MappingNode || seen[m] {
		return
	}
	seen[m] = true
	for i := 0; i+1 < len(m.Content); i += 2 {
		key, value := resolvedNode(m.Content[i]), resolvedNode(m.Content[i+1])
		switch {
		case key == nil || value == nil:
		case key.Tag == mergeTag || key.Value == mergeKey:
			merged := []*yaml.Node{value}
			if value.Kind == yaml.SequenceNode {
				merged = value.Content
			}
			for _, mm := range merged {
				collectFields(resolvedNode(mm), fields, seen)
			}
		default:
			fields[key.Value] = append(fields[key.Value], value)
		}
	}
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
