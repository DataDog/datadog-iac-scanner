package kustomize

import (
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"

	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"sigs.k8s.io/kustomize/api/resource"
	"sigs.k8s.io/kustomize/api/types"
)

// hashSuffix is the content hash Kustomize appends to generated objects.
var hashSuffix = regexp.MustCompile(`-[2456789bcdfghkmt]{10}$`)

const (
	configMapGeneratorID = "ConfigMapGenerator"
	secretGeneratorID    = "SecretGenerator"
)

// assignResourceIDs uses the rendered Kubernetes identity for ordinary
// resources. Generator hashes are removed only when their source entry and
// hash configuration are proven across the render.
func (r *Renderer) assignResourceIDs(res *Result, resources []*resource.Resource, g *loadGraph, expired func() bool) error {
	mode := r.renameMode(res.Reads)
	components := hasComponentKustomizations(r, res.Reads)
	hashKnown := map[string]bool{
		configMapGeneratorID: uniformGeneratorHashing(r, res.Reads, configMapGeneratorID),
		secretGeneratorID:    uniformGeneratorHashing(r, res.Reads, secretGeneratorID),
	}
	counts := make(map[string]int, len(resources))
	for i, rs := range resources {
		if expired() {
			return &RenderError{Reason: ReasonTimeout}
		}
		d := &res.Documents[i]
		name := rs.GetName()
		if d.Kustomize.Generator != nil {
			if normalized, ok := r.generatorIdentityName(d, rs, g, mode, components, hashKnown[d.Kustomize.Generator.Kind]); ok {
				name = normalized
			}
		}
		if name == "" {
			d.Kustomize.ResourceID = sourceResourceID(res.Root, d.FileName, d.SourceDocumentIndex)
		} else {
			d.Kustomize.ResourceID = renderedResourceID(rs, name)
		}
		counts[d.Kustomize.ResourceID]++
	}
	for i := range res.Documents {
		if expired() {
			return &RenderError{Reason: ReasonTimeout}
		}
		d := &res.Documents[i]
		if counts[d.Kustomize.ResourceID] > 1 {
			d.Kustomize.ResourceID = sourceResourceID(res.Root, d.FileName, d.SourceDocumentIndex)
		}
	}
	collisions := make(map[string][]int)
	for i := range res.Documents {
		collisions[res.Documents[i].Kustomize.ResourceID] = append(collisions[res.Documents[i].Kustomize.ResourceID], i)
	}
	for _, indexes := range collisions {
		if len(indexes) < 2 {
			continue
		}
		for rank, i := range indexes {
			if expired() {
				return &RenderError{Reason: ReasonTimeout}
			}
			res.Documents[i].Kustomize.ResourceID += "~" + strconv.Itoa(rank)
		}
	}
	return nil
}

func renderedResourceID(rs *resource.Resource, name string) string {
	return url.PathEscape(rs.GetGvk().Group) + "/" + url.PathEscape(rs.GetKind()) + "|" +
		url.PathEscape(rs.GetNamespace()) + "|" + url.PathEscape(name)
}

func (r *Renderer) generatorIdentityName(
	d *model.ResolvedHelm, rs *resource.Resource, g *loadGraph, mode renameMode, components, hashKnown bool,
) (string, bool) {
	if mode == renameAny || components || !hashKnown {
		return "", false
	}
	k, ok := r.Kustomization(d.FileName)
	if !ok {
		return "", false
	}
	kind := d.Kustomize.Generator.Kind
	prefix, suffix, ok := r.affixes(g.chains[d.FileName], renameAffix, g.count(d.FileName))
	if !ok {
		return "", false
	}
	entry := r.generatorName(d.FileName, kind, rs.GetName(), prefix, suffix)
	if entry == nil || generatorHashDisabled(k, entry) {
		return "", false
	}
	return prefix + entry.Name + suffix, true
}

// The global read set is used so an overlapping hash-disabled entry cannot
// make a rendered hash look like that entry's literal name. Configuration,
// rather than rendered-name coincidence, determines whether normalization is
// enabled.
func uniformGeneratorHashing(r *Renderer, reads []string, kind string) bool {
	for _, path := range reads {
		k, ok := r.Kustomization(path)
		if !ok {
			continue
		}
		if k.GeneratorOptions != nil && k.GeneratorOptions.DisableNameSuffixHash {
			return false
		}
		args := generatorArgs(k, kind)
		for i := range args {
			if args[i].Options != nil && args[i].Options.DisableNameSuffixHash {
				return false
			}
		}
	}
	return true
}

func hasComponentKustomizations(r *Renderer, reads []string) bool {
	for _, path := range reads {
		k, ok := r.Kustomization(path)
		if ok && (k.Kind == types.ComponentKind || len(k.Components) > 0) {
			return true
		}
	}
	return false
}

func sourceResourceID(root, file string, document int) string {
	rel, err := filepath.Rel(root, file)
	if err != nil {
		rel = filepath.Base(file)
	}
	index := ""
	if document >= 0 {
		index = strconv.Itoa(document)
	}
	return "source:" + url.PathEscape(filepath.ToSlash(rel)) + "#" + index
}
