package kustomize

import (
	"bytes"
	"path/filepath"
	"strings"

	"github.com/DataDog/datadog-iac-scanner/pkg/giturl"
	yamlparser "github.com/DataDog/datadog-iac-scanner/pkg/parser/yaml"
	"gopkg.in/yaml.v3"
)

// Flux object kinds and API groups; constants keep the linter's duplicate
// string check quiet.
const (
	fluxKustomizationKind = "Kustomization"
	fluxGitRepoKind       = "GitRepository"
	fluxSourceGroup       = "source.toolkit.fluxcd.io"
	fluxKustomizeGroup    = "kustomize.toolkit.fluxcd.io"
)

// deployedProbes counts the source comparisons of one DeployedDirs call.
// Tests bound it to prove the resolution stays linear in sources plus
// kustomizations, where a scan per reference is quadratic.
// deployedDirsResult carries the resolved directories and the probe count of
// one resolution, so concurrent calls never share instrumentation state.
type deployedDirsResult struct {
	Dirs   []string
	Probes int
}

// fluxSource is an in-scan Flux source a Kustomization can reference: its
// group, namespace and name, and the normalized spec.url of a GitRepository.
type fluxSource struct {
	group, namespace, name string
	url                    string
}

// fluxRef is a Kustomization's sourceRef: the group, namespace and name it
// selects.
type fluxRef struct{ group, namespace, name string }

// DeployedDirs returns the kustomization directories an in-repo Argo CD
// Application or Flux Kustomization deploys as-is, so the planner renders
// them as roots even when another root references them. Only candidates
// (files the analyzer marked as mentioning Argo CD or Flux) are decoded.
// A path resolves from the repo root and is kept only when the remote URL
// normalizes to the scanned repo; an empty repoURL turns the feature off.
// Sources are indexed before references are resolved, so a Kustomization
// declared before its GitRepository is found regardless of order.
// The target revision or branch is ignored; a same-name source in another
// namespace is distinguished by the namespace below.
func DeployedDirs(repo string, candidates []string, repoURL string, read func(string) ([]byte, error)) []string {
	return DeployedDirsWithProbes(repo, candidates, repoURL, read).Dirs
}

// DeployedDirsWithProbes is DeployedDirs with the resolution's probe count.
func DeployedDirsWithProbes(repo string, candidates []string, repoURL string,
	read func(string) ([]byte, error)) deployedDirsResult {
	if repoURL == "" || len(candidates) == 0 {
		return deployedDirsResult{}
	}
	scanned := giturl.Normalize(repoURL)
	var sources []fluxSource
	var kustomizations []fluxKustomization
	for _, path := range candidates {
		content, err := read(path)
		if err != nil {
			continue
		}
		for _, doc := range decodeYAMLDocs(content) {
			sources, kustomizations = indexDeployDoc(repo, scanned, doc, sources, kustomizations)
		}
	}
	// Only the sources of the scanned repository are eligible: indexing them
	// alone keeps every reference's lookup to one entry, however many
	// same-identity sources name another repository.
	byRef := make(map[fluxRef]fluxSource, len(sources))
	for _, s := range sources {
		if s.url != scanned {
			continue
		}
		key := fluxRef{group: s.group, namespace: s.namespace, name: s.name}
		if _, ok := byRef[key]; !ok {
			byRef[key] = s
		}
	}
	probes := 0
	deployed := map[string]bool{}
	for _, k := range kustomizations {
		paths := k.deployedPaths(byRef, &probes)
		for _, p := range paths {
			deployed[p] = true
		}
	}
	out := make([]string, 0, len(deployed))
	for d := range deployed {
		out = append(out, d)
	}
	return deployedDirsResult{Dirs: out, Probes: probes}
}

// indexDeployDoc appends doc to sources when it is a Flux GitRepository, or
// to kustomizations when it is an Argo CD Application or Flux Kustomization.
func indexDeployDoc(repo, scanned string, doc map[string]interface{},
	sources []fluxSource, kustomizations []fluxKustomization) ([]fluxSource, []fluxKustomization) {
	kind, _ := doc["kind"].(string)
	switch kind {
	case fluxGitRepoKind:
		if s, ok := newFluxSource(doc); ok && s.group == fluxSourceGroup {
			sources = append(sources, s)
		}
	case "Application":
		if fluxGroup(doc) == "argoproj.io" {
			kustomizations = append(kustomizations, argoKustomization(repo, doc, scanned))
		}
	case fluxKustomizationKind:
		if k, ok := newFluxKustomization(repo, doc); ok {
			kustomizations = append(kustomizations, k)
		}
	}
	return sources, kustomizations
}

// fluxKustomization carries the deploy paths an Argo Application or Flux
// Kustomization holds, and the Flux sourceRef it resolves through.
type fluxKustomization struct {
	paths []string
	// ref is empty for Argo Applications, which carry their own repoURL.
	ref fluxRef
}

// newFluxKustomization reads a Flux Kustomization's spec path and sourceRef.
// Only the kustomize.toolkit.fluxcd.io group's Kustomization qualifies, and
// its sourceRef must name a GitRepository.
func newFluxKustomization(repo string, doc map[string]interface{}) (fluxKustomization, bool) {
	if fluxGroup(doc) != fluxKustomizeGroup {
		return fluxKustomization{}, false
	}
	kind, _ := doc["kind"].(string)
	if kind != fluxKustomizationKind {
		return fluxKustomization{}, false
	}
	spec, _ := doc["spec"].(map[string]interface{})
	k := fluxKustomization{}
	// An omitted or empty spec.path deploys the source's root.
	p, _ := spec["path"].(string)
	if d, ok := repoJoin(repo, p); ok {
		k.paths = append(k.paths, d)
	}
	ref, _ := spec["sourceRef"].(map[string]interface{})
	name, _ := ref["name"].(string)
	refKind, _ := ref["kind"].(string)
	if name == "" || refKind != fluxGitRepoKind {
		return k, false
	}
	ns, _ := docPath(doc, "metadata", "namespace").(string)
	refNS, _ := ref["namespace"].(string)
	if refNS != "" {
		ns = refNS
	}
	k.ref = fluxRef{group: fluxSourceGroup, namespace: ns, name: name}
	return k, true
}

// argoKustomization reads an Argo Application's sources whose repoURL
// normalizes to the scanned repo.
func argoKustomization(repo string, doc map[string]interface{}, scanned string) fluxKustomization {
	k := fluxKustomization{}
	spec, _ := doc["spec"].(map[string]interface{})
	keep := func(source map[string]interface{}) {
		url, _ := source["repoURL"].(string)
		if giturl.Normalize(url) != scanned {
			return
		}
		if p, _ := source["path"].(string); p != "" {
			if d, ok := repoJoin(repo, p); ok {
				k.paths = append(k.paths, d)
			}
		}
	}
	// Argo CD ignores spec.source when spec.sources is set.
	if sources, ok := spec["sources"].([]interface{}); ok && len(sources) > 0 {
		for _, s := range sources {
			if source, ok := s.(map[string]interface{}); ok {
				keep(source)
			}
		}
	} else if source, ok := spec["source"].(map[string]interface{}); ok {
		keep(source)
	}
	return k
}

// deployedPaths resolves the deploy paths against the source index: a Flux
// Kustomization keeps its paths when its typed, namespace-qualified
// sourceRef names a GitRepository of the scanned repo; an Argo Application
// keeps paths of its own repo. One index lookup per kustomization.
func (k fluxKustomization) deployedPaths(byRef map[fluxRef]fluxSource, probes *int) []string {
	if k.ref.name == "" {
		// An Argo Application: its paths were already filtered by repoURL.
		return k.paths
	}
	*probes++
	if _, ok := byRef[k.ref]; ok {
		return k.paths
	}
	return nil
}

// newFluxSource indexes a Flux source object.
func newFluxSource(doc map[string]interface{}) (fluxSource, bool) {
	spec, _ := doc["spec"].(map[string]interface{})
	name, _ := docPath(doc, "metadata", "name").(string)
	ns, _ := docPath(doc, "metadata", "namespace").(string)
	url, _ := spec["url"].(string)
	if name == "" || url == "" {
		return fluxSource{}, false
	}
	group := fluxGroup(doc)
	return fluxSource{group: group, namespace: ns, name: name, url: giturl.Normalize(url)}, true
}

func fluxGroup(doc map[string]interface{}) string {
	av, _ := doc["apiVersion"].(string)
	group, _, _ := strings.Cut(av, "/")
	return group
}

// repoJoin resolves a spec path from the repo root and refuses one that
// leaves repo. Symlinks are left to the planner, which canonicalizes every
// directory through the renderer's confined reader.
func repoJoin(repo, path string) (string, bool) {
	p := filepath.Clean(filepath.Join(repo, filepath.FromSlash(path)))
	rel, err := filepath.Rel(repo, p)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", false
	}
	return p, true
}

// decodeYAMLDocs decodes the object documents of a multi-document YAML file,
// skipping those Kustomize and the YAML parser skip and any that are not
// objects.
func decodeYAMLDocs(content []byte) []map[string]interface{} {
	var out []map[string]interface{}
	dec := yaml.NewDecoder(bytes.NewReader(content))
	for {
		var node yaml.Node
		if err := dec.Decode(&node); err != nil {
			return out
		}
		if yamlparser.IsSkippedDocument(&node, true) {
			continue
		}
		var doc map[string]interface{}
		if err := node.Decode(&doc); err == nil {
			out = append(out, doc)
		}
	}
}

func docPath(doc map[string]interface{}, keys ...string) interface{} {
	var cur interface{} = doc
	for _, k := range keys {
		m, ok := cur.(map[string]interface{})
		if !ok {
			return nil
		}
		cur = m[k]
	}
	return cur
}
