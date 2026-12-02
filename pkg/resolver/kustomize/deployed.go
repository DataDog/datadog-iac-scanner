package kustomize

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"path/filepath"
	"strings"

	"github.com/DataDog/datadog-iac-scanner/pkg/giturl"
	yamlparser "github.com/DataDog/datadog-iac-scanner/pkg/parser/yaml"
	"gopkg.in/yaml.v3"
	sigsyaml "sigs.k8s.io/yaml"
)

// Flux object kinds and API groups; constants keep the linter's duplicate
// string check quiet.
const (
	fluxKustomizationKind = "Kustomization"
	fluxGitRepoKind       = "GitRepository"
	fluxSourceGroup       = "source.toolkit.fluxcd.io"
	fluxKustomizeGroup    = "kustomize.toolkit.fluxcd.io"
)

// Field names the allowed sets below share.
const (
	// pathField names the directory a deployment declaration builds.
	pathField     = "path"
	intervalField = "interval"
	refField      = "ref"
	suspendField  = "suspend"
	timeoutField  = "timeout"
)

// fluxGitRepoAsIsSpec lists the fields of a Flux GitRepository spec that leave
// the repository's content as it is checked out. include copies other
// artifacts into it, ignore and sparseCheckout drop files, and anything else
// is unknown.
var fluxGitRepoAsIsSpec = map[string]bool{
	"url": true, intervalField: true, refField: true, "secretRef": true,
	timeoutField: true, suspendField: true, "verify": true, "provider": true,
}

// argoBuildKeys are the fields of an Argo CD Application source that leave a
// path built with Kustomize: kustomize carries the edits, ref only names the
// source for another source's value files. helm, directory, plugin and chart
// build the path some other way.
var argoBuildKeys = map[string]bool{
	"repoURL": true, pathField: true, "targetRevision": true, "name": true, refField: true, "kustomize": true,
}

// onlyKeys reports whether every key of m is in allowed.
func onlyKeys(m map[string]interface{}, allowed map[string]bool) bool {
	for k := range m {
		if !allowed[k] {
			return false
		}
	}
	return true
}

// Deployment is a directory an in-repo Argo CD Application or Flux
// Kustomization builds, and what it changes in the directory's kustomization
// first.
type Deployment struct {
	// Dir is the absolute directory built.
	Dir   string
	Edits Edits
	// Declaration is the file that declares the deployment.
	Declaration string
	// Flux is set for a Flux Kustomization: the source it builds from is an
	// artifact that leaves out what the repository's .sourceignore files name.
	Flux bool
	// App groups the sources of one Application and Seq orders them: Argo CD
	// keeps the last of the objects of one identity the sources produce.
	App string
	Seq int
	// Object names the declaring object, "Application argocd/web", so two
	// declarations in one file are told apart.
	Object string
	// Namespace is the Application's destination namespace, where an object
	// that names none is deployed.
	Namespace string
}

// deployedDirsResult carries the resolved deployments and the probe count of
// one resolution, so concurrent calls never share instrumentation state.
// Tests bound the probes to prove the resolution stays linear in sources plus
// kustomizations, where a scan per reference is quadratic.
type deployedDirsResult struct {
	Deployments []Deployment
	Dirs        []string
	Probes      int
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

// DeployedDirs returns the directories Deployments builds.
func DeployedDirs(repo string, candidates []string, repoURL string, read func(string) ([]byte, error),
	plain func(string) bool) []string {
	return DeployedDirsWithProbes(repo, candidates, repoURL, read, plain).Dirs
}

// Deployments returns what the in-repo Argo CD Applications and Flux
// Kustomizations among candidates (files the analyzer marked as mentioning
// Argo CD or Flux) build, so the planner renders each as it is deployed, even
// when another root references the directory. A path resolves from the repo
// root and counts only when the remote URL normalizes to the scanned repo; an
// empty repoURL turns the feature off. Only a candidate for which plain holds
// is read: a file a kustomization loads, or one in a directory a kustomization
// builds, may reach Argo CD or Flux transformed, so it proves nothing about
// what they deploy. Sources are indexed before references are resolved, so a
// Kustomization declared before its GitRepository is found regardless of
// order. The target revision or branch is ignored, as the scan renders the
// checkout it is given; a same-name source in another namespace is
// distinguished by the namespace.
func Deployments(repo string, candidates []string, repoURL string, read func(string) ([]byte, error),
	plain func(string) bool) []Deployment {
	return DeployedDirsWithProbes(repo, candidates, repoURL, read, plain).Deployments
}

// DeployedDirsWithProbes is Deployments with the directories they build and
// the resolution's probe count.
func DeployedDirsWithProbes(repo string, candidates []string, repoURL string,
	read func(string) ([]byte, error), plain func(string) bool) deployedDirsResult {
	// Without a test for what is read as it is, nothing is.
	if repoURL == "" || len(candidates) == 0 || plain == nil {
		return deployedDirsResult{}
	}
	scanned := giturl.Normalize(repoURL)
	var sources []fluxSource
	var kustomizations []fluxKustomization
	for _, path := range candidates {
		if !plain(path) {
			continue
		}
		content, err := read(path)
		if err != nil {
			continue
		}
		for _, doc := range decodeYAMLDocs(content) {
			sources, kustomizations = indexDeployDoc(repo, scanned, path, doc, read, sources, kustomizations)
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
	var all []Deployment
	for _, k := range kustomizations {
		all = append(all, k.deployments(byRef, &probes)...)
	}
	deployments := dedupeDeployments(all)
	dirs := make([]string, 0, len(deployments))
	seen := map[string]bool{}
	for i := range deployments {
		if dir := deployments[i].Dir; !seen[dir] {
			seen[dir] = true
			dirs = append(dirs, dir)
		}
	}
	return deployedDirsResult{Deployments: deployments, Dirs: dirs, Probes: probes}
}

// dedupeDeployments keeps one of the deployments that build a directory the
// same way, as two Applications that fan one base out to several clusters do.
// The sources of an Application with several are kept apart: their order
// decides which objects are deployed.
func dedupeDeployments(all []Deployment) []Deployment {
	perApp := map[string]int{}
	for i := range all {
		perApp[all[i].App]++
	}
	seen := map[string]bool{}
	var out []Deployment
	for i := range all {
		d := &all[i]
		key := d.Dir + "\x00" + d.Edits.Key()
		if d.Flux {
			// Flux builds from an artifact that may leave out files the
			// repository holds, so its render can fail where Argo CD's does not.
			key += "\x00flux"
		} else if perApp[d.App] > 1 {
			key += "\x00" + d.App
		}
		if !seen[key] {
			seen[key] = true
			out = append(out, *d)
		}
	}
	return out
}

// indexDeployDoc appends doc to sources when it is a Flux GitRepository, or
// to kustomizations when it is an Argo CD Application or Flux Kustomization.
func indexDeployDoc(repo, scanned, file string, doc map[string]interface{}, read func(string) ([]byte, error),
	sources []fluxSource, kustomizations []fluxKustomization) ([]fluxSource, []fluxKustomization) {
	kind, _ := doc["kind"].(string)
	switch kind {
	case fluxGitRepoKind:
		if s, ok := newFluxSource(doc); ok && s.group == fluxSourceGroup {
			sources = append(sources, s)
		}
	case "Application":
		if fluxGroup(doc) == "argoproj.io" {
			kustomizations = append(kustomizations, argoKustomization(repo, doc, scanned, file, read))
		}
	case fluxKustomizationKind:
		if k, ok := newFluxKustomization(repo, doc, file, read); ok {
			kustomizations = append(kustomizations, k)
		}
	}
	return sources, kustomizations
}

// fluxKustomization carries the deployments an Argo Application or Flux
// Kustomization declares, and the Flux sourceRef it resolves through.
type fluxKustomization struct {
	built []Deployment
	// ref is empty for Argo Applications, which carry their own repoURL.
	ref fluxRef
}

// newFluxKustomization reads a Flux Kustomization's spec path, edits and
// sourceRef. Only the kustomize.toolkit.fluxcd.io group's Kustomization
// qualifies, and its sourceRef must name a GitRepository.
func newFluxKustomization(repo string, doc map[string]interface{}, file string,
	read func(string) ([]byte, error)) (fluxKustomization, bool) {
	if fluxGroup(doc) != fluxKustomizeGroup {
		return fluxKustomization{}, false
	}
	kind, _ := doc["kind"].(string)
	if kind != fluxKustomizationKind {
		return fluxKustomization{}, false
	}
	spec, _ := doc["spec"].(map[string]interface{})
	k := fluxKustomization{}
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
	edits, ok := fluxEdits(spec)
	if !ok {
		return k, true
	}
	// An omitted or empty spec.path deploys the source's root.
	p, _ := spec[pathField].(string)
	if d, ok := repoJoin(repo, p); ok {
		k.built = append(k.built, Deployment{Dir: d, Edits: edits.withoutMissingComponents(d, read), Declaration: file, Flux: true,
			Object: "Kustomization " + objectName(doc)})
	}
	return k, true
}

// argoKustomization reads an Argo Application's sources built with Kustomize
// from the scanned repo, each with the edits the Application and the override
// files beside the path declare. A source built another way (helm, directory,
// plugin, chart) deploys no kustomization of this repository. Sources are
// numbered in order: Argo CD keeps the last of the objects of one identity.
func argoKustomization(repo string, doc map[string]interface{}, scanned, file string,
	read func(string) ([]byte, error)) fluxKustomization {
	k := fluxKustomization{}
	spec, _ := doc["spec"].(map[string]interface{})
	var sources []interface{}
	// Argo CD ignores spec.source when spec.sources is set.
	if list, ok := spec["sources"].([]interface{}); ok && len(list) > 0 {
		sources = list
	} else if source, ok := spec["source"].(map[string]interface{}); ok {
		sources = []interface{}{source}
	}
	// The override file is named for the Application alone; the Application
	// is told from another of the same name by its namespace.
	name, _ := docPath(doc, "metadata", "name").(string)
	application := objectName(doc)
	destination, _ := docPath(doc, "spec", "destination", "namespace").(string)
	for i, s := range sources {
		source, ok := s.(map[string]interface{})
		if !ok {
			continue
		}
		p, _ := source[pathField].(string)
		url, _ := source["repoURL"].(string)
		if p == "" || giturl.Normalize(url) != scanned || !onlyKeys(source, argoBuildKeys) {
			continue
		}
		dir, ok := repoJoin(repo, p)
		if !ok {
			continue
		}
		stanza, _ := source["kustomize"].(map[string]interface{})
		stanza, ok = withArgoOverrides(stanza, dir, name, read)
		if !ok {
			continue
		}
		edits, ok := argoEdits(stanza)
		if !ok {
			continue
		}
		k.built = append(k.built, Deployment{
			Dir: dir, Edits: edits.withoutMissingComponents(dir, read), Declaration: file, App: file + "#" + application, Seq: i,
			Object: "Application " + application, Namespace: destination})
	}
	return k
}

// withArgoOverrides returns the kustomize stanza of a source with the files
// Argo CD merges into it before building laid over it: .argocd-source.yaml,
// then the one named for the Application, each field replacing the last. A
// file that cannot be told absent or cannot be read leaves the build unknown.
func withArgoOverrides(stanza map[string]interface{}, dir, application string,
	read func(string) ([]byte, error)) (map[string]interface{}, bool) {
	names := []string{".argocd-source.yaml"}
	if application != "" {
		names = append(names, ".argocd-source-"+application+".yaml")
	}
	out := make(map[string]interface{}, len(stanza))
	for k, v := range stanza {
		out[k] = v
	}
	for _, n := range names {
		content, err := read(filepath.Join(dir, n))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, false
		}
		var override struct {
			Kustomize map[string]interface{} `json:"kustomize"`
		}
		if sigsyaml.Unmarshal(content, &override) != nil {
			return nil, false
		}
		for k, v := range override.Kustomize {
			out[k] = v
		}
	}
	return out, true
}

// deployments resolves the declared deployments against the source index: a
// Flux Kustomization keeps its own when its typed, namespace-qualified
// sourceRef names a GitRepository of the scanned repo; an Argo Application
// keeps those of its own repo. One index lookup per kustomization.
func (k fluxKustomization) deployments(byRef map[fluxRef]fluxSource, probes *int) []Deployment {
	if k.ref.name == "" {
		// An Argo Application: its sources were already filtered by repoURL.
		return k.built
	}
	*probes++
	if _, ok := byRef[k.ref]; ok {
		return k.built
	}
	return nil
}

// newFluxSource indexes a Flux source object.
func newFluxSource(doc map[string]interface{}) (fluxSource, bool) {
	spec, _ := doc["spec"].(map[string]interface{})
	name, _ := docPath(doc, "metadata", "name").(string)
	ns, _ := docPath(doc, "metadata", "namespace").(string)
	url, _ := spec["url"].(string)
	if name == "" || url == "" || !onlyKeys(spec, fluxGitRepoAsIsSpec) {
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
	// A JSON object may spell characters YAML cannot read, such as the \/ many
	// generators emit, so JSON is decoded as JSON first.
	if trimmed := bytes.TrimSpace(content); len(trimmed) > 0 && trimmed[0] == '{' {
		var doc map[string]interface{}
		if json.Unmarshal(trimmed, &doc) == nil {
			return appendFlattened(out, doc)
		}
	}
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
			out = appendFlattened(out, doc)
		}
	}
}

// appendFlattened appends doc, or the objects of the collection it holds:
// Kustomize flattens a kind ending in List that has an items field, and an
// Application inside one is deployed all the same.
func appendFlattened(out []map[string]interface{}, doc map[string]interface{}) []map[string]interface{} {
	kind, _ := doc["kind"].(string)
	items, isList := doc["items"].([]interface{})
	if !strings.HasSuffix(kind, "List") || !isList {
		return append(out, doc)
	}
	for _, item := range items {
		if child, ok := item.(map[string]interface{}); ok {
			out = appendFlattened(out, child)
		}
	}
	return out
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

// objectName is the namespace and name of a declaring object.
func objectName(doc map[string]interface{}) string {
	name, _ := docPath(doc, "metadata", "name").(string)
	if ns, _ := docPath(doc, "metadata", "namespace").(string); ns != "" {
		return ns + "/" + name
	}
	return name
}
