package kustomize

import (
	"bytes"
	"encoding/json"
	"io/fs"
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

// Field names the allowed sets below share.
const (
	// pathField names the directory a deployment declaration builds.
	pathField     = "path"
	intervalField = "interval"
	refField      = "ref"
	suspendField  = "suspend"
	timeoutField  = "timeout"
)

// fluxGitRepoAsIsSpec lists the fields of a Flux GitRepository spec whose
// artifact the scan knows: the checkout, less what ignore and the
// .sourceignore files leave out (see FluxArtifact). include copies other
// artifacts into it, sparseCheckout keeps only some directories, and anything
// else is unknown.
var fluxGitRepoAsIsSpec = map[string]bool{
	"url": true, intervalField: true, refField: true, "secretRef": true,
	timeoutField: true, suspendField: true, "verify": true, "provider": true, "ignore": true,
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

// RepoFiles is what discovery reads of the repository: files through the
// renderer's bounded reader, and whether a path exists.
type RepoFiles struct {
	Read   func(string) ([]byte, error)
	Exists func(string) bool
	// Glob matches a pattern in its last element inside the repository.
	Glob func(string) ([]string, error)
	// Artifact is what a Flux GitRepository's artifact holds of the
	// repository; nil reads it as the checkout.
	Artifact *FluxArtifact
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
	// artifact that leaves out what the repository's .sourceignore files and
	// SourceIgnore, its GitRepository's spec.ignore, name.
	Flux         bool
	SourceIgnore string
	// Object names the declaring object, "Application argocd/web", so two
	// declarations in one file are told apart.
	Object string
	// Document is the declaring object's place in its file, telling apart two
	// objects of one name there.
	Document int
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
	// ignore is the source's spec.ignore.
	ignore string
}

// fluxRef is a Kustomization's sourceRef: the group, namespace and name it
// selects.
type fluxRef struct{ group, namespace, name string }

// DeployedDirs returns the directories Deployments builds.
func DeployedDirs(repo string, candidates []string, repoURL string, files RepoFiles,
	plain func(string) bool) []string {
	return DeployedDirsWithProbes(repo, candidates, repoURL, files, plain).Dirs
}

// Deployments returns what the in-repo Argo CD Applications and Flux
// Kustomizations among candidates (files the analyzer marked as mentioning
// Argo CD or Flux) build, so the planner renders each as it is deployed: a
// directory another root references, or one whose own root renders nothing.
// A path resolves from the repo
// root and counts only when the remote URL normalizes to the scanned repo; an
// empty repoURL turns the feature off. Only a candidate for which plain holds
// is read: a file a kustomization loads, or one in a directory a kustomization
// builds, may reach Argo CD or Flux transformed, so it proves nothing about
// what they deploy. Sources are indexed before references are resolved, so a
// Kustomization declared before its GitRepository is found regardless of
// order. The target revision or branch is ignored, as the scan renders the
// checkout it is given; a same-name source in another namespace is
// distinguished by the namespace.
func Deployments(repo string, candidates []string, repoURL string, files RepoFiles,
	plain func(string) bool) []Deployment {
	return DeployedDirsWithProbes(repo, candidates, repoURL, files, plain).Deployments
}

// DeployedDirsWithProbes is Deployments with the directories they build and
// the resolution's probe count.
func DeployedDirsWithProbes(repo string, candidates []string, repoURL string,
	files RepoFiles, plain func(string) bool) deployedDirsResult {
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
		content, err := files.Read(path)
		if err != nil {
			continue
		}
		for index, doc := range decodeYAMLDocs(content) {
			sources, kustomizations = indexDeployDoc(repo, scanned, path, index, doc, files, sources, kustomizations)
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
	for i := range kustomizations {
		all = append(all, kustomizations[i].deployments(byRef, files, &probes)...)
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
// A Flux deployment is kept apart from an Argo CD one: it builds from an
// artifact that may lack files the checkout holds.
func dedupeDeployments(all []Deployment) []Deployment {
	seen := map[string]bool{}
	var out []Deployment
	for i := range all {
		d := &all[i]
		key := d.Dir + "\x00" + d.Edits.Key()
		if d.Flux {
			key += "\x00flux\x00" + d.SourceIgnore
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
func indexDeployDoc(repo, scanned, file string, index int, doc map[string]interface{}, files RepoFiles,
	sources []fluxSource, kustomizations []fluxKustomization) ([]fluxSource, []fluxKustomization) {
	kind, _ := doc["kind"].(string)
	switch kind {
	case fluxGitRepoKind:
		if s, ok := newFluxSource(doc); ok && s.group == fluxSourceGroup {
			sources = append(sources, s)
		}
	case "Application":
		if fluxGroup(doc) == "argoproj.io" {
			kustomizations = append(kustomizations, argoKustomization(repo, doc, scanned, file, index, files))
		}
	case fluxKustomizationKind:
		if k, ok := newFluxKustomization(repo, doc, file, index); ok {
			kustomizations = append(kustomizations, k)
		}
	}
	return sources, kustomizations
}

// fluxKustomization carries the deployments an Argo Application or Flux
// Kustomization declares, and the Flux sourceRef it resolves through.
type fluxKustomization struct {
	built []Deployment
	// flux is set for a Flux Kustomization, built once its source is known.
	flux *fluxPending
	// ref is empty for Argo Applications, which carry their own repoURL.
	ref fluxRef
}

// newFluxKustomization reads a Flux Kustomization's spec path and sourceRef,
// and what it builds there: the kustomization Flux's generator writes, with
// its commonMetadata set once the build is done. Only the
// kustomize.toolkit.fluxcd.io group's Kustomization qualifies, and its
// sourceRef must name a GitRepository. A directory without a kustomization,
// for which Flux generates one from the manifests it finds, is not rendered.
func newFluxKustomization(repo string, doc map[string]interface{}, file string, index int) (fluxKustomization, bool) {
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
	// An omitted or empty spec.path deploys the source's root.
	p, _ := spec[pathField].(string)
	dir, ok := repoJoin(repo, p)
	if !ok {
		return k, true
	}
	// What it builds depends on the artifact of the source it resolves to.
	k.flux = &fluxPending{repo: repo, dir: dir, file: file, document: index, doc: doc}
	return k, true
}

// fluxPending is a Flux Kustomization whose build waits for its source.
type fluxPending struct {
	repo, dir, file string
	document        int
	doc             map[string]interface{}
}

// build is what the Kustomization deploys from the artifact of a source with
// spec.ignore ignore: the kustomization Flux's generator writes from what the
// artifact holds, and its commonMetadata. It reports false where the
// controller fails to build.
func (p *fluxPending) build(ignore string, files RepoFiles) (Deployment, bool) {
	inArtifact := func(path string) bool {
		return files.Exists(path) && (files.Artifact == nil || !files.Artifact.LacksDir(path, ignore))
	}
	// The kustomization is the one the artifact holds: of two names on disk,
	// one the artifact leaves out is not there for Flux.
	kustName, content, found := findKustomization(p.dir, RepoFiles{Read: func(path string) ([]byte, error) {
		if files.Artifact != nil && files.Artifact.Lacks([]string{path}, ignore) {
			return nil, fs.ErrNotExist
		}
		return files.Read(path)
	}})
	if found != 1 {
		return Deployment{}, false
	}
	kustomization, err := toolBuild(func() ([]byte, error) {
		return fluxBuild(p.repo, p.dir, kustName, content, p.doc, inArtifact)
	})
	if err != nil {
		return Deployment{}, false
	}
	// The file Flux builds stands for the one on disk when it says the same,
	// unless the checkout holds another name the artifact leaves out: the
	// build must then be given the artifact's.
	if _, _, onDisk := findKustomization(p.dir, files); onDisk == 1 && sameKustomization(content, kustomization) {
		kustomization = nil
	}
	labels, annotations, ok := fluxCommonMetadata(p.doc)
	if !ok {
		return Deployment{}, false
	}
	return Deployment{
		Dir: p.dir, Edits: Edits{Kustomization: kustomization, Labels: labels, Annotations: annotations},
		Declaration: p.file, Flux: true, SourceIgnore: ignore, Object: "Kustomization " + objectName(p.doc),
		Document: p.document,
	}, true
}

// findKustomization returns the kustomization file of dir, its name and
// content, and how many dir holds: none, or several, which Kustomize refuses,
// is no kustomization.
func findKustomization(dir string, files RepoFiles) (name string, content []byte, found int) {
	for _, n := range KustomizationFileNames {
		c, err := files.Read(filepath.Join(dir, n))
		if err != nil {
			continue
		}
		found++
		if found == 1 {
			name, content = n, c
		}
	}
	if found != 1 {
		return "", nil, found
	}
	return name, content, 1
}

// argoKustomization reads what an Argo Application with one source built with
// Kustomize from the scanned repo deploys: the kustomization Argo CD's
// repository server writes, with the override files beside the path merged
// into the source first. A source built another way (helm, directory, plugin,
// a chart) deploys no kustomization of this repository, and one Argo CD fails
// to build deploys nothing. An Application with several sources is not
// rendered as deployed: what it deploys depends on how Argo CD merges its
// sources, which the scan does not reproduce, so its directories are scanned as
// they are without it.
func argoKustomization(repo string, doc map[string]interface{}, scanned, file string, index int,
	files RepoFiles) fluxKustomization {
	spec, _ := doc["spec"].(map[string]interface{})
	var raw map[string]interface{}
	// Argo CD ignores spec.source when spec.sources is set.
	if list, ok := spec["sources"].([]interface{}); ok && len(list) > 0 {
		if len(list) > 1 {
			return fluxKustomization{}
		}
		raw, _ = list[0].(map[string]interface{})
	} else {
		raw, _ = spec["source"].(map[string]interface{})
	}
	// A source of another repository reads its override files there: those of
	// the same path here say nothing about it. The override files cannot change
	// the repository a source names.
	repoURL, _ := raw["repoURL"].(string)
	p, _ := raw[pathField].(string)
	dir, ok := repoJoin(repo, p)
	if raw == nil || giturl.Normalize(repoURL) != scanned || p == "" || !ok {
		return fluxKustomization{}
	}
	name, _ := docPath(doc, "metadata", "name").(string)
	namespace, _ := docPath(doc, "metadata", "namespace").(string)
	destination, _ := docPath(doc, "spec", "destination", "namespace").(string)
	project, _ := spec["project"].(string)
	source, err := mergeArgoOverrides(raw, dir, argoOverrideNames(dir, name, namespace, files.Exists), files.Read)
	if err != nil || !source.builtWithKustomize() {
		// Argo CD fails to generate the manifests, or builds them another way.
		return fluxKustomization{}
	}
	// Kustomize refuses several kustomization files, and a Kustomize source
	// with none fails; with none and no kustomize stanza, the path is a
	// directory of manifests, which Argo CD applies as they are.
	_, content, found := findKustomization(dir, files)
	if found != 1 {
		return fluxKustomization{}
	}
	kustomization, err := toolBuild(func() ([]byte, error) {
		return argoBuild(repo, dir, content, source.Kustomize, argoEnv(name, destination, project, source), files)
	})
	if err != nil {
		return fluxKustomization{}
	}
	application := objectName(doc)
	return fluxKustomization{built: []Deployment{{
		Dir: dir, Edits: Edits{Kustomization: kustomization, Namespace: destination, ClusterScoped: true, RootOnly: true},
		Declaration: file, Document: index, Object: "Application " + application,
	}}}
}

// deployments resolves the declared deployments against the source index: a
// Flux Kustomization keeps its own when its typed, namespace-qualified
// sourceRef names a GitRepository of the scanned repo; an Argo Application
// keeps those of its own repo. One index lookup per kustomization.
func (k *fluxKustomization) deployments(byRef map[fluxRef]fluxSource, files RepoFiles, probes *int) []Deployment {
	if k.flux == nil {
		// An Argo Application: its sources were already filtered by repoURL.
		return k.built
	}
	*probes++
	source, ok := byRef[k.ref]
	if !ok {
		return nil
	}
	d, ok := k.flux.build(source.ignore, files)
	if !ok {
		return nil
	}
	return []Deployment{d}
}

// newFluxSource indexes a Flux source object.
func newFluxSource(doc map[string]interface{}) (fluxSource, bool) {
	spec, _ := doc["spec"].(map[string]interface{})
	name, _ := docPath(doc, "metadata", "name").(string)
	ns, _ := docPath(doc, "metadata", "namespace").(string)
	url, _ := spec["url"].(string)
	ignore, isText := spec["ignore"].(string)
	if name == "" || url == "" || !onlyKeys(spec, fluxGitRepoAsIsSpec) || (spec["ignore"] != nil && !isText) {
		return fluxSource{}, false
	}
	group := fluxGroup(doc)
	return fluxSource{group: group, namespace: ns, name: name, url: giturl.Normalize(url), ignore: ignore}, true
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
