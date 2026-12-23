package helm

import (
	"bytes"
	"path/filepath"
	"strings"

	"helm.sh/helm/v3/pkg/chart"
	"helm.sh/helm/v3/pkg/releaseutil"
	sigsyaml "sigs.k8s.io/yaml"
)

// renderedChartFiles returns the files of the rendered chart, outside its
// templates, that the render emitted unchanged: content a template reads
// through .Files and outputs as is. Scanned raw as well, each of their
// documents would be reported twice. Helm does not say which files a template
// read, so a file is covered only when every one of its documents is, as
// data, a document of the render; one it emitted in part, or transformed,
// stays scanned raw. Only the charts whose templates use .Files are compared.
func renderedChartFiles(ch *chart.Chart, splits []splitManifest) []loadedTemplate {
	if ch == nil || !templatesReadFiles(ch) {
		return nil
	}
	var rendered map[string]struct{}
	var covered []loadedTemplate
	for _, f := range ch.Files {
		if f == nil || !isManifestFileName(f.Name) {
			continue
		}
		documents, ok := canonicalDocuments(f.Data)
		if !ok || len(documents) == 0 {
			continue
		}
		if rendered == nil {
			rendered = renderedDocuments(splits)
		}
		if allRendered(documents, rendered) {
			covered = append(covered, loadedTemplate{key: helmChartPath(ch.Name(), f.Name)})
		}
	}
	return covered
}

// templatesReadFiles reports whether a template of ch, or of a chart it
// depends on, whose definitions it may include, uses .Files.
func templatesReadFiles(ch *chart.Chart) bool {
	for _, t := range ch.Templates {
		if t != nil && bytes.Contains(t.Data, []byte(".Files")) {
			return true
		}
	}
	for _, dep := range ch.Dependencies() {
		if templatesReadFiles(dep) {
			return true
		}
	}
	return false
}

func isManifestFileName(name string) bool {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".yaml", ".yml", ".json":
		return true
	}
	return false
}

// canonicalDocuments splits data as Helm splits a manifest and returns each
// non-empty document as canonical JSON, so comments, key order and layout do
// not matter. It fails on a document that does not parse.
func canonicalDocuments(data []byte) ([]string, bool) {
	var documents []string
	for _, doc := range releaseutil.SplitManifests(string(data)) {
		canonical, err := sigsyaml.YAMLToJSON([]byte(doc))
		if err != nil {
			return nil, false
		}
		if s := string(canonical); s != "null" {
			documents = append(documents, s)
		}
	}
	return documents, true
}

// renderedDocuments returns the rendered documents as canonical JSON. A
// document that does not parse cannot cover a file.
func renderedDocuments(splits []splitManifest) map[string]struct{} {
	rendered := make(map[string]struct{}, len(splits))
	for i := range splits {
		canonical, err := sigsyaml.YAMLToJSON(splits[i].content)
		if err == nil {
			rendered[string(canonical)] = struct{}{}
		}
	}
	return rendered
}

func allRendered(documents []string, rendered map[string]struct{}) bool {
	for _, doc := range documents {
		if _, ok := rendered[doc]; !ok {
			return false
		}
	}
	return true
}
