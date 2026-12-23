package helm

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"strings"

	"github.com/DataDog/datadog-iac-scanner/pkg/resolver/file"
	"gopkg.in/yaml.v3"
	"helm.sh/helm/v3/pkg/chart"
)

// emittedChartFile is a file of the rendered chart, outside its templates,
// that the render emitted unchanged: name is chart-relative, and by indexes
// the splits that hold its documents.
type emittedChartFile struct {
	name string
	by   []int
}

// renderedChartFiles returns the YAML files of the rendered chart, outside its
// templates, that the render emitted unchanged: content a template reads
// through .Files and outputs as is. Scanned raw as well, each of their
// documents would be reported twice. Helm does not say which files a template
// read, so a file counts only when every one of its documents is, as the
// scanner reads it, a document of the render; one emitted in part, or
// transformed, does not. Nor does a file that may reference another one: the
// raw scan resolves the reference from the file's directory, which the
// rendered copy does not have. Only the charts whose templates use .Files are
// compared.
func renderedChartFiles(ch *chart.Chart, splits []splitManifest) []emittedChartFile {
	if ch == nil || !templatesReadFiles(ch) {
		return nil
	}
	var rendered map[string][]int
	var emitted []emittedChartFile
	for _, f := range ch.Files {
		if f == nil || !isYAMLFileName(f.Name) || file.MayReferenceYAMLFiles(f.Data) {
			continue
		}
		documents, ok := canonicalDocuments(f.Data)
		if !ok || len(documents) == 0 {
			continue
		}
		if rendered == nil {
			rendered = renderedDocuments(splits)
		}
		if by, ok := renderedIn(documents, rendered); ok {
			emitted = append(emitted, emittedChartFile{name: f.Name, by: by})
		}
	}
	return emitted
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

func isYAMLFileName(name string) bool {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".yaml", ".yml":
		return true
	}
	return false
}

// canonicalDocuments decodes each non-empty document of data as the scanner's
// YAML parser does and returns it as canonical JSON, so comments, key order and
// layout do not matter. It fails on a document that does not decode or has no
// JSON form.
func canonicalDocuments(data []byte) ([]string, bool) {
	var documents []string
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	for {
		var doc any
		err := decoder.Decode(&doc)
		if errors.Is(err, io.EOF) {
			return documents, true
		}
		if err != nil {
			return nil, false
		}
		if doc == nil {
			continue
		}
		canonical, err := json.Marshal(doc)
		if err != nil {
			return nil, false
		}
		documents = append(documents, string(canonical))
	}
}

// renderedDocuments indexes the splits holding each rendered document, as
// canonical JSON. A split that does not decode cannot hold a file's document.
func renderedDocuments(splits []splitManifest) map[string][]int {
	rendered := make(map[string][]int, len(splits))
	for i := range splits {
		documents, ok := canonicalDocuments(splits[i].content)
		if !ok {
			continue
		}
		for _, doc := range documents {
			rendered[doc] = append(rendered[doc], i)
		}
	}
	return rendered
}

// renderedIn returns the splits holding documents, when each is rendered. A
// document repeated in the file adds its splits once.
func renderedIn(documents []string, rendered map[string][]int) ([]int, bool) {
	var by []int
	seen := make(map[string]struct{}, len(documents))
	for _, doc := range documents {
		if _, ok := seen[doc]; ok {
			continue
		}
		splits, ok := rendered[doc]
		if !ok {
			return nil, false
		}
		seen[doc] = struct{}{}
		by = append(by, splits...)
	}
	return by, true
}
