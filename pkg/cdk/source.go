/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2026 Datadog, Inc.
 */
package cdk

import (
	"context"
	"encoding/json"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/DataDog/datadog-iac-scanner/pkg/model"
)

const (
	pathMetadata     = "aws:cdk:path"
	logicalIDEntry   = "aws:cdk:logicalId"
	creationStackKey = "aws:cdk:creationStack"
	// reportedLines is how many lines around the reported one are kept as context.
	reportedLines = 2
)

// dependencyDirs hold installed packages: a frame in them is not the app's code.
var dependencyDirs = []string{"/node_modules/", "/site-packages/", "/dist-packages/", "/.venv/", "/venv/"}

// Sources places the findings of the templates a scan reads from cloud
// assemblies in the source of the apps that synthesized them: the line of the
// app that created the resource, or of the property the finding is about.
type Sources struct {
	repo string
	// realRepo is repo with links resolved, set once.
	realRepo string
	realOnce sync.Once

	mu sync.Mutex
	// assemblies indexes each assembly directory; nil when it has no manifest.
	assemblies map[string]*assemblyIndex
	// resolved maps a path in a stack trace to the repository file it is, or "".
	resolved map[string]string
	// files caches the repository files findings are reported in.
	files map[string][]byte
}

// NewSources places findings in the repository at repo.
func NewSources(repo string) *Sources {
	if abs, err := filepath.Abs(repo); err == nil {
		repo = abs
	}
	return &Sources{repo: repo, assemblies: map[string]*assemblyIndex{}, resolved: map[string]string{}, files: map[string][]byte{}}
}

type sourcesKey struct{}

// WithSources returns ctx carrying s.
func WithSources(ctx context.Context, s *Sources) context.Context {
	return context.WithValue(ctx, sourcesKey{}, s)
}

// SourcesFromContext returns the Sources of ctx, or nil.
func SourcesFromContext(ctx context.Context) *Sources {
	s, _ := ctx.Value(sourcesKey{}).(*Sources)
	return s
}

// assemblyIndex is what the manifest of one assembly directory says about its constructs.
type assemblyIndex struct {
	// traces is the creation stack trace of each construct, by path.
	traces map[string][]string
	// logicalIDs is the construct path of each logical ID, by template file.
	logicalIDs map[string]map[string]string
	// roots are where the repository was when the app ran, from EvaluationFile.
	roots []string
	// appTraces are the traces the app's own language recorded, by construct path.
	appTraces map[string][]string
	// project is the app's directory in the repository, "" when unknown.
	project string
}

// For returns where the findings of template, the parsed document of a
// CloudFormation template file in a cloud assembly, are reported, or nil when
// the file is in no assembly.
func (s *Sources) For(template string, document map[string]any) model.SourceLocator {
	index := s.assembly(filepath.Dir(template))
	if index == nil {
		return nil
	}
	name := filepath.Base(template)
	candidates := map[string][]candidate{}
	resources, _ := document["Resources"].(map[string]any)
	for id, resource := range resources {
		constructPath := index.logicalIDs[name][id]
		if r, ok := resource.(map[string]any); ok {
			if md, ok := r["Metadata"].(map[string]any); ok {
				if p, ok := md[pathMetadata].(string); ok && p != "" {
					constructPath = p
				}
			}
		}
		if c := index.candidates(strings.Trim(constructPath, "/")); len(c) > 0 {
			candidates[id] = c
		}
	}
	fallback := index.projectLocation(s)
	if len(candidates) == 0 && fallback == nil {
		return nil
	}
	return &templateSource{sources: s, candidates: candidates, roots: index.roots, fallback: fallback}
}

// candidate is a creation stack trace a resource's findings may be reported
// from, and whether the call it leads to writes the resource's properties.
type candidate struct {
	trace      []string
	properties bool
}

// candidates are the traces of the construct at constructPath, then of its
// ancestors, closest first: a resource the app created through a library, or
// in a language whose frames CDK does not record, is reported at the call of
// the closest construct the app made itself.
func (index *assemblyIndex) candidates(constructPath string) []candidate {
	var out []candidate
	for p, depth := constructPath, 0; p != ""; depth++ {
		// A resource is its construct's "Resource" child: the construct's call
		// writes its properties.
		properties := depth == 0 || depth == 1 && path.Base(constructPath) == defaultChild
		for _, trace := range [][]string{index.traces[p], index.appTraces[p]} {
			if len(trace) > 0 && !madeBySynthesis(trace) {
				out = append(out, candidate{trace: trace, properties: properties})
			}
		}
		parent := path.Dir(p)
		if parent == "." {
			break
		}
		p = parent
	}
	return out
}

// defaultChild is the id CDK gives the resource a construct wraps.
const defaultChild = "Resource"

// synthesisFrame is the line CDK writes for the library frames of a synthesis.
var synthesisFrame = regexp.MustCompile(`^\.{3}[\w$.]*\.synth in `)

// madeBySynthesis reports whether the trace is of a construct a library made
// while synthesizing: its first app frame is the app's synth call, not a call
// that made the construct.
func madeBySynthesis(trace []string) bool {
	for _, line := range trace {
		if synthesisFrame.MatchString(strings.TrimSpace(line)) {
			return true
		}
		if _, ok := parseFrame(line); ok {
			return false
		}
	}
	return false
}

// projectLocation is where findings no trace places are reported: the app's
// cdk.json, at its app command.
func (index *assemblyIndex) projectLocation(s *Sources) *model.ReportedLocation {
	if index.project == "" {
		return nil
	}
	rel := path.Join(index.project, projectFile)
	data, ok := s.read(rel)
	if !ok {
		return nil
	}
	line := 1
	for i, text := range strings.Split(string(data), "\n") {
		if strings.Contains(text, `"app"`) {
			line = i + 1
			break
		}
	}
	return reportedAt(filepath.Join(s.repo, filepath.FromSlash(rel)), data, line)
}

func (s *Sources) assembly(dir string) *assemblyIndex {
	s.mu.Lock()
	defer s.mu.Unlock()
	if index, ok := s.assemblies[dir]; ok {
		return index
	}
	index := readAssemblyIndex(dir)
	s.assemblies[dir] = index
	return index
}

func readAssemblyIndex(dir string) *assemblyIndex {
	data, err := readAssemblyFile(dir, manifestFile)
	if err != nil {
		return nil
	}
	var m manifest
	if json.Unmarshal(data, &m) != nil {
		return nil
	}
	e := readEvaluation(dir)
	index := &assemblyIndex{
		traces: map[string][]string{}, logicalIDs: map[string]map[string]string{},
		roots: e.Roots, appTraces: map[string][]string{}, project: e.Project,
	}
	for p, trace := range e.Traces {
		index.appTraces[strings.Trim(p, "/")] = trace
	}
	for _, a := range m.Artifacts {
		metadata := a.Metadata
		if a.AdditionalMetadataFile != "" {
			if data, err := readAssemblyFile(dir, a.AdditionalMetadataFile); err == nil {
				var extra map[string][]metadataEntry
				if json.Unmarshal(data, &extra) == nil {
					metadata = extra
				}
			}
		}
		for constructPath, entries := range metadata {
			constructPath = strings.Trim(constructPath, "/")
			for _, entry := range entries {
				index.add(a.Properties.TemplateFile, constructPath, entry)
			}
		}
	}
	return index
}

func (index *assemblyIndex) add(templateFile, constructPath string, entry metadataEntry) {
	switch entry.Type {
	case creationStackKey:
		var trace []string
		if json.Unmarshal(entry.Data, &trace) == nil && len(trace) > 0 {
			index.traces[constructPath] = trace
		}
	case logicalIDEntry:
		var id string
		if templateFile != "" && json.Unmarshal(entry.Data, &id) == nil && id != "" {
			if index.logicalIDs[templateFile] == nil {
				index.logicalIDs[templateFile] = map[string]string{}
			}
			index.logicalIDs[templateFile][id] = constructPath
		}
		if _, ok := index.traces[constructPath]; !ok && len(entry.Trace) > 0 {
			index.traces[constructPath] = entry.Trace
		}
	}
}

// templateSource locates the findings of one template.
type templateSource struct {
	sources *Sources
	// roots are where the repository was when the app ran.
	roots []string
	// candidates are the traces each resource may be reported from, by logical ID.
	candidates map[string][]candidate
	// fallback is where a finding no trace places is reported, or nil.
	fallback *model.ReportedLocation
}

// Locate returns the place in the app of the finding with searchKey: the
// first frame of the resource's creation stack that is the app's own code, at
// the line of the property the key names when the call writes it there.
func (t *templateSource) Locate(searchKey string) *model.ReportedLocation {
	id, property := parseSearchKey(searchKey)
	for _, c := range t.candidates[id] {
		if !c.properties {
			property = ""
		}
		if reported := t.locate(c.trace, property); reported != nil {
			return reported
		}
	}
	return t.fallback
}

func (t *templateSource) locate(trace []string, property string) *model.ReportedLocation {
	for _, line := range trace {
		f, ok := parseFrame(line)
		if !ok {
			continue
		}
		rel := t.sources.resolve(f.file, t.roots)
		if rel == "" {
			continue
		}
		data, ok := t.sources.read(rel)
		if !ok {
			continue
		}
		at := f.line
		if property != "" {
			if l := propertyLine(data, filepath.Ext(rel), f.line, f.col, property); l > 0 {
				at = l
			}
		}
		if reported := reportedAt(filepath.Join(t.sources.repo, rel), data, at); reported != nil {
			return reported
		}
	}
	return nil
}

// parseSearchKey returns the logical ID and the top property a CloudFormation
// search key names, as in Resources.Bucket.Properties.BucketEncryption.
func parseSearchKey(key string) (id, property string) {
	parts := searchKeyParts(key)
	for i := 0; i+1 < len(parts); i++ {
		if parts[i] == "Resources" && id == "" {
			id = parts[i+1]
		}
		if parts[i] == "Properties" && id != "" {
			property, _, _ = strings.Cut(parts[i+1], "[")
			return id, property
		}
	}
	return id, ""
}

// searchKeyParts splits a search key: a dotted key, or the JSON array of
// segments a rule with a structured path gets (model.SourcePath.DisplayKey).
func searchKeyParts(key string) []string {
	var segments []any
	if strings.HasPrefix(key, "[") && json.Unmarshal([]byte(key), &segments) == nil {
		parts := make([]string, 0, len(segments))
		for _, segment := range segments {
			if s, ok := segment.(string); ok {
				parts = append(parts, s)
			} else {
				parts = append(parts, "")
			}
		}
		return parts
	}
	return strings.Split(strings.NewReplacer("{{", "", "}}", "").Replace(key), ".")
}

// resolve maps a file of a stack trace to a slash path in the repository, or
// "". Only a file under the repository the app ran in, one of roots, or under
// the scanned repository itself is the app's: a file elsewhere, such as a
// linked construct library, is not, even when the repository has a file of
// the same name.
func (s *Sources) resolve(file string, roots []string) string {
	key := strings.Join(roots, "\x00") + "\x00" + file
	s.mu.Lock()
	defer s.mu.Unlock()
	if rel, ok := s.resolved[key]; ok {
		return rel
	}
	rel := s.lookup(file, roots)
	s.resolved[key] = rel
	return rel
}

func (s *Sources) lookup(file string, roots []string) string {
	p := filepath.ToSlash(strings.TrimPrefix(file, "file://"))
	for _, dir := range dependencyDirs {
		if strings.Contains(p, dir) {
			return ""
		}
	}
	for _, root := range append(slices.Clone(roots), s.repo, s.realRepoPath()) {
		root = filepath.ToSlash(root)
		if root == "" {
			continue
		}
		if rel, ok := strings.CutPrefix(p, strings.TrimSuffix(root, "/")+"/"); ok && filepath.IsLocal(rel) && s.isRepoFile(rel) {
			return rel
		}
	}
	return ""
}

// isRepoFile reports whether rel is a regular file of the repository, links
// resolved: a link must not lead a frame out of the repository.
func (s *Sources) isRepoFile(rel string) bool {
	resolved, err := filepath.EvalSymlinks(filepath.Join(s.repo, filepath.FromSlash(rel)))
	if err != nil || !s.within(resolved) {
		return false
	}
	info, err := os.Stat(resolved)
	return err == nil && info.Mode().IsRegular()
}

func (s *Sources) within(resolved string) bool {
	realRepo := s.realRepoPath()
	rel, err := filepath.Rel(realRepo, resolved)
	return realRepo != "" && err == nil && filepath.IsLocal(rel)
}

func (s *Sources) realRepoPath() string {
	s.realOnce.Do(func() {
		if r, err := filepath.EvalSymlinks(s.repo); err == nil {
			s.realRepo = r
		}
	})
	return s.realRepo
}

func (s *Sources) read(rel string) ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if data, ok := s.files[rel]; ok {
		return data, data != nil
	}
	var data []byte
	if resolved, err := filepath.EvalSymlinks(filepath.Join(s.repo, filepath.FromSlash(rel))); err == nil && s.within(resolved) {
		if d, err := readRegular(resolved); err == nil {
			data = d
		}
	}
	s.files[rel] = data
	return data, data != nil
}

func reportedAt(file string, data []byte, line int) *model.ReportedLocation {
	lines := strings.Split(strings.ReplaceAll(string(data), "\r", ""), "\n")
	if line < 1 || line > len(lines) {
		// A stale or compiled position: not a line of this file.
		return nil
	}
	reported := &model.ReportedLocation{Path: file, Line: line}
	reported.LineText = lines[line-1]
	for n := max(1, line-reportedLines); n <= min(len(lines), line+reportedLines); n++ {
		reported.Snippet = append(reported.Snippet, model.CodeLine{Position: n, Line: lines[n-1]})
	}
	return reported
}
