package kustomize

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"strconv"
	"strings"
	"sync"

	yamlparser "github.com/DataDog/datadog-iac-scanner/pkg/parser/yaml"
	"gopkg.in/yaml.v3"
	"sigs.k8s.io/kustomize/api/types"
)

// Kustomize records the file an object comes from in its origin annotation,
// never the document of that file. To tell the document, the adapter stamps
// every document of a file a kustomization lists as a resource or a patch,
// and every generator entry, with an annotation of its own: Kustomize carries
// annotations through its build, and a patch merges its own into the object
// it patches. Mapping reads the stamps back and strips them before anything
// else sees the object. A document that is not stamped is mapped to no
// document.

// markerTag is the start of every marker key; a random part per renderer
// makes keys a repository cannot write.
const markerTag = "iac-scanner.invalid/m"

// markerRef is what a marker stands for: the document at index of file, as
// decodeSource counts them, or with generator set (ConfigMapGenerator or
// SecretGenerator) the entry at index of that field of the kustomization file.
type markerRef struct {
	file      string
	index     int
	generator string
}

// stampRegistry holds a renderer's markers, which its renders share: a key
// stands for the same document or entry in every render, so a file read by
// several roots is stamped once.
type stampRegistry struct {
	mu     sync.Mutex
	prefix string
	refs   map[string]markerRef
	ids    map[markerRef]string
	files  map[stampKey]stampedFile
}

// stampKey is a file as served with or without filling empty annotations.
type stampKey struct {
	file string
	fill bool
}

// stampedFile is what stamping raw gave: out, or nothing when ok is false.
type stampedFile struct {
	raw, out   []byte
	filled, ok bool
}

func newStampRegistry() *stampRegistry {
	return &stampRegistry{prefix: markerTag + markerNonce() + "-", refs: map[string]markerRef{},
		ids: map[markerRef]string{}, files: map[stampKey]stampedFile{}}
}

// add returns the marker key of ref, the same every time.
func (s *stampRegistry) add(ref markerRef) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	id, ok := s.ids[ref]
	if !ok {
		id = strconv.Itoa(len(s.refs))
		s.refs[id] = ref
		s.ids[ref] = id
	}
	return s.prefix + id
}

// lookup returns what the marker key stands for; ok is false for a key not
// under the prefix, made is false for one under it the registry never made.
func (s *stampRegistry) lookup(key string) (ref markerRef, ok, made bool) {
	id, ok := strings.CutPrefix(key, s.prefix)
	if !ok {
		return markerRef{}, false, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	ref, made = s.refs[id]
	return ref, true, made
}

// documents returns content, the file at abs, with its documents stamped,
// from an earlier render's stamping of the same content when there is one.
func (s *stampRegistry) documents(abs string, content []byte, fill bool) stampedFile {
	k := stampKey{abs, fill}
	s.mu.Lock()
	got, ok := s.files[k]
	s.mu.Unlock()
	if ok && bytes.Equal(got.raw, content) {
		return got
	}
	got = s.stampDocuments(abs, content, fill)
	got.raw = content
	s.mu.Lock()
	s.files[k] = got
	s.mu.Unlock()
	return got
}

// markers is one render's view of its renderer's markers.
type markers struct {
	mu  sync.Mutex
	reg *stampRegistry
	// listed are the files a kustomization the render read lists as
	// resources, bases or patches; inputs those a kustomization of the planned
	// graph, or one the render read, reads as anything else (a generator's
	// data, replacements, configurations, transformers), which are never
	// stamped: a generator hashes what it reads.
	listed, inputs map[string]bool
	// resources and patches are the listed files a kustomization lists as
	// resources or bases, and as patches.
	resources, patches map[string]bool
	// stamped are the files served with markers, true for those where an empty
	// annotations field was made a mapping; stampedInput is set when a stamped
	// file is, or later becomes, an input, or a filled one a patch.
	stamped      map[string]bool
	stampedInput bool
	// unstampedMerge is set when a generator entry that may merge into or
	// replace another object could not be stamped: what it writes into a
	// ConfigMap or Secret would go unseen.
	unstampedMerge bool
	// off is set when the render's root is not planned: nothing is stamped.
	off bool
}

func newMarkers(reg *stampRegistry, plan *PlannedRoot) *markers {
	m := &markers{reg: reg, listed: map[string]bool{}, inputs: map[string]bool{}, resources: map[string]bool{},
		patches: map[string]bool{}, stamped: map[string]bool{}}
	if plan == nil || plan.Skip != "" {
		m.off = true
		return m
	}
	for f := range plan.Inputs {
		m.inputs[f] = true
	}
	return m
}

// nonceBytes is the length of a marker nonce before encoding.
const nonceBytes = 8

// markerNonce returns the random part of a renderer's marker keys.
func markerNonce() string {
	b := make([]byte, nonceBytes)
	if _, err := rand.Read(b); err != nil {
		return "0"
	}
	return hex.EncodeToString(b)
}

// register records what the kustomization k, loaded from dirs, lists and
// reads; resolve maps a path to its canonical form.
func (m *markers) register(k *types.Kustomization, dirs []string, resolve func(string) (string, bool)) {
	if m == nil {
		return
	}
	refs := refsOf(k)
	resources := entries(k)
	var patches []string
	for _, p := range k.Patches {
		patches = append(patches, p.Path)
	}
	for _, p := range k.PatchesStrategicMerge { //nolint:staticcheck // legacy patches still render
		if !IsInlinePatch(string(p)) {
			patches = append(patches, string(p))
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, d := range dirs {
		for _, f := range localFiles(d, resources, resolve) {
			m.listed[f] = true
			m.resources[f] = true
		}
		for _, f := range localFiles(d, patches, resolve) {
			m.listed[f] = true
			m.patches[f] = true
			if m.stamped[f] {
				m.stampedInput = true
			}
		}
		for _, f := range localFiles(d, refs.inputs, resolve) {
			m.inputs[f] = true
			if _, ok := m.stamped[f]; ok {
				m.stampedInput = true
			}
		}
	}
}

// serve returns content, the file at abs, as Kustomize is served it: with its
// documents stamped when it is listed and read as nothing else.
func (m *markers) serve(abs string, content []byte) []byte {
	if m == nil {
		return content
	}
	m.mu.Lock()
	if m.off || !m.listed[abs] || m.inputs[abs] {
		m.mu.Unlock()
		return content
	}
	fill := !m.patches[abs]
	m.mu.Unlock()
	got := m.reg.documents(abs, content, fill)
	if !got.ok {
		return content
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stamped[abs] = m.stamped[abs] || got.filled
	return got.out
}

// stampDocuments stamps the documents of content that can be: see
// stampObject. A collection is not, nor is an object Kustomize hashes whole,
// one of another kind than ConfigMap and Secret that asks for its name to be
// hashed. fill is passed to stampObject; ok is false when nothing is stamped.
func (s *stampRegistry) stampDocuments(abs string, content []byte, fill bool) stampedFile {
	dec := yaml.NewDecoder(bytes.NewReader(content))
	var all []*yaml.Node
	index, stamped, filled := 0, false, false
	for {
		node := &yaml.Node{}
		err := dec.Decode(node)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return stampedFile{}
		}
		all = append(all, node)
		if yamlparser.IsSkippedDocument(node, true) {
			continue
		}
		i := index
		index++
		if !stampable(node) {
			continue
		}
		done, f := stampObject(node.Content[0], func() string { return s.add(markerRef{file: abs, index: i}) }, fill)
		stamped, filled = stamped || done, filled || f
	}
	if !stamped {
		return stampedFile{}
	}
	out, ok := encodeDocuments(all)
	return stampedFile{out: out, filled: filled, ok: ok}
}

// stampable reports whether the document node may take a marker: an object,
// not a collection, that Kustomize does not hash whole.
func stampable(node *yaml.Node) bool {
	kind, unread := plainField(node.Content[0], kindField)
	return !unread && kind != nil && kind.Kind == yaml.ScalarNode && !isCollection(node, kind.Value) &&
		(generatorKinds[kind.Value] || !declaresHash(node))
}

// encodeDocuments encodes the document nodes as one stream.
func encodeDocuments(all []*yaml.Node) ([]byte, bool) {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	for _, n := range all {
		if enc.Encode(n) != nil {
			return nil, false
		}
	}
	if enc.Close() != nil {
		return nil, false
	}
	return buf.Bytes(), true
}

// stampObject adds the marker key returns to the annotations of the object
// root, when its metadata and annotations are plain mappings that nothing
// else in the document aliases. With fill, an empty (null) annotations field
// becomes a mapping: Kustomize reads it as none in a resource, and fills it
// with its origin annotation the same way. Without, it is left alone: in a
// patch it deletes the annotations. filled is whether one was.
func stampObject(root *yaml.Node, key func() string, fill bool) (stamped, filled bool) {
	metadata, unread := plainField(root, metadataField)
	if unread || metadata == nil || metadata.Kind != yaml.MappingNode || metadata.Anchor != "" {
		return false, false
	}
	annotations, unread := plainField(metadata, "annotations")
	switch {
	case unread:
		return false, false
	case annotations == nil:
		annotations = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		metadata.Content = append(metadata.Content, scalar("annotations"), annotations)
	case fill && annotations.Kind == yaml.ScalarNode && annotations.Tag == "!!null" && annotations.Anchor == "":
		*annotations = yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Line: annotations.Line, Column: annotations.Column}
		filled = true
	case annotations.Kind != yaml.MappingNode || annotations.Anchor != "":
		return false, false
	}
	if _, unread := plainField(annotations, ""); unread {
		return false, false
	}
	annotations.Content = append(annotations.Content, scalar(key()), scalar(""))
	return true, filled
}

func scalar(v string) *yaml.Node { return &yaml.Node{Kind: yaml.ScalarNode, Tag: strTag, Value: v} }

// stampGenerators stamps every configMapGenerator and secretGenerator entry
// of the kustomization content, served for the file at abs and decoded as k,
// through its options' annotations. Kustomize hashes a generated ConfigMap or
// Secret by its kind, name and data, never its annotations.
func (m *markers) stampGenerators(abs string, k *types.Kustomization, content []byte) []byte {
	if m == nil || m.off || len(k.ConfigMapGenerator)+len(k.SecretGenerator) == 0 {
		return content
	}
	var doc yaml.Node
	if yaml.Unmarshal(content, &doc) != nil || len(doc.Content) != 1 {
		m.missMerges(k)
		return content
	}
	stamped := false
	for _, genKind := range []string{configMapGeneratorID, secretGeneratorID} {
		args := generatorArgs(k, genKind)
		done, ok := m.stampField(abs, doc.Content[0], genKind, args)
		if !ok {
			m.missMergesOf(args)
		}
		stamped = stamped || done
	}
	if !stamped {
		return content
	}
	out, err := yaml.Marshal(&doc)
	if err != nil {
		m.missMerges(k)
		return content
	}
	return out
}

// stampField stamps the entries of the generator field of genKind in the
// kustomization node root, whose decoded entries are args. ok is false when
// the field cannot be read entry by entry.
func (m *markers) stampField(abs string, root *yaml.Node, genKind string, args []types.GeneratorArgs) (stamped, ok bool) {
	if len(args) == 0 {
		return false, true
	}
	field := "configMapGenerator"
	if genKind == secretGeneratorID {
		field = "secretGenerator"
	}
	list, unread := plainField(root, field)
	if unread || list == nil || list.Kind != yaml.SequenceNode || len(list.Content) != len(args) {
		return false, false
	}
	for i, entry := range list.Content {
		if stampEntry(entry, func() string { return m.reg.add(markerRef{file: abs, index: i, generator: genKind}) }) {
			stamped = true
		} else if mayMerge(&args[i]) {
			m.missMerge()
		}
	}
	return stamped, true
}

// stampEntry adds the marker key returns to the annotations of a generator
// entry's options, made when absent.
func stampEntry(entry *yaml.Node, key func() string) bool {
	if entry.Kind != yaml.MappingNode || entry.Anchor != "" {
		return false
	}
	options, unread := plainField(entry, "options")
	switch {
	case unread:
		return false
	case options == nil:
		options = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		entry.Content = append(entry.Content, scalar("options"), options)
	case options.Kind != yaml.MappingNode || options.Anchor != "":
		return false
	}
	stamped, _ := stampObject(&yaml.Node{Kind: yaml.MappingNode, Content: []*yaml.Node{scalar(metadataField), options}}, key, false)
	return stamped
}

// mayMerge reports whether a generator entry merges into or replaces another
// object.
func mayMerge(a *types.GeneratorArgs) bool {
	return a.Behavior != "" && a.Behavior != generatorCreate
}

// mergesUnseen reports whether an entry that may merge went unstamped.
func (m *markers) mergesUnseen() bool {
	if m == nil {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.unstampedMerge
}

func (m *markers) missMerge() {
	m.mu.Lock()
	m.unstampedMerge = true
	m.mu.Unlock()
}

// missMerges records the entries of k that may merge as unstamped.
func (m *markers) missMerges(k *types.Kustomization) {
	for _, genKind := range []string{configMapGeneratorID, secretGeneratorID} {
		m.missMergesOf(generatorArgs(k, genKind))
	}
}

// missMergesOf records the entries of args that may merge as unstamped.
func (m *markers) missMergesOf(args []types.GeneratorArgs) {
	for i := range args {
		if mayMerge(&args[i]) {
			m.missMerge()
		}
	}
}

// stampedAnInput reports whether a file was served stamped that the render
// also reads as a generator's data or another input: what Kustomize built
// from it may differ from the repository's.
func (m *markers) stampedAnInput() bool {
	if m == nil {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stampedInput {
		return true
	}
	for f := range m.stamped {
		if m.inputs[f] {
			return true
		}
	}
	return false
}

// found are the markers an object carried, read back.
type found struct {
	documents, generators []markerRef
	// patches counts the markers of documents of files listed only as
	// patches: those of the patches that hit the object.
	patches int
}

// take removes the markers from ann and returns what they stand for. A key
// under the prefix the registry does not know stands for nothing it can tell,
// and makes the object unmapped.
func (m *markers) take(ann map[string]string) (found, bool) {
	var f found
	known := true
	if m == nil {
		return f, true
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for key := range ann {
		ref, ok, made := m.reg.lookup(key)
		if !ok {
			continue
		}
		delete(ann, key)
		switch {
		case !made:
			known = false
		case ref.generator != "":
			f.generators = append(f.generators, ref)
		case !m.resources[ref.file]:
			f.patches++
		default:
			f.documents = append(f.documents, ref)
		}
	}
	return f, known
}

// document returns the index of the source document of an object Kustomize
// read from file: the only marker of a document of that file. Markers of
// other files come from the patches that hit the object, which this does not
// tell. With a generator's marker as well, an entry merged into the object;
// unseen, when an entry that may merge was not stamped: what it wrote is not
// its document's.
func (f found) document(file string, unseenMerge bool) int {
	if len(f.generators) > 0 || unseenMerge {
		return -1
	}
	index := -1
	for _, d := range f.documents {
		if d.file != file {
			continue
		}
		if index >= 0 {
			return -1
		}
		index = d.index
	}
	return index
}

// generator returns the index of the entry of genKind in the kustomization
// file that generated an object: its only marker, with no marker of a
// resource document, though patches may hit it.
// Several are an entry and the ones merged into what it made.
func (f found) generator(file, genKind string) int {
	if len(f.generators) != 1 || len(f.documents) > 0 {
		return -1
	}
	g := f.generators[0]
	if g.file != file || g.generator != genKind {
		return -1
	}
	return g.index
}
