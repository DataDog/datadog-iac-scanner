package kustomize

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"strconv"
	"strings"
	"sync"
	"time"

	yamlparser "github.com/DataDog/datadog-iac-scanner/pkg/parser/yaml"
	"gopkg.in/yaml.v3"
	"sigs.k8s.io/kustomize/api/resmap"
	"sigs.k8s.io/kustomize/api/resource"
	"sigs.k8s.io/kustomize/api/types"
	"sigs.k8s.io/kustomize/kyaml/resid"
	kyaml "sigs.k8s.io/kustomize/kyaml/yaml"
)

// Kustomize records the file an object comes from in its origin annotation,
// never the document of that file. To tell the document, the adapter stamps
// every document of a file a kustomization lists as a resource or a patch,
// and every generator entry, with an annotation of its own: Kustomize carries
// annotations through its build, and a patch merges its own into the object
// it patches. A marker can change what Kustomize builds (a replacement may
// copy it, a whole-object hash includes it), so a root is rendered twice: the
// objects rules see come from the render without markers, and each takes the
// markers of the object of the same final identity in the marked render (see
// locations). An object with no single such counterpart, or no marker, is
// mapped to no document.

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
	files  map[string]stampedFile
}

// stampedFile is what stamping raw gave: out, or nothing when ok is false.
type stampedFile struct {
	raw, out []byte
	ok       bool
}

func newStampRegistry() *stampRegistry {
	return &stampRegistry{prefix: markerTag + markerNonce() + "-", refs: map[string]markerRef{},
		ids: map[markerRef]string{}, files: map[string]stampedFile{}}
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
func (s *stampRegistry) documents(abs string, content []byte) stampedFile {
	s.mu.Lock()
	got, ok := s.files[abs]
	s.mu.Unlock()
	if ok && bytes.Equal(got.raw, content) {
		return got
	}
	got = s.stampDocuments(abs, content)
	got.raw = content
	s.mu.Lock()
	s.files[abs] = got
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
	// unstampedMerge is set when a generator entry that may merge into or
	// replace another object could not be stamped: what it writes into a
	// ConfigMap or Secret would go unseen.
	unstampedMerge bool
	// off is set when the render's root is not planned: nothing is stamped.
	off bool
}

func newMarkers(reg *stampRegistry, plan *PlannedRoot) *markers {
	m := &markers{reg: reg, listed: map[string]bool{}, inputs: map[string]bool{}, resources: map[string]bool{},
		patches: map[string]bool{}}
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
		}
		for _, f := range localFiles(d, refs.inputs, resolve) {
			m.inputs[f] = true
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
	m.mu.Unlock()
	if got := m.reg.documents(abs, content); got.ok {
		return got.out
	}
	return content
}

// stampDocuments stamps the documents of content that can be: see
// stampObject. A collection is not. ok is false when nothing is stamped.
func (s *stampRegistry) stampDocuments(abs string, content []byte) stampedFile {
	dec := yaml.NewDecoder(bytes.NewReader(content))
	var all []*yaml.Node
	index, stamped := 0, false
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
		if stampable(node) && stampObject(node.Content[0], func() string { return s.add(markerRef{file: abs, index: i}) }) {
			stamped = true
		}
	}
	if !stamped {
		return stampedFile{}
	}
	out, ok := encodeDocuments(all)
	return stampedFile{out: out, ok: ok}
}

// stampable reports whether the document node may take a marker: an object,
// not a collection.
func stampable(node *yaml.Node) bool {
	kind, unread := plainField(node.Content[0], kindField)
	return !unread && kind != nil && kind.Kind == yaml.ScalarNode && !isCollection(node, kind.Value)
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
// else in the document aliases; an empty (null) annotations field becomes
// one. Only the marked render reads them (see Render).
func stampObject(root *yaml.Node, key func() string) bool {
	metadata, unread := plainField(root, metadataField)
	if unread || metadata == nil || metadata.Kind != yaml.MappingNode || metadata.Anchor != "" {
		return false
	}
	annotations, unread := plainField(metadata, "annotations")
	switch {
	case unread:
		return false
	case annotations == nil:
		annotations = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		metadata.Content = append(metadata.Content, scalar("annotations"), annotations)
	case annotations.Kind == yaml.ScalarNode && annotations.Tag == nullTag && annotations.Anchor == "":
		*annotations = yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Line: annotations.Line, Column: annotations.Column}
	case annotations.Kind != yaml.MappingNode || annotations.Anchor != "":
		return false
	}
	if _, unread := plainField(annotations, ""); unread {
		return false
	}
	annotations.Content = append(annotations.Content, scalar(key()), scalar(""))
	return true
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
	m.mu.Lock()
	input := m.inputs[abs]
	m.mu.Unlock()
	var doc yaml.Node
	if input || yaml.Unmarshal(content, &doc) != nil || len(doc.Content) != 1 {
		// A generator's data must be what the repository holds.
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
	if unread || otherCase(root, field) || list == nil || list.Kind != yaml.SequenceNode || len(list.Content) != len(args) {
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
// entry's options, made when absent or null. An entry that writes options, or
// their annotations, in both cases is not stamped: decoded as JSON, the twins
// merge, so a marker filling one could revive what the other set, and a
// render changed so can swap objects of the same content, which pairing does
// not tell apart. One spelling alone merges with the marker's.
func stampEntry(entry *yaml.Node, key func() string) bool {
	if entry.Kind != yaml.MappingNode || entry.Anchor != "" || bothCases(entry, "options") {
		return false
	}
	options, unread := plainField(entry, "options")
	switch {
	case unread:
		return false
	case options != nil && options.Kind == yaml.MappingNode && bothCases(options, "annotations"):
		return false
	case options == nil:
		options = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		entry.Content = append(entry.Content, scalar("options"), options)
	case options.Kind == yaml.ScalarNode && options.Tag == nullTag && options.Anchor == "":
		*options = yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Line: options.Line, Column: options.Column}
	case options.Kind != yaml.MappingNode || options.Anchor != "":
		return false
	}
	return stampObject(&yaml.Node{Kind: yaml.MappingNode, Content: []*yaml.Node{scalar(metadataField), options}}, key)
}

// otherCase reports whether mapping m has key in another case: Kustomize
// decodes a kustomization as JSON, where it is the same field, and the last
// of them wins. A generator field written twice so is not stamped: its
// entries' positions would not be those of the entries Kustomize reads.
func otherCase(m *yaml.Node, key string) bool {
	for i := 0; i < len(m.Content); i += 2 {
		if k := m.Content[i].Value; k != key && strings.EqualFold(k, key) {
			return true
		}
	}
	return false
}

// bothCases reports whether mapping m has key both as written and in another
// case.
func bothCases(m *yaml.Node, key string) bool {
	for i := 0; i < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return otherCase(m, key)
		}
	}
	return false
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

// locations are the markers the objects of a marked render carried, by each
// object's final identity. An identity there that two objects share has none.
// Each also keeps a digest of its object without the markers: a marker can
// change which patch applies, so that two objects of the renders share an
// identity but not their source; only the same object takes the markers.
type locations struct {
	marks *markers
	ids   map[resid.ResId]location
}

type location struct {
	found         found
	sum           [sha256.Size]byte
	known, shared bool
}

// newLocations reads the markers the objects of m, rendered with marks,
// carried; nil past deadline. It strips them from m, whose objects are not
// scanned.
func newLocations(marks *markers, m resmap.ResMap, deadline time.Time) *locations {
	l := &locations{marks: marks, ids: map[resid.ResId]location{}}
	for _, rs := range m.Resources() {
		if time.Now().After(deadline) {
			return nil
		}
		id := rs.CurId()
		if loc, ok := l.ids[id]; ok {
			loc.shared = true
			l.ids[id] = loc
			continue
		}
		ann := rs.GetAnnotations()
		f, known := marks.take(ann)
		// A replacement may have copied markers elsewhere in the object.
		marks.strip(rs.YNode())
		content, ok := contentWithout(rs, ann)
		l.ids[id] = location{found: f, known: known && ok, sum: sha256.Sum256(content)}
	}
	return l
}

// strip removes every key under the registry's prefix from the mappings of n.
func (m *markers) strip(n *kyaml.Node) {
	if m == nil || n == nil {
		return
	}
	if n.Kind == kyaml.MappingNode {
		kept := n.Content[:0]
		for i := 0; i+1 < len(n.Content); i += 2 {
			if !strings.HasPrefix(n.Content[i].Value, m.reg.prefix) {
				kept = append(kept, n.Content[i], n.Content[i+1])
			}
		}
		n.Content = kept
	}
	for _, c := range n.Content {
		m.strip(c)
	}
}

// contentWithout sets the annotations of rs to ann less the origin
// annotation, and returns the object as mapping writes it.
func contentWithout(rs *resource.Resource, ann map[string]string) ([]byte, bool) {
	delete(ann, originAnnotation)
	if err := rs.SetAnnotations(ann); err != nil {
		return nil, false
	}
	content, err := rs.AsYAML()
	return content, err == nil
}

// of returns the markers the object of identity id and the given content
// carried in the marked render: none when it has no single object of that
// identity there, or that object is not the same once its markers are gone.
func (l *locations) of(id *resid.ResId, content []byte) found {
	if l == nil {
		return found{}
	}
	loc, ok := l.ids[*id]
	if !ok || loc.shared || !loc.known || loc.sum != sha256.Sum256(content) {
		return found{}
	}
	return loc.found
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
