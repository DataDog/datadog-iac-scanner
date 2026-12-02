/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package model

import (
	"context"
	"index/suffixarray"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/DataDog/datadog-iac-scanner/pkg/platforms"
)

// lineInfoState holds lazy line-info state behind a pointer so FileMetadata
// copies stay copylocks-clean (sync.Mutex must not be struct-copied).
type lineInfoState struct {
	mu     sync.Mutex
	err    error
	loader func(ctx context.Context, f *FileMetadata) (map[string]interface{}, error)
	// group, when set, holds the tree for every copy of one source file, so the
	// copies reparse it once instead of once each.
	group *lineInfoGroup
	// copies is the group handed to the copies of this file (see ShallowCopy).
	// The file itself stays out of it, because its own tree is edited after
	// instantiation (instantiated resources are removed from it).
	copies *lineInfoGroup
	// sectionLoader builds a section of the tree that the loader leaves out,
	// for the findings that need it (see UseLineInfoDocumentSections);
	// sectionsMissing are the sections it could not build, not asked again.
	sectionLoader   func(ctx context.Context, f *FileMetadata, name string) (interface{}, bool)
	sectionsMissing map[string]struct{}
	// retention, when set, keeps the file's tree loaded across decode passes
	// (see LineInfoRetention) instead of discarding it after each use.
	retention *LineInfoRetention
	// optional marks a lazy reparser of an already-parsed document: findings
	// whose line detection never consults LineInfoDocument may skip loading it.
	optional bool
	// cloudFormationLoopMarker is computed when the loader is installed so
	// resource findings can check for a loop without scanning the source again.
	cloudFormationLoopMarker bool
}

// lineInfoGroup is the line-info tree shared by the copies of one source file.
// The tree is read-only once built; copies only hold it while they use it.
type lineInfoGroup struct {
	mu  sync.Mutex
	doc map[string]interface{}
	err error
}

// linesLazyState guards the one-time computation of LinesOriginalData from
// OriginalData. Behind a pointer so FileMetadata copies stay copylocks-clean.
type linesLazyState struct {
	once           sync.Once
	detectionViews sync.Map // caller-chosen transformation key -> *detectionView

	// lines holds the split computed by the first Lines() caller, so module
	// instances (ShallowCopy of one source file) reuse it instead of each
	// splitting the whole file again. nil until once.Do ran and the computing
	// copy had no lazy-state source (no OriginalData to split).
	lines *[]string

	matchMu sync.Mutex
	matches map[string][]int
	// matchedIndexes counts the indexes held in matches.
	matchedIndexes int
	// predMatches holds LinesMatching results by caller-chosen name; the set of
	// names is small and fixed by the callers, so it is not bounded.
	predMatches map[string][]int
	// scans counts the substrings LinesContaining looked up and did not find
	// in matches since the suffix array was last released.
	scans int
	// index answers lookups without reading every line once scans reaches
	// substringIndexAfterScans. It is released when detection leaves the file.
	// noIndex records that it cannot be built for the file.
	index   *substringIndex
	noIndex bool
}

// substringIndexAfterScans is how many lookups of substrings not in the cache
// read every line of one visit before LinesContaining indexes the file. Search
// keys name the blocks of a file, so a file of K blocks looks up about K
// substrings while it is the file being detected, and reading every line for
// each made that quadratic in K. Indexing costs about as much as forty such
// reads, so a visit with few lookups never indexes. The array is about five
// bytes per byte of the file, so it is dropped when detection leaves the file
// rather than kept for the rest of the scan.
const substringIndexAfterScans = 64

// substringIndex finds the lines of a file that contain a substring with a
// suffix array of the lines joined by newlines. It holds about five bytes per
// byte of the file.
type substringIndex struct {
	sa *suffixarray.Index
	// starts holds the offset of each line in the joined text.
	starts []int
}

// newSubstringIndex indexes lines, or returns nil when a line contains a
// newline, which would let a match span two lines.
func newSubstringIndex(lines []string) *substringIndex {
	size := len(lines)
	for _, line := range lines {
		if strings.IndexByte(line, '\n') >= 0 {
			return nil
		}
		size += len(line)
	}
	data := make([]byte, 0, size)
	starts := make([]int, len(lines))
	for i, line := range lines {
		starts[i] = len(data)
		data = append(data, line...)
		data = append(data, '\n')
	}
	return &substringIndex{sa: suffixarray.New(data), starts: starts}
}

// linesContaining returns the indexes of the lines that contain sub, in
// ascending order and nil when there is none, as a scan of the lines does. ok
// is false when sub is empty or holds a newline, or when it occurs at least
// once per line, which a scan finds as fast.
func (x *substringIndex) linesContaining(sub string) (indexes []int, ok bool) {
	if sub == "" || strings.IndexByte(sub, '\n') >= 0 {
		return nil, false
	}
	offsets := x.sa.Lookup([]byte(sub), len(x.starts))
	if len(offsets) == len(x.starts) {
		return nil, false
	}
	sort.Ints(offsets)
	for _, offset := range offsets {
		i := sort.SearchInts(x.starts, offset+1) - 1
		if len(indexes) == 0 || indexes[len(indexes)-1] != i {
			indexes = append(indexes, i)
		}
	}
	return indexes, true
}

// substringIndex returns the index of lines once enough lookups have read
// every line, building it on the lookup that reaches the count; nil before
// that or when the file cannot be indexed. st.matchMu must be held.
func (st *linesLazyState) substringIndex(lines []string) *substringIndex {
	st.scans++
	if st.index == nil && !st.noIndex && st.scans >= substringIndexAfterScans {
		st.index = newSubstringIndex(lines)
		st.noIndex = st.index == nil
	}
	return st.index
}

// maxCachedLineMatches bounds how many distinct substrings LinesContaining
// remembers per file, unless the file is larger (see cacheLineMatches).
const maxCachedLineMatches = 512

// cachedLineMatchesPerLine bounds, per line of a file, the indexes that the
// substrings remembered beyond maxCachedLineMatches may hold.
const cachedLineMatchesPerLine = 4

// cacheLineMatches reports whether LinesContaining remembers one more
// substring, matching n lines, for a file of the given number of lines. A
// file larger than maxCachedLineMatches lines remembers up to one substring
// per line: search keys name its blocks, so their number grows with the file,
// and rescanning the file for each one made line detection quadratic in it.
func (st *linesLazyState) cacheLineMatches(lines, n int) bool {
	if len(st.matches) < maxCachedLineMatches {
		return true
	}
	return len(st.matches) < lines && st.matchedIndexes+n <= cachedLineMatchesPerLine*lines
}

// SetLineInfoLoader configures on-demand reconstruction of LineInfoDocument.
func (f *FileMetadata) SetLineInfoLoader(
	loader func(ctx context.Context, fm *FileMetadata) (map[string]interface{}, error),
) {
	if loader == nil {
		f.lineInfo = nil
		return
	}
	f.lineInfo = &lineInfoState{
		loader: loader,
		cloudFormationLoopMarker: strings.EqualFold(f.Platform, platforms.CloudFormation) &&
			(f.Kind == KindYAML || f.Kind == KindYML) && strings.Contains(f.OriginalData, "Fn::ForEach::"),
	}
}

// SetLineInfoSectionLoader sets how a top-level section the line-info loader
// leaves out is built on demand, from the file's OriginalData. Call it after
// SetLineInfoLoader.
func (f *FileMetadata) SetLineInfoSectionLoader(
	loader func(ctx context.Context, fm *FileMetadata, name string) (interface{}, bool),
) {
	if f.lineInfo != nil {
		f.lineInfo.sectionLoader = loader
	}
}

// cloneLineInfoState returns a lazy state that shares loader and, with every
// other copy of the same file, one line-info tree: module instances are copies
// of their source file, and reparsing it per instance made line detection cost
// grow with the square of the instance count.
func cloneLineInfoState(src *lineInfoState) *lineInfoState {
	if src == nil {
		return nil
	}
	group := src.group
	if group == nil {
		src.mu.Lock()
		if src.copies == nil {
			src.copies = &lineInfoGroup{}
		}
		group = src.copies
		src.mu.Unlock()
	}
	return &lineInfoState{
		loader: src.loader, group: group, optional: src.optional, cloudFormationLoopMarker: src.cloudFormationLoopMarker,
	}
}

// LineInfoShareKey identifies the line-info tree f reads: copies of one source
// file share a key, so a caller walking files in order can keep the tree across
// them and discard it once.
func (f *FileMetadata) LineInfoShareKey() any {
	if f.lineInfo != nil && f.lineInfo.group != nil {
		return f.lineInfo.group
	}
	return f
}

// LineInfoRetention is a scan's set of line-info trees kept loaded across
// decode passes, for files whose tree is expensive to rebuild: a Terraform
// plan's is, because rebuilding it means reading the whole plan again, once
// for every rule with findings in it. It keeps the trees of the most recently
// used files, up to its capacity, and drops the tree of the least recently
// used one beyond it, so a scan over many plans holds a bounded number of
// them. Size it for the scan's effective query concurrency, rather than
// the host CPU count alone, so a serial scan retains only one plan tree.
// A decoder always holds the file lock while reading; an evicted tree can
// be rebuilt on a later finding.
type LineInfoRetention struct {
	mu       sync.Mutex
	capacity int
	files    []*FileMetadata // least recently used first
}

// NewLineInfoRetention returns a retention of at most capacity trees.
func NewLineInfoRetention(capacity int) *LineInfoRetention {
	return &LineInfoRetention{capacity: max(capacity, 1)}
}

// touch makes f the most recently used file and returns the files whose trees
// it displaces.
func (r *LineInfoRetention) touch(f *FileMetadata) (displaced []*FileMetadata) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if i := slices.Index(r.files, f); i >= 0 {
		r.files = slices.Delete(r.files, i, i+1)
	}
	r.files = append(r.files, f)
	if over := len(r.files) - r.capacity; over > 0 {
		displaced = slices.Clone(r.files[:over])
		r.files = slices.Delete(r.files, 0, over)
	}
	return displaced
}

func (r *LineInfoRetention) forget(f *FileMetadata) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if i := slices.Index(r.files, f); i >= 0 {
		r.files = slices.Delete(r.files, i, i+1)
	}
}

// SetLineInfoRetention keeps f's line-info tree loaded across decode passes,
// within r. Call it after SetLineInfoLoader. A scan that exports line-info
// documents must not use a retention: the export reads every file's tree.
func (f *FileMetadata) SetLineInfoRetention(r *LineInfoRetention) {
	if f.lineInfo != nil {
		f.lineInfo.retention = r
	}
}

// retainLineInfo records a use of f's tree in its retention and drops the
// trees it displaces. Callers must not hold f's line-info lock: dropping takes
// the other files', and holding both could deadlock.
func (f *FileMetadata) retainLineInfo() {
	st := f.lineInfo
	if st == nil || st.retention == nil || st.group != nil {
		return
	}
	for _, displaced := range st.retention.touch(f) {
		if displaced != f {
			displaced.dropRetainedLineInfo()
		}
	}
}

// dropRetainedLineInfo drops the tree of a file displaced from its retention.
// It waits for the file's current use of the tree to finish, and keeps the
// tree if the file was used again, and so retained again, in the meantime.
func (f *FileMetadata) dropRetainedLineInfo() {
	st := f.lineInfo
	st.mu.Lock()
	defer st.mu.Unlock()
	r := st.retention
	r.mu.Lock()
	defer r.mu.Unlock()
	if !slices.Contains(r.files, f) {
		f.LineInfoDocument = nil
	}
}

// DiscardLineInfoDocument drops a memoized line-info tree while keeping the
// loader so a later decode pass can rebuild it. No-op when line info was
// never lazily loaded: without a loader the tree could not be rebuilt, and
// writing the field outside the state mutex would race concurrent readers
// (UseLineInfoDocument reads it unlocked when no loader is configured).
//
// A file in a LineInfoRetention keeps its tree: the retention drops it.
func (f *FileMetadata) DiscardLineInfoDocument() {
	st := f.lineInfo
	if st == nil || st.retention != nil {
		return
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	f.LineInfoDocument = nil
	if g := st.group; g != nil {
		g.mu.Lock()
		g.doc = nil
		g.mu.Unlock()
	}
}

// EnsureLineInfoDocument lazily materializes LineInfoDocument on first access,
// memoizing the result (or error) so repeat calls are cheap. Safe for
// concurrent callers. No-op when line info is already populated or unset.
func (f *FileMetadata) EnsureLineInfoDocument(ctx context.Context) error {
	st := f.lineInfo
	if st == nil {
		return nil
	}
	st.mu.Lock()
	err := f.ensureLineInfoDocumentLocked(ctx)
	st.mu.Unlock()
	if err == nil {
		f.retainLineInfo()
	}
	return err
}

// UseLineInfoDocument loads line info (when configured) and runs fn against
// it while holding the file's line-info lock, so concurrent decoders
// serialize on the file. The decode loop owns discarding trees between
// files (see DiscardLineInfoDocument); fn must not retain the map.
func (f *FileMetadata) UseLineInfoDocument(ctx context.Context, fn func(map[string]interface{}) error) error {
	return f.UseLineInfoDocumentSections(ctx, nil, fn)
}

// UseLineInfoDocumentSections is UseLineInfoDocument with the given sections
// of the tree built first, when its loader leaves them out (see
// SetLineInfoSectionLoader): a section is built once, the first time a
// finding needs it, and stays with the tree until it is dropped.
func (f *FileMetadata) UseLineInfoDocumentSections(
	ctx context.Context, sections []string, fn func(map[string]interface{}) error,
) error {
	st := f.lineInfo
	if st == nil {
		// No lazy loader configured: the document (if any) was populated at
		// parse time and is never mutated afterwards; read it once.
		doc := f.LineInfoDocument
		return fn(doc)
	}
	err := func() error {
		st.mu.Lock()
		defer st.mu.Unlock()
		if err := f.ensureLineInfoDocumentLocked(ctx); err != nil {
			return err
		}
		f.ensureLineInfoSectionsLocked(ctx, sections)
		if st.group != nil {
			// The group owns the shared tree; this copy only holds it while in use,
			// so discarding the group releases it.
			defer func() { f.LineInfoDocument = nil }()
		}
		return fn(f.LineInfoDocument)
	}()
	f.retainLineInfo()
	return err
}

// ensureLineInfoSectionsLocked builds the sections of the tree that are not
// there yet. A tree shared by copies of a file is read-only, so none is added
// to it.
func (f *FileMetadata) ensureLineInfoSectionsLocked(ctx context.Context, sections []string) {
	st := f.lineInfo
	if st.sectionLoader == nil || st.group != nil || f.LineInfoDocument == nil {
		return
	}
	for _, name := range sections {
		if _, built := f.LineInfoDocument[name]; built {
			continue
		}
		if _, missing := st.sectionsMissing[name]; missing {
			continue
		}
		if section, ok := st.sectionLoader(ctx, f, name); ok {
			f.LineInfoDocument[name] = section
			continue
		}
		if st.sectionsMissing == nil {
			st.sectionsMissing = make(map[string]struct{})
		}
		st.sectionsMissing[name] = struct{}{}
	}
}

func (f *FileMetadata) ensureLineInfoDocumentLocked(ctx context.Context) error {
	if f.LineInfoDocument != nil {
		return nil
	}
	st := f.lineInfo
	if st == nil {
		return nil
	}
	if st.err != nil {
		return st.err
	}
	if st.loader == nil {
		return nil
	}
	if st.group != nil {
		return f.ensureGroupLineInfoDocument(ctx, st)
	}
	doc, err := st.loader(ctx, f)
	if err != nil {
		st.err = err
		return err
	}
	f.LineInfoDocument = doc
	// Materialize the line split from OriginalData before potentially
	// releasing it, so the detector's Lines() call (which runs after this)
	// gets the pre-computed slice without needing OriginalData. Route through
	// Lines() so the write shares linesLazy.once with concurrent Lines()
	// callers instead of racing on the LinesOriginalData field.
	f.Lines()
	// Terraform and CI/CD source lookup require original bytes. Display lines
	// cannot reconstruct YAML syntax after carriage returns have been stripped.
	if f.releaseOriginalDataAfterLineInfo &&
		f.Kind != KindTerraform && f.Kind != KindTerraformPlan && f.Platform != platforms.CICD {
		f.OriginalData = ""
	}
	return nil
}

// ensureGroupLineInfoDocument points f at its group's tree, building it on the
// first use since the group was created or discarded. A load error is kept for
// the group, as it is for a file that is not a copy.
func (f *FileMetadata) ensureGroupLineInfoDocument(ctx context.Context, st *lineInfoState) error {
	g := st.group
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.err != nil {
		return g.err
	}
	if g.doc == nil {
		doc, err := st.loader(ctx, f)
		if err != nil {
			g.err = err
			return err
		}
		g.doc = doc
	}
	f.LineInfoDocument = g.doc
	f.Lines()
	return nil
}
