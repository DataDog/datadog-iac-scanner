/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package model

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/DataDog/datadog-iac-scanner/pkg/logger"
	"github.com/DataDog/datadog-iac-scanner/pkg/utils"
)

// FileMetadata is a representation of basic information and content of a file
type FileMetadata struct {
	// HasYAMLAliases is recorded from parsed nodes, never inferred from source text.
	HasYAMLAliases   bool              `json:"-"`
	ParseDiagnostics []ParseDiagnostic `json:"-"`

	DocumentKey DocumentKey `json:"-"`

	// SourceDocumentIndex selects the written document within a source snapshot.
	// It is location metadata only and never participates in finding identity.
	SourceDocumentIndex int `json:"-"`
	// YAMLSourceLine is scanner-only provenance recorded during native conversion.
	YAMLSourceLine int `json:"-"`
	// YAMLTextLine is the root line in LF-based display coordinates.
	YAMLTextLine int `json:"-"`

	ID               string `db:"id"`
	ScanID           string `db:"scan_id"`
	Document         Document
	LineInfoDocument map[string]interface{}
	// lineInfo, when set, lazily reconstructs LineInfoDocument (a second full
	// copy of the parsed document tree, kept intact with _dd_lines markers
	// purely to resolve a confirmed finding's source line) on first access via
	// EnsureLineInfoDocument. nil means LineInfoDocument is already populated
	// (or intentionally left unset).
	lineInfo          *lineInfoState `json:"-"`
	OriginalData      string         `db:"orig_data"`
	Kind              FileKind       `db:"kind"`
	FilePath          string         `db:"file_path"`
	HelmID            string
	IDInfo            map[int]interface{}
	Commands          CommentsCommands
	LinesIgnore       []int
	ResolvedFiles     map[string]ResolvedFile
	LinesOriginalData *[]string
	// linesLazy, when set, defers the SplitLines(OriginalData) computation to
	// first access via Lines(). nil means LinesOriginalData is already populated
	// (or intentionally left unset).
	linesLazy  *linesLazyState `json:"-"`
	IsMinified bool
	// releaseOriginalDataAfterLineInfo makes EnsureLineInfoDocument release
	// OriginalData once line info is populated, progressively reclaiming the raw
	// input content during eval.
	releaseOriginalDataAfterLineInfo bool
	// HelmAttribution says which source actions emitted a rendered Helm
	// resource whose YAML lives in named templates; nil when none is known.
	HelmAttribution *HelmAttribution
	// Kustomize is set on a document rendered by Kustomize.
	Kustomize *KustomizeAttribution
	// Reported, when set, is where this file's findings are reported instead of
	// FilePath (see ResolvedHelm.Reported).
	Reported *ReportedLocation
	// Archive is the chart archive the file was rendered from, if any (see
	// ResolvedHelm.Archive).
	Archive string
	// ModuleCallChain: synthetic rows for instantiated local modules; used in SARIF fingerprint (Terraform only).
	ModuleCallChain string
	// RenderRoot is the repository-relative slash path of the kustomization
	// that rendered this document ("." for the repository root); empty for a
	// document scanned as written. It is part of the finding identity.
	RenderRoot string
	// ModuleAttributions indexes the declaration identities in a synthetic document.
	// Positions cannot identify JSON blocks: several share the resource key range.
	ModuleAttributions map[TerraformBlock]*ModuleAttribution `json:"-"`
	// TerraformScope identifies the address context for a Terraform file or
	// synthetic resource instance document.
	TerraformScope *TerraformScope `json:"-"`
	// TerraformInstances maps document keys for expanded blocks to their
	// written label and HCL instance suffix.
	TerraformInstances map[TerraformInstanceKey]TerraformInstance  `json:"-"`
	TerraformOverrides map[TerraformBlock]*TerraformOverrideSource `json:"-"`
	// Platform is the lowercased platform the file was classified as (e.g.
	// "ansible", "kubernetes", "terraform"); "" when undetermined. Used by the
	// engine to evaluate each query only against documents of its own platform.
	Platform string
	// UnrenderedHelm holds what is known of a Helm chart that could not be
	// rendered when its raw templates are scanned as written.
	UnrenderedHelm *UnrenderedChart
}

// SetLineInfoOptional marks a lazy line-info loader as an on-demand reparse
// of an already-parsed document, allowing findings that never consult
// LineInfoDocument to skip reconstruction. Call after SetLineInfoLoader.
func (f *FileMetadata) SetLineInfoOptional() {
	if f.lineInfo != nil {
		f.lineInfo.optional = true
	}
}

// LineInfoOptional reports whether f's lazy line-info loader may be skipped
// for findings that do not read LineInfoDocument.
func (f *FileMetadata) LineInfoOptional() bool {
	return f.lineInfo != nil && f.lineInfo.optional
}

// HasCloudFormationLoopMarker reports whether a lazy YAML source contains the
// literal loop key prefix.
func (f *FileMetadata) HasCloudFormationLoopMarker() bool {
	return f.lineInfo != nil && f.lineInfo.cloudFormationLoopMarker
}

// WithoutLineInfoView returns a view of f with no LineInfoDocument or lazy
// loader, without reading f.LineInfoDocument (safe alongside concurrent
// UseLineInfoDocument / DiscardLineInfoDocument calls on f). It shares
// f.linesLazy so Lines() and substring caches remain shared. When f has no
// lazy loader, f is returned unchanged.
func (f *FileMetadata) WithoutLineInfoView() *FileMetadata {
	if f.lineInfo == nil {
		return f
	}
	clone := *f
	clone.LineInfoDocument = nil
	clone.lineInfo = nil
	if clone.linesLazy != nil {
		clone.LinesOriginalData = nil
	}
	return &clone
}

// SetLazyLines configures on-demand computation of LinesOriginalData from
// OriginalData on first access via Lines().
func (f *FileMetadata) SetLazyLines() {
	f.linesLazy = &linesLazyState{}
}

// SetReleaseOriginalDataAfterLineInfo instructs EnsureLineInfoDocument to
// release OriginalData after populating LineInfoDocument and
// LinesOriginalData, except for Terraform and CI/CD source consumers.
func (f *FileMetadata) SetReleaseOriginalDataAfterLineInfo(release bool) {
	f.releaseOriginalDataAfterLineInfo = release
}

// Lines returns the file's content split into lines, computing it lazily from
// OriginalData on first access when SetLazyLines was configured. Safe for
// concurrent callers.
func (f *FileMetadata) Lines() []string {
	if st := f.linesLazy; st != nil {
		st.once.Do(func() {
			if f.LinesOriginalData == nil {
				f.LinesOriginalData = utils.SplitLines(f.OriginalData)
			}
			st.lines = f.LinesOriginalData
		})
		if st.lines != nil {
			// A copy shares the split of the file it was copied from; only
			// the first caller computed it.
			return *st.lines
		}
	}
	if f.LinesOriginalData == nil {
		// No lazy state (e.g. test fixtures); compute directly.
		f.LinesOriginalData = utils.SplitLines(f.OriginalData)
	}
	return *f.LinesOriginalData
}

type detectionView struct {
	once     sync.Once
	lines    []string
	viewOnce sync.Once
	file     atomic.Pointer[FileMetadata]
}

// DetectionLines caches a read-only transformation under a caller-chosen key.
// Different preparations must use distinct keys and must not mutate source lines.
// Safe for concurrent findings when lazy lines are enabled.
func (f *FileMetadata) DetectionLines(key string, prepare func([]string) []string) []string {
	return f.preparedDetection(key, prepare).lines
}

func (f *FileMetadata) preparedDetection(key string, prepare func([]string) []string) *detectionView {
	if f.linesLazy == nil {
		return &detectionView{lines: prepare(f.Lines())}
	}
	cached, ok := f.linesLazy.detectionViews.Load(key)
	if !ok {
		cached, _ = f.linesLazy.detectionViews.LoadOrStore(key, &detectionView{})
	}
	view := cached.(*detectionView)
	view.once.Do(func() { view.lines = prepare(f.Lines()) })
	return view
}

// DetectionView returns the keyed transformed lines with their own cached line
// indexes. The view and its lines are read-only and safe for concurrent findings.
func (f *FileMetadata) DetectionView(key string, prepare func([]string) []string) *FileMetadata {
	view := f.preparedDetection(key, prepare)
	if file := view.file.Load(); file != nil {
		return file
	}
	view.viewOnce.Do(func() {
		file := &FileMetadata{FilePath: f.FilePath, Kind: f.Kind, LinesOriginalData: &view.lines}
		file.SetLazyLines()
		view.file.Store(file)
	})
	return view.file.Load()
}

// LinesContaining returns the indexes of Lines() that contain sub, in
// ascending order, memoized per file. ok is false when the file has no lazy
// line state to cache on; callers then scan the lines themselves.
func (f *FileMetadata) LinesContaining(sub string) (indexes []int, ok bool) {
	st := f.linesLazy
	if st == nil {
		return nil, false
	}
	lines := f.Lines()
	st.matchMu.Lock()
	indexes, ok = st.matches[sub]
	var index *substringIndex
	if !ok {
		index = st.substringIndex(lines)
	}
	st.matchMu.Unlock()
	if ok {
		return indexes, true
	}
	if index != nil {
		indexes, ok = index.linesContaining(sub)
	}
	if !ok {
		for i, line := range lines {
			if strings.Contains(line, sub) {
				indexes = append(indexes, i)
			}
		}
	}
	st.matchMu.Lock()
	if st.matches == nil {
		st.matches = make(map[string][]int)
	}
	if _, cached := st.matches[sub]; !cached && st.cacheLineMatches(len(lines), len(indexes)) {
		st.matches[sub] = indexes
		st.matchedIndexes += len(indexes)
	}
	st.matchMu.Unlock()
	return indexes, true
}

// ReleaseSubstringIndex drops the suffix array and starts its miss count over.
// Cached matches stay. Copies of one source share the array, so releasing it
// on any copy releases it for all of them, including cached detection views.
func (f *FileMetadata) ReleaseSubstringIndex() {
	st := f.linesLazy
	if st == nil {
		return
	}
	st.matchMu.Lock()
	st.index = nil
	st.scans = 0
	st.matchMu.Unlock()
	st.detectionViews.Range(func(_, value any) bool {
		if view := value.(*detectionView).file.Load(); view != nil {
			view.ReleaseSubstringIndex()
		}
		return true
	})
}

// LinesMatching returns the indexes of Lines() for which pred reports true, in
// ascending order, memoized per file under name. pred must always give the same
// answer for a given name. Without lazy line state, indexes are computed directly.
func (f *FileMetadata) LinesMatching(name string, pred func(line string) bool) (indexes []int) {
	st := f.linesLazy
	lines := f.Lines()
	if st != nil {
		st.matchMu.Lock()
		var ok bool
		indexes, ok = st.predMatches[name]
		st.matchMu.Unlock()
		if ok {
			return indexes
		}
	}
	for i, line := range lines {
		if pred(line) {
			indexes = append(indexes, i)
		}
	}
	if st == nil {
		return indexes
	}
	st.matchMu.Lock()
	if st.predMatches == nil {
		st.predMatches = make(map[string][]int)
	}
	st.predMatches[name] = indexes
	st.matchMu.Unlock()
	return indexes
}

// ReleasePostEvalData drops OriginalData and LinesOriginalData after eval —
// detectors have run and line-info documents are lazily reparsed — reclaiming
// the raw input content before the report phase.
func (f *FileMetadata) ReleasePostEvalData() {
	f.OriginalData = ""
	f.LinesOriginalData = nil
	f.linesLazy = nil
	if st := f.lineInfo; st != nil && st.retention != nil {
		// Kept through eval by the retention.
		st.retention.forget(f)
		f.dropRetainedLineInfo()
	}
}

// ShallowCopy returns a copy of f whose lazy line-info tree is shared with the
// other copies of f, but not with f itself.
func (f *FileMetadata) ShallowCopy() *FileMetadata {
	clone := *f
	if f.LineInfoDocument != nil {
		clone.lineInfo = nil
	} else {
		clone.lineInfo = cloneLineInfoState(f.lineInfo)
	}
	// Line lookups depend only on the source text, so copies share that state
	// instead of each holding a suffix array of the same file.
	return &clone
}

// KnownPaths lists the paths a file answers to in the scan's path filters; see
// ResolvedHelm.KnownPaths.
func (f *FileMetadata) KnownPaths() []string {
	return knownPaths(f.FilePath, f.Reported, f.Archive)
}

func knownPaths(filePath string, reported *ReportedLocation, archive string) []string {
	paths := []string{filePath, reported.PathOr(filePath)}
	if archive != "" {
		paths = append(paths, archive)
	}
	return paths
}

// FileMetadatas is a slice of FileMetadata pointers
type FileMetadatas []*FileMetadata

// ToMap creates a map of FileMetadatas, which the key is the FileMetadata ID and the value is a pointer to the FileMetadata
func (m FileMetadatas) ToMap() map[string]*FileMetadata {
	c := make(map[string]*FileMetadata, len(m))
	for i := 0; i < len(m); i++ {
		c[m[i].ID] = m[i]
	}
	return c
}

// Combine merge documents from FileMetadatas using the ID as reference for Document ID and FileName as reference for file
func (m FileMetadatas) Combine(ctx context.Context, lineInfo bool) Documents {
	contextLogger := logger.FromContext(ctx)
	documents := Documents{Documents: make([]Document, 0, len(m))}
	for _, f := range m {
		_, ignore := f.Commands["ignore"]
		if ignore {
			contextLogger.Debug().Msgf("Ignoring file %s", f.FilePath)
			continue
		}
		if lineInfo {
			if err := f.EnsureLineInfoDocument(ctx); err != nil {
				contextLogger.Err(err).Msgf("failed to build line-info document for file %s", f.FilePath)
				if len(f.Document) == 0 {
					continue
				}
				f.Document["id"] = f.ID
				f.Document["file"] = f.FilePath
				documents.Documents = append(documents.Documents, f.Document)
				continue
			}
			if f.LineInfoDocument == nil {
				continue
			}
			f.LineInfoDocument["id"] = f.ID
			f.LineInfoDocument["file"] = f.FilePath
			documents.Documents = append(documents.Documents, f.LineInfoDocument)
			continue
		}
		if len(f.Document) == 0 {
			continue
		}
		f.Document["id"] = f.ID
		f.Document["file"] = f.FilePath
		documents.Documents = append(documents.Documents, f.Document)
	}
	return documents
}
