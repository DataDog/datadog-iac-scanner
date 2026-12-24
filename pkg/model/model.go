/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package model

import (
	"context"
	"errors"
	"index/suffixarray"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/DataDog/datadog-iac-scanner/pkg/logger"
	"github.com/DataDog/datadog-iac-scanner/pkg/platforms"
	"github.com/DataDog/datadog-iac-scanner/pkg/utils"
)

// Constants to describe what kind of file refers
const (
	KindTerraform     FileKind = "TF"
	KindTerraformPlan FileKind = "TFPLAN"
	KindBICEP         FileKind = "BICEP"
	KindDOCKER        FileKind = "DOCKER"
	KindJSON          FileKind = "JSON"
	KindYAML          FileKind = "YAML"
	KindYML           FileKind = "YML"
	KindPROTO         FileKind = "PROTO"
	KindCOMMON        FileKind = "*"
	KindHELM          FileKind = "HELM"
	KindKUSTOMIZE     FileKind = "KUSTOMIZE"
	KindBUILDAH       FileKind = "SH"
	KindCFG           FileKind = "CFG"
	KindINI           FileKind = "INI"
)

// Constants to describe commands given from comments
const (
	IgnoreLine    CommentCommand = "ignore-line"
	IgnoreBlock   CommentCommand = "ignore-block"
	IgnoreComment CommentCommand = "ignore-comment"
)

// Suppression kinds map to SARIF 2.1.0 `suppressions[].kind`.
const (
	SuppressionKindInSource = "inSource"
)

// Suppression justifications surfaced in SARIF `suppressions[].justification`.
// `IgnoreComment` covers both `ignore-line` and `ignore-block` because
// `LinesIgnore` flattens block directives to individual line numbers, so the
// originating directive is no longer recoverable at suppression time.
const (
	SuppressionJustificationIgnoreComment = "dd-iac-scan ignore"
	SuppressionJustificationDisableInFile = "dd-iac-scan disable"
)

// Constants to describe vulnerability's severity
const (
	SeverityCritical = "CRITICAL"
	SeverityHigh     = "HIGH"
	SeverityMedium   = "MEDIUM"
	SeverityLow      = "LOW"
	SeverityInfo     = "INFO"
	SeverityTrace    = "TRACE"
)

// Arrays to group all constants of one type
var (
	AllSeverities = []Severity{
		SeverityCritical,
		SeverityHigh,
		SeverityMedium,
		SeverityLow,
		SeverityInfo,
		SeverityTrace,
	}
)

var (
	// DDCommentRgxp identifies dd-iac-scan inline suppression comments
	DDCommentRgxp = regexp.MustCompile(`(^|\n)((/{2})|#|;)*\s*dd-iac-scan\s*`)
	// DDGetContentCommentRgxp extracts the dd-iac-scan comment content
	DDGetContentCommentRgxp = regexp.MustCompile(`(^|\n)((/{2})|#|;)*\s*dd-iac-scan([^\n]*)\n`)
	// DDCommentRgxpYaml identifies dd-iac-scan suppression comments in YAML
	DDCommentRgxpYaml = regexp.MustCompile(`((/{2})|#)*\s*dd-iac-scan\s*(ignore-line|ignore-block)\s*\n*$`)
)

// VulnerabilityLines is the representation of the found line for issue
type VulnerabilityLines struct {
	Line                   int
	VulnLines              *[]CodeLine
	LineWithVulnerability  string
	ResolvedFile           string
	VulnerablilityLocation ResourceLocation
	RemediationLocation    ResourceLocation
	ResourceSource         string
	FileSource             []string
	BlockLocation          ResourceLocation
	// SkipInlineSuppression prevents fallback locations from inheriting an
	// ignore-line directive at an unrelated source line.
	SkipInlineSuppression bool
	// TransformedSearchKey is set for TFPlan: the transformed searchKey after module mapping
	// (e.g., "module.vpc.resource_tags" instead of "module.vpc.aws_instance.web.tags").
	TransformedSearchKey string
	// TFPlanResource is set for a Terraform plan finding located on a plan resource: the resource
	// instance it was raised on, and its change, whether the finding is mapped to HCL or reported in
	// the plan file.
	TFPlanResource *TFPlanResource
	// ReportedComments is set when the finding is reported in another file than the scanned one, as
	// a plan finding mapped to HCL: that file's dd-iac-scan comments.
	ReportedComments *FileComments
	// KustomizeOverlayPatch is set when the line is in a patch an overlay of the object declares
	// (see KustomizePatchNode.Overlay), where the finding is reported rather than at the entry
	// loading its object.
	KustomizeOverlayPatch bool
}

// TFPlanResource is the plan resource instance a Terraform plan finding was raised on, its change,
// and, for a finding mapped to HCL, where its HCL lives. The location fields are empty when
// unresolved, and for a finding reported in the plan file, which carries only Address and the
// change.
type TFPlanResource struct {
	// Address is the full instance address, e.g. module.vpc.aws_s3_bucket.logs[0].
	Address string
	// DocumentKey is the resource's key under resource.<type> in the plan document, which rules
	// may report as the resource name, e.g. module.vpc.logs[0].
	DocumentKey string
	// Name is the resource block's name label, e.g. logs.
	Name string
	// DeclarationFile is the HCL file declaring the resource block.
	DeclarationFile string
	// ModuleInstance is the address of the module instance declaring the resource, e.g.
	// module.vpc[0], with its keys written as the HCL scan's module evaluation writes them;
	// empty for a root module resource.
	ModuleInstance string
	// ModuleConfig is ModuleInstance without its instance keys, e.g. module.vpc.
	ModuleConfig string
	// ModuleCallFile is the HCL file of the root module's call leading to ModuleInstance: of a call
	// declared in several files, the one the plan was made from.
	ModuleCallFile string
	// ModuleCallLine is the line of that call block.
	ModuleCallLine int
	// ModuleCallComments are the dd-iac-scan comments of ModuleCallFile.
	ModuleCallComments *FileComments
	// ModuleCallChainFile is the file the HCL scan names that call by in its call chain, the first
	// of the files declaring it by name, when it is not ModuleCallFile.
	ModuleCallChainFile string
	// PlanAction is the plan's normalized change action for the resource, empty when unknown.
	PlanAction string
	// PlanImporting is whether the plan's change also imports the resource into the state.
	PlanImporting bool
	// RootDir is the directory of the root module the plan was made from, empty when unresolved.
	RootDir string
}

// CommentCommand represents a command given from a comment
type CommentCommand string

// FileKind is the extension of a file
type FileKind string

// Severity of the vulnerability
type Severity string

// CodeLine is the lines containing and adjacent to the vulnerability line with their respective positions
type CodeLine struct {
	Position int
	Line     string
}

// ResourceLocation is the line information of the resource with their respective start and end positions
type ResourceLocation struct {
	Start ResourceLine
	End   ResourceLine
}

// ResourceLine is the line information of the resource with their respective positions
type ResourceLine struct {
	Col  int
	Line int
}

// ExtractedPathObject contains the canonical source location of an extracted or
// fetched directory (such as a resolved remote Terraform module).
type ExtractedPathObject struct {
	Path string
	// DocumentSource is the canonical module address used for document IDs.
	DocumentSource string
	// DocumentPackageRoot locates sibling files in the same package.
	DocumentPackageRoot string
	documentLocation    *moduleDocumentLocation
}

// CommentsCommands list of commands on a file that will be parsed
type CommentsCommands map[string]string

// FileComments are the dd-iac-scan comments of a file: the directives at its beginning and the
// lines its ignore-line and ignore-block comments suppress findings on.
type FileComments struct {
	Commands    CommentsCommands
	IgnoreLines []int
}

// HelmIDLineRange is the inclusive source-line range owned by a Helm marker.
type HelmIDLineRange struct {
	Start int
	End   int
}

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
	// Source, when set, places each finding of this generated file in the source
	// that generated it, such as the AWS CDK app that synthesized a template.
	Source SourceLocator
	// Archive is the chart archive the file was rendered from, if any (see
	// ResolvedHelm.Archive).
	Archive string
	// TerragruntTranslation is the Terraform a Terragrunt unit means (nil for
	// other files). The engine does not read it yet.
	TerragruntTranslation *TerragruntTranslation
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

// UnrenderedChart holds the chart and release metadata known for a chart that
// could not be rendered, used to resolve template actions in resource names.
type UnrenderedChart struct {
	Chart     string
	Release   string
	Namespace string
}

// ChartRenderError is the failure to render a Helm chart whose metadata was
// loaded. It carries what the chart is rendered as, so its raw templates can be
// named the same way.
type ChartRenderError struct {
	Chart UnrenderedChart
	Err   error
}

func (e *ChartRenderError) Error() string { return e.Err.Error() }

// Unwrap returns the render failure.
func (e *ChartRenderError) Unwrap() error { return e.Err }

// TerraformInstance is a written block label and its count/for_each suffix.
type TerraformInstance struct {
	Label, Suffix string
}

// TerraformInstanceKey names a resource block in the document's kind/type/name
// namespaces. Kind is "resource", "data", or "ephemeral".
type TerraformInstanceKey struct {
	Kind, Type, Name string
}

// TerraformBlock identifies a declared Terraform block.
type TerraformBlock struct {
	Kind, Type, Name string
}

// TerraformOverrideSource maps effective Terraform fields to the files that
// supplied them and identifies the declaration in the document being scanned.
type TerraformOverrideSource struct {
	DeclarationStart ResourceLine
	Fields           map[string]string
}

// TerraformOverrideFinding separates the location explaining a finding from
// that of its declaration, which identifies the affected inventory block.
type TerraformOverrideFinding struct {
	SourceFileID     string
	DeclarationStart ResourceLine
}

// PlanResourceKey is a terraform plan -json resource section and document key.
type PlanResourceKey struct {
	Section, Key string
}

// TerraformScope carries caller-supplied root module and module instance
// context, declared blocks, and plan-native addresses. RootModule is not
// inferred from the directory containing a resource's source file.
type TerraformScope struct {
	RootModule    string
	ModuleAddress string
	Blocks        map[TerraformBlock]bool
	PlanAddresses map[PlanResourceKey]string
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
	var linesOrig *[]string
	if f.linesLazy == nil {
		linesOrig = f.LinesOriginalData
	}
	return &FileMetadata{
		DocumentKey:         f.DocumentKey,
		ID:                  f.ID,
		ScanID:              f.ScanID,
		Document:            f.Document,
		OriginalData:        f.OriginalData,
		LinesOriginalData:   linesOrig,
		linesLazy:           f.linesLazy,
		Kind:                f.Kind,
		FilePath:            f.FilePath,
		Commands:            f.Commands,
		LinesIgnore:         f.LinesIgnore,
		ResolvedFiles:       f.ResolvedFiles,
		IsMinified:          f.IsMinified,
		HelmID:              f.HelmID,
		IDInfo:              f.IDInfo,
		HelmAttribution:     f.HelmAttribution,
		Kustomize:           f.Kustomize,
		RenderRoot:          f.RenderRoot,
		SourceDocumentIndex: f.SourceDocumentIndex,
		YAMLSourceLine:      f.YAMLSourceLine,
		YAMLTextLine:        f.YAMLTextLine,
		HasYAMLAliases:      f.HasYAMLAliases,
		ParseDiagnostics:    f.ParseDiagnostics,
		Reported:            f.Reported,
		Source:              f.Source,
		Archive:             f.Archive,
		ModuleCallChain:     f.ModuleCallChain,
		ModuleAttributions:  f.ModuleAttributions,
		TerraformScope:      f.TerraformScope,
		TerraformInstances:  f.TerraformInstances,
		TerraformOverrides:  f.TerraformOverrides,
		Platform:            f.Platform,

		TerragruntTranslation: f.TerragruntTranslation,
	}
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
		if err := f.ensureLineInfoSectionsLocked(ctx, sections); err != nil {
			return err
		}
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
func (f *FileMetadata) ensureLineInfoSectionsLocked(ctx context.Context, sections []string) error {
	st := f.lineInfo
	if st.sectionLoader == nil || st.group != nil || f.LineInfoDocument == nil {
		return nil
	}
	for _, name := range sections {
		if err := ctx.Err(); err != nil {
			return err
		}
		if _, built := f.LineInfoDocument[name]; built {
			continue
		}
		if _, missing := st.sectionsMissing[name]; missing {
			continue
		}
		section, ok := st.sectionLoader(ctx, f, name)
		// Cancellation is not evidence that the section does not exist.
		if err := ctx.Err(); err != nil {
			return err
		}
		if ok {
			f.LineInfoDocument[name] = section
			continue
		}
		if st.sectionsMissing == nil {
			st.sectionsMissing = make(map[string]struct{})
		}
		st.sectionsMissing[name] = struct{}{}
	}
	return nil
}

func (f *FileMetadata) ensureLineInfoDocumentLocked(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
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
		if permanentLineInfoError(ctx, err) {
			st.err = err
		}
		return err
	}
	if err := ctx.Err(); err != nil {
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
// the group, as it is for a file that is not a copy. Cancellation is retryable.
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
			if permanentLineInfoError(ctx, err) {
				g.err = err
			}
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		g.doc = doc
	}
	f.LineInfoDocument = g.doc
	f.Lines()
	return nil
}

// A context-specific failure must not become the parse result of a file or
// every module instance sharing its line-info tree.
func permanentLineInfoError(ctx context.Context, err error) bool {
	return ctx.Err() == nil && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded)
}

// QueryMetadata is a representation of general information about a query
type QueryMetadata struct {
	InputData string
	Query     string
	Content   string
	Metadata  map[string]interface{}
	Platform  string
	CWE       string
	// special field for generic queries
	// represents how many queries are aggregated into a single rego file
	Aggregation  int
	Experimental bool
}

// TerraformSource values identify which document(s) produced a Terraform finding, surfaced in
// SARIF as DATADOG_TERRAFORM_SOURCE. Only meaningful when Platform is "terraform"; empty for
// every other platform.
const (
	TerraformSourceTFPlan    = "TFPLAN"
	TerraformSourceHCL       = "HCL"
	TerraformSourceTFPlanHCL = "TFPLAN_HCL"
)

// Vulnerability is a representation of a detected vulnerability in scanned files
// after running a query
type Vulnerability struct {
	ID       int    `json:"id"`
	ScanID   string `db:"scan_id" json:"-"`
	FileID   string `db:"file_id" json:"-"`
	FileName string `db:"file_name" json:"fileName"`
	QueryID  string `db:"query_id" json:"queryID"`
	// DefaultRuleID is the canonical CSPM concept; QueryID remains the IaC rule identity.
	DefaultRuleID         string           `json:"defaultRuleId,omitempty"`
	LegacyQueryID         string           `db:"legacy_query_id" json:"legacyQueryID"`
	LegacyQueryIDs        []string         `db:"legacy_query_ids" json:"legacyQueryIDs,omitempty"`
	QueryName             string           `db:"query_name" json:"queryName"`
	QueryURI              string           `json:"-"`
	Category              string           `json:"category"`
	Experimental          bool             `json:"experimental"`
	Description           string           `json:"description"`
	DescriptionID         string           `json:"descriptionID"`
	Platform              string           `db:"platform" json:"platform"`
	CWE                   string           `db:"cwe" json:"cwe"`
	Severity              Severity         `json:"severity"`
	Line                  int              `json:"line"`
	VulnerabilityLocation ResourceLocation `json:"resourceLocation"`
	VulnLines             *[]CodeLine      `json:"vulnLines"`
	ResourceType          string           `db:"resource_type" json:"resourceType"`
	ResourceName          string           `db:"resource_name" json:"resourceName"`
	// IdentityResourceName holds the original rule value when ResourceName
	// was rewritten for display. Used for deduplication and fingerprints.
	IdentityResourceName string `json:"-"`
	// IdentityResourceNameSet allows an empty original name to be retained.
	IdentityResourceNameSet bool `json:"-"`

	SearchKey             string           `db:"search_key" json:"searchKey"`
	SearchLine            int              `db:"search_line" json:"searchLine"`
	SearchValue           string           `db:"search_value" json:"searchValue"`
	Value                 *string          `db:"value" json:"value"`
	CloudProvider         string           `json:"cloud_provider"`
	Remediation           string           `db:"remediation" json:"remediation"`
	RemediationType       string           `db:"remediation_type" json:"remediation_type"`
	RemediationLocation   ResourceLocation `json:"remediationLocation"`
	QueryDuration         time.Duration    `json:"query_duration"`
	LineWithVulnerability string           `json:"lineWithVulnerability"`
	ResourceSource        string           `json:"resourceSource"`
	FileSource            []string         `json:"fileSource"`
	BlockLocation         ResourceLocation `json:"blockLocation"`
	Frameworks            []Framework      `json:"frameworks,omitempty"`
	// IsSuppressed marks a finding as kept-for-SARIF but excluded from
	// severity counters; the kind/justification map directly to SARIF
	// `suppressions[]`.
	IsSuppressed             bool   `json:"isSuppressed,omitempty"`
	SuppressionKind          string `json:"suppressionKind,omitempty"`
	SuppressionJustification string `json:"suppressionJustification,omitempty"`
	// ModuleCallChain: local-module instantiation path; empty for root resources; folded into fingerprint.
	ModuleCallChain string `json:"moduleCallChain,omitempty"`
	// RenderRoot: kustomization that rendered the document; folded into
	// the fingerprint (see FileMetadata.RenderRoot).
	RenderRoot string `json:"-"`
	// KustomizeResourceID: the logical object or rule subject within RenderRoot (see
	// KustomizeIdentity); with RenderRoot it replaces file, resource type and
	// resource name in the fingerprint.
	KustomizeResourceID string `json:"-"`
	// SkipInlineSuppression is a detector fallback guard, not report data: the
	// detected line is not the field's, so an ignore comment there does not
	// concern it, nor, for a finding reported at a Kustomize entry, a fix.
	SkipInlineSuppression bool `json:"-" db:"-"`
	// ModuleAttribution: provenance for instantiated module findings, serialized
	// so content-push consumers can anchor them on the call site like SARIF does.
	ModuleAttribution *ModuleAttribution `json:"moduleAttribution,omitempty"`
	// ReportLocation is where a finding is reported when it is not where it was
	// detected: assigned by finding routing after module caller expansion for
	// a module finding, and at its root kustomization entry for a Kustomize
	// one. FileName and the original ranges keep describing the detected code
	// for identity, provenance and fixes.
	ReportLocation *SourceLocation `json:"reportLocation,omitempty"`
	// ResourceID is the Terraform address of the affected block instance.
	ResourceID string `json:"resourceId,omitempty"`
	// RootModule is the repository-relative root module that evaluated this
	// finding. It disambiguates identical addresses in separate root modules.
	RootModule string `json:"rootModule,omitempty"`
	// DetectedFileName and DetectedLineWithVulnerability are where the finding
	// was detected when it is reported at another place (see ReportedLocation).
	// They stay its identity: every file of a packaged dependency is reported
	// at one declaration line.
	DetectedFileName              string `json:"-"`
	DetectedLineWithVulnerability string `json:"-"`
	// OrderPath is the file name findings order by when the detected file
	// sits inside a per-scan checkout directory: the directory is named after
	// the scan, so findings order by where it came from instead. Empty when
	// the detected name is already the report's own; the reported file name
	// (FileName) is never rewritten, so reports that read the file from disk
	// keep working.
	OrderPath string `json:"-"`
	// ResourceOccurrences records every declaration instance this finding
	// represents when inventory is enabled.
	ResourceOccurrences []*ResourceOccurrence `json:"-"`
	// TerraformBlock identifies the written declaration independently of the
	// displayed resource name and the attribute highlighted by line detection.
	TerraformBlock    TerraformBlock            `json:"-"`
	TerraformOverride *TerraformOverrideFinding `json:"-"`
	// TerraformSource marks which document(s) produced a Terraform finding (TerraformSourceTFPlan,
	// TerraformSourceHCL, or TerraformSourceTFPlanHCL). Set regardless of whether a TFPlan finding
	// was resolved back to an HCL source line (see pkg/terraform/planmap) - it reflects
	// which document(s) produced the finding, not where it's reported as pointing. When an
	// HCL-sourced and a TFPlan-sourced finding for the same resource collapse into one during
	// dedup (FirstFindingPerIdentity), the surviving record is marked
	// TerraformSourceTFPlanHCL.
	TerraformSource string `db:"terraform_source" json:"terraformSource,omitempty"`
	// ChangeAction is, for a finding a plan produced, the plan's normalized change action for its
	// resource (create, update, replace, delete, forget, read, no_op). Empty when unknown.
	ChangeAction string `json:"changeAction,omitempty"`
	// ChangeImporting is, for a finding a plan produced, whether the plan's change also imports its
	// resource into the state, whatever its action: an imported resource can be left unchanged.
	ChangeImporting bool `json:"changeImporting,omitempty"`
	// ReportedComments, when set, are the dd-iac-scan comments of the file the finding is reported
	// in, that file not being the scanned one (a plan finding mapped to HCL).
	ReportedComments *FileComments `json:"-" db:"-"`
	// KustomizeOverlayPatch is set when the finding is detected in a patch an overlay of the object
	// declares (see KustomizePatchNode.Overlay): it is reported there, not at a call site.
	KustomizeOverlayPatch bool `json:"-" db:"-"`
	// MappedModuleCall is, for a plan finding mapped into a local module's own files, the root
	// module call reaching it (its file and line), and MappedModuleCallComments that file's
	// dd-iac-scan comments: the caller's directives, ignore comments and rule path filters apply to
	// the finding, as they do to the HCL scan's module findings.
	MappedModuleCall         *SourceLocation `json:"-" db:"-"`
	MappedModuleCallComments *FileComments   `json:"-" db:"-"`
	// ConfigModuleCallChain is, for a plan finding mapped into a module instance, its call chain
	// without instance keys: the one the HCL scan gives the instance when it cannot resolve the
	// module's count or for_each (see FirstFindingPerIdentity).
	ConfigModuleCallChain string `json:"-" db:"-"`
	// PlanAddress is, for a Terraform plan finding located on a plan resource, the full instance
	// address of that resource (e.g. module.vpc.aws_s3_bucket.logs[0]), mapped to HCL or not, and
	// PlanRootDir the directory of the root module the plan was made from, when resolved.
	PlanAddress string `json:"-" db:"-"`
	PlanRootDir string `json:"-" db:"-"`
}

// Identity returns the file and line text that tell v apart from other
// findings of the same rule and resource: where it was detected.
func (v *Vulnerability) Identity() (fileName, lineWithVulnerability string) {
	if v.DetectedFileName != "" {
		return v.DetectedFileName, v.DetectedLineWithVulnerability
	}
	return v.FileName, v.LineWithVulnerability
}

// Framework represents a framework mapping for a query
type Framework struct {
	Framework        string `json:"framework"`
	FrameworkVersion string `json:"framework_version"`
	Requirement      string `json:"requirement"`
	Control          string `json:"control"`
}

// QueryConfig is a struct that contains the fileKind and platform of the rego query
type QueryConfig struct {
	FileKind []FileKind
	Platform string
}

// ResolvedFiles keeps the information of all file/template resolved
type ResolvedFiles struct {
	File     []ResolvedHelm
	Excluded []string
	// Covered lists the Helm template files the render loaded, at the paths they
	// are reported at, including those that rendered to nothing. A raw copy of one
	// is not scanned: the render already covered it.
	Covered []string
	// Emitted lists the chart's files outside its templates that the render
	// emitted unchanged, as the templates that read them through .Files output
	// them. The caller decides whether the rendered copies stand for the raw ones.
	Emitted []EmittedFile
}

// EmittedFile is a chart file a render emitted unchanged, at the path it is
// reported at, and the templates whose rendered documents hold it.
type EmittedFile struct {
	Path string
	By   []string
}

// ResolvedHelm keeps the information of a file/template resolved
type ResolvedHelm struct {
	FileName string
	// ResolverRoot is the location of the chart that produced this split.
	ResolverRoot string
	// RenderedPath is Helm's source path within the render, including aliases.
	RenderedPath string
	// SplitPosition is the one-based position in the ordered manifest.
	SplitPosition int
	// Reported is where findings are reported when FileName is not a place in
	// the repository: a dependency packaged as an archive renders from unpacked
	// file names that exist only inside the archive.
	Reported *ReportedLocation
	// Archive is the chart archive in the repository the file was rendered from,
	// when it is a packaged dependency, so that path filters can name it.
	Archive             string
	Content             []byte
	OriginalData        []byte
	SplitID             string
	SourceDocumentIndex int
	// HelmInvocations lists every invocation that emitted part of Content, in
	// order, at their positions in the template as written.
	HelmInvocations HelmInvocations
	IDInfo          map[int]interface{}
	IsCRD           bool
	// Kustomize is set when the document was rendered by Kustomize.
	Kustomize *KustomizeAttribution
}

// KustomizeAttribution ties a document rendered by Kustomize to the files a
// developer edits. Paths are absolute. There is no patch provenance: a field
// an overlay patch introduced is attributed to the source document.
type KustomizeAttribution struct {
	// RenderRoot is the kustomization directory that was rendered.
	RenderRoot string
	Kind       string
	// SourceName and SourceNamespace are as written in the source document;
	// RenderedName and RenderedNamespace are after transformers.
	SourceName        string
	SourceNamespace   string
	RenderedName      string
	RenderedNamespace string
	// Chain lists the kustomization files from the render root to the one that
	// loaded the source file.
	Chain []string
	// SourcePaths preserves the lexical and canonical paths of the source before
	// report-path rewriting, and the render root with its kustomization, for the
	// shared path-filter contract only.
	SourcePaths []string `json:"-"`
	// Writers says which fields the transformers above the source may have
	// written; see KustomizeWriters. The zero value means none.
	Writers KustomizeWriters `json:"-"`
	// Patches are the nodes the patches above the source write, when Writers
	// leaves them apart; see KustomizePatches.
	Patches *KustomizePatches `json:"-"`
	// Generator is set for generated objects: the generator kind and name in the
	// kustomization file (FileName).
	Generator *KustomizeGenerator
	// ObjectDocument is, for an object mapped to no source document of its file
	// (SourceDocumentIndex < 0), the position from one of the document it
	// provably comes from all the same, for reporting at its start; zero when
	// none is proven.
	ObjectDocument int
	// ResourceID is the logical object within RenderRoot, independent of source
	// attribution: "group/kind|namespace|name", or an explicit source fallback.
	ResourceID string
	// Objects is the render's immutable object index, shared by its documents.
	Objects *KustomizeObjects
	// CallSite is where findings on the object are reported when its source is
	// loaded through another kustomization than the render root's, as a module
	// finding is reported at its module call: the root kustomization's entry
	// that loads it, or the root kustomization's first line when no single
	// entry provably does. Its file name is repository-relative. Nil for a
	// source the root kustomization lists itself, reported where it is, unless
	// the render falls back: then it is the root kustomization's first line too.
	CallSite *SourceLocation `json:"-"`
	// CallSiteIgnored is set when CallSite is that entry and an ignore comment
	// is written on it, above it or on its line, as on a module call.
	CallSiteIgnored bool `json:"-"`
	// CallSiteCommands are the root kustomization's dd-iac-scan commands, which
	// apply to the findings reported there as a caller's do to a module's.
	CallSiteCommands CommentsCommands `json:"-"`
}

// KustomizeObjects indexes the objects emitted by one render.
type KustomizeObjects struct {
	Objects []KustomizeObject
}

// KustomizeObject is an object in a rendered Kustomize result.
type KustomizeObject struct {
	Kind, Namespace, Name, ResourceID string
}

// KustomizeGenerator names the generator entry that produced an object.
type KustomizeGenerator struct {
	Kind string
	Name string
	// Entry is the 1-based position of the entry in its kustomization's
	// field, 0 when unknown.
	Entry int
}

// HelmInvocationAt is an include-like action that emitted part of a rendered
// Helm document: the rendered lines from RenderedLine up to RenderedEnd came
// from the action at Position.
type HelmInvocationAt struct {
	// RenderedLine is a 1-based line of the rendered document as stored, ID
	// stamps included.
	RenderedLine int
	// RenderedEnd is the rendered line after the last one the action emitted,
	// or 0 when unknown: the output then runs up to an unknown later line.
	RenderedEnd int
	// Position is in the template as written, without ID stamps: a 1-based
	// line and a 0-based byte column.
	Position ResourceLine
}

// HelmInvocations are the invocations that emitted a rendered Helm document, in
// order of the rendered lines they emitted.
type HelmInvocations []HelmInvocationAt

// HelmAttribution ties a rendered Helm resource back to the source actions
// that emitted it.
type HelmAttribution struct {
	Invocations HelmInvocations
	// RenderedContent is the rendered document the invocations' lines refer
	// to, to find which rendered line a finding is on.
	RenderedContent string
}

// NewHelmAttribution returns the attribution of a rendered document, or nil
// when there is no rendered document to resolve keys on. A document no
// invocation emitted is attributed too, with no invocations: its keys are
// still resolved on the rendered document.
func NewHelmAttribution(invocations HelmInvocations, renderedContent string) *HelmAttribution {
	if renderedContent == "" {
		return nil
	}
	return &HelmAttribution{Invocations: invocations, RenderedContent: renderedContent}
}

// First is the invocation that emitted the start of the document, or the zero
// position when none is known.
func (h HelmInvocations) First() ResourceLine {
	if len(h) == 0 {
		return ResourceLine{}
	}
	return h[0].Position
}

// Containing is the invocation whose output is known to hold renderedLine.
func (h HelmInvocations) Containing(renderedLine int) (HelmInvocationAt, bool) {
	for _, invocation := range h {
		if invocation.RenderedLine <= renderedLine && renderedLine < invocation.RenderedEnd {
			return invocation, true
		}
	}
	return HelmInvocationAt{}, false
}

// KnownBefore reports whether every invocation starting at or before
// renderedLine has a known extent, so the lines up to it are all accounted for.
func (h HelmInvocations) KnownBefore(renderedLine int) bool {
	for _, invocation := range h {
		if invocation.RenderedLine <= renderedLine && invocation.RenderedEnd == 0 {
			return false
		}
	}
	return true
}

// First is the position of the invocation that emitted the start of the
// document, or the zero position when there is no attribution.
func (a *HelmAttribution) First() ResourceLine {
	if a == nil {
		return ResourceLine{}
	}
	return a.Invocations.First()
}

// ReportedLocation replaces the location of the findings of a file whose own
// path and lines cannot be pointed at, with a place in the repository that can.
type ReportedLocation struct {
	Path string
	Line int
	// LineText and Snippet are the content around Line in Path.
	LineText string
	Snippet  []CodeLine
}

// SourceLocator places a finding of a generated file in the source that
// generated it, from the finding's search key. nil means the finding stays in
// the generated file.
type SourceLocator interface {
	Locate(searchKey string) *ReportedLocation
}

// LocateInSource moves v to where file's Source places it, if anywhere.
func (f *FileMetadata) LocateInSource(v *Vulnerability) {
	if f.Source == nil {
		return
	}
	f.Source.Locate(v.SearchKey).Apply(v)
}

// PathOr is the reported path, or detected when nothing is reported elsewhere.
func (r *ReportedLocation) PathOr(detected string) string {
	if r == nil {
		return detected
	}
	return r.Path
}

// KnownPaths lists the paths a rendered file answers to in the scan's path
// filters: the file itself, where its findings are reported, and the chart
// archive it was rendered from. Every filter checks this same list.
func (r *ResolvedHelm) KnownPaths() []string {
	var sourcePaths []string
	if r.Kustomize != nil {
		sourcePaths = r.Kustomize.SourcePaths
	}
	return knownPaths(r.FileName, r.Reported, r.Archive, sourcePaths...)
}

// KnownPaths lists the paths a file answers to in the scan's path filters; see
// ResolvedHelm.KnownPaths.
func (f *FileMetadata) KnownPaths() []string {
	var sourcePaths []string
	if f.Kustomize != nil {
		sourcePaths = f.Kustomize.SourcePaths
	}
	return knownPaths(f.FilePath, f.Reported, f.Archive, sourcePaths...)
}

func knownPaths(filePath string, reported *ReportedLocation, archive string, sourcePaths ...string) []string {
	paths := []string{filePath, reported.PathOr(filePath)}
	if archive != "" {
		paths = append(paths, archive)
	}
	for _, path := range sourcePaths {
		if path != "" {
			paths = append(paths, path)
		}
	}
	return paths
}

// Apply moves v to the reported location. Positions that belong to the file
// the finding was detected in no longer mean anything there and are cleared,
// and so is the remediation: it edits the detected file, not the reported one.
func (r *ReportedLocation) Apply(v *Vulnerability) {
	if r == nil {
		return
	}
	v.DetectedFileName = v.FileName
	v.DetectedLineWithVulnerability = v.LineWithVulnerability
	v.FileName = r.Path
	v.Line = r.Line
	v.VulnerabilityLocation = ResourceLocation{
		Start: ResourceLine{Line: r.Line},
		End:   ResourceLine{Line: r.Line, Col: len(r.LineText)},
	}
	snippet := append([]CodeLine(nil), r.Snippet...)
	v.VulnLines = &snippet
	v.LineWithVulnerability = r.LineText
	v.RemediationLocation = ResourceLocation{}
	v.Remediation = ""
	v.RemediationType = ""
	v.BlockLocation = ResourceLocation{}
	v.ResourceSource = ""
	v.FileSource = nil
}

// Extensions represents a list of supported extensions
type Extensions map[string]struct{}

// Include returns true if an extension is included in supported extensions listed
// otherwise returns false
func (e Extensions) Include(ext string) bool {
	_, b := e[ext]

	return b
}

// LineObject is the struct that will hold line information for each key
type LineObject struct {
	// Alias marks a source use whose descendants are not written at that site.
	// It is scanner-only provenance and never part of the rule document JSON.
	Alias bool                     `json:"-"`
	Line  int                      `json:"_dd_line"`
	Arr   []map[string]*LineObject `json:"_dd_arr,omitempty"`
}

// MatchedFilesRegex returns the regex rule to identify if an extension is supported or not
func (e Extensions) MatchedFilesRegex() string {
	if len(e) == 0 {
		return "NO_MATCHED_FILES"
	}

	var parts []string
	for ext := range e {
		parts = append(parts, regexp.QuoteMeta(ext))
	}

	sort.Strings(parts)

	return "(.*)(" + strings.Join(parts, "|") + ")$"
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

// Documents
type Documents struct {
	Documents []Document `json:"document"`
}

// CanonicalDocumentValue lets parser enrichments produce the same maps,
// slices and scalars as a JSON round-trip while retaining shared source strings.
// Implementations must preserve their JSON field/value semantics exactly.
type CanonicalDocumentValue interface {
	CanonicalDocumentValue() (interface{}, error)
}

// Document
type Document map[string]interface{}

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

// AnalyzedPaths is a slice of types and excluded files obtained from the Analyzer
type AnalyzedPaths struct {
	Types        []string
	Exc          []string
	ExpectedLOC  int
	FilePlatform map[string]string
	Inventory    []string
	ChartRoots   []string
	// Ignored holds the files and directories discovery skipped by the
	// .gitignore file, plus broken symlinks; Exc also lists unrouted files.
	Ignored []string
	// GitIgnored reports whether the repository .gitignore rules ignore an
	// absolute path, walked or not; nil when .gitignore is not applied.
	GitIgnored func(path string) bool
	// KustomizeRoots are the slash directories holding a kustomization file,
	// when collected.
	KustomizeRoots []string
	// KustomizeFileTargets is whether the scan was pointed at files: what it
	// renders is then restricted to them and what they sit in.
	KustomizeFileTargets bool
	// ScopeExcludes are the paths the scan scope itself excludes (gitignore,
	// exclude, only): unlike Exc they never carry files that are merely
	// parser-ineligible, so they can act as a scope predicate.
	ScopeExcludes []string
	TotalFiles    int
	ContentCache  map[string][]byte
	// TooLarge holds, per file skipped for its size, the platform its
	// extension gives.
	TooLarge map[string]string
}

// ResolvedFileSplit is a struct that contains the information of a resolved file, the path and the lines of the file
type ResolvedFileSplit struct {
	Path  string
	Lines []string
}

// ResolvedFile is a struct that contains the information of a resolved file, the path and the content in bytes of the file
type ResolvedFile struct {
	Path         string
	Content      []byte
	LinesContent *[]string
}

// ParseOutput is what a parser returns for a file, as Parse does, plus whether
// the file parsed as a Terraform plan.
type ParseOutput struct {
	Resolved      []byte
	Documents     []Document
	IgnoreLines   []int
	ResolvedFiles map[string]ResolvedFile
	// TerraformPlan is false for content that only looks like a plan and falls
	// back to plain documents, though such content keeps the plan kind.
	TerraformPlan bool
	// TerragruntTranslation is set for a Terragrunt unit that has one.
	TerragruntTranslation *TerragruntTranslation
}

type SarifResourceLocation struct {
	Line int `json:"line"`
	Col  int `json:"col"`
}

type SarifFix struct {
	ArtifactChanges []ArtifactChange `json:"artifactChanges"`
	Description     FixMessage       `json:"description"`
}

type ArtifactChange struct {
	ArtifactLocation ArtifactLocation `json:"artifactLocation"`
	Replacements     []FixReplacement `json:"replacements"`
}

type ArtifactLocation struct {
	URI string `json:"uri"`
}

type FixReplacement struct {
	DeletedRegion   SarifRegion `json:"deletedRegion"`
	InsertedContent FixContent  `json:"insertedContent,omitempty"`
}

type FixContent struct {
	Text string `json:"text"`
}

type FixMessage struct {
	Text string `json:"text"`
}

type SarifRegion struct {
	StartLine   int `json:"startLine"`
	EndLine     int `json:"endLine"`
	StartColumn int `json:"startColumn"`
	EndColumn   int `json:"endColumn"`
}
