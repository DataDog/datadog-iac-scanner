/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package runner

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/DataDog/datadog-iac-scanner/pkg/helmaction"
	"github.com/DataDog/datadog-iac-scanner/pkg/helmmarker"
	"github.com/DataDog/datadog-iac-scanner/pkg/logger"
	"github.com/DataDog/datadog-iac-scanner/pkg/minified"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser"
	"github.com/DataDog/datadog-iac-scanner/pkg/utils"
	"github.com/rs/zerolog"
)

// resolveOnly renders a chart without parsing or storing it, dropping the
// rendered Helm files the scan's path filters leave out.
func (s *Service) resolveOnly(ctx context.Context, filename string) (model.ResolvedFiles, model.FileKind, error) {
	kind := s.Resolver.GetType(filename)
	if kind == model.KindCOMMON {
		return model.ResolvedFiles{}, kind, nil
	}
	resFiles, err := s.Resolver.Resolve(ctx, filename, kind)
	if err != nil {
		return model.ResolvedFiles{}, kind, err
	}
	if kind == model.KindHELM && s.RenderedFileFilter != nil {
		resFiles = withoutExcludedFiles(ctx, s.RenderedFileFilter, filename, resFiles)
	}
	return resFiles, kind, nil
}

// storeResolvedFiles parses and stores already-rendered files for this service.
func (s *Service) storeResolvedFiles(
	ctx context.Context,
	resFiles model.ResolvedFiles,
	kind model.FileKind,
	scanID string,
	openAPIResolveReferences bool,
	maxResolverDepth int) []string {
	contextLogger := logger.FromContext(ctx)
	sourceCache := s.resolvedSourceCache(kind)
	var storedPaths []string
	for i := range resFiles.File {
		rfile := &resFiles.File[i]
		if !s.supportsResolvedFile(kind, rfile.FileName) {
			continue
		}
		tracked := s.trackResolvedFileFound(kind, rfile.FileName)

		documents, parsed := s.parseResolvedFileOrSkip(ctx, rfile, kind, &contextLogger,
			openAPIResolveReferences, maxResolverDepth)
		if !parsed {
			continue
		}

		s.storeResolvedDocument(ctx, rfile, &documents, kind, &contextLogger, sourceCache, scanID, i+1,
			openAPIResolveReferences, maxResolverDepth)
		if n := len(storedPaths); n == 0 || storedPaths[n-1] != rfile.FileName {
			storedPaths = append(storedPaths, rfile.FileName)
		}
		if !tracked {
			continue
		}
		s.trackParsedFile(kind, rfile, &documents)
	}
	return storedPaths
}

// parseResolvedFileOrSkip parses one resolved file and reports whether its
// documents should be stored; expected skip cases stay silent.
func (s *Service) parseResolvedFileOrSkip(ctx context.Context, rfile *model.ResolvedHelm, kind model.FileKind,
	contextLogger *zerolog.Logger, openAPIResolveReferences bool, maxResolverDepth int) (parser.ParsedDocument, bool) {
	isMinified := minified.IsMinified(rfile.FileName, rfile.Content)
	documents, err := s.parseResolvedFile(
		ctx, rfile.FileName, rfile.Content, kind, openAPIResolveReferences, isMinified, maxResolverDepth)
	if err == nil {
		return documents, true
	}
	if documents.Kind == "break" {
		return documents, false
	}
	// A Helm template may render to only comments when all range iterations are
	// conditionally skipped (e.g. a service disabled in prod). That's expected;
	// skip silently rather than logging a spurious error.
	if kind == model.KindHELM && isCommentOnlyContent(rfile.Content) {
		s.Tracker.TrackFileEmpty(rfile.FileName)
		return documents, false
	}
	contextLogger.Error().Str(zerolog.ErrorFieldName, redactErrorForLog(err)).
		Msgf("failed to parse file content '%s' with fileType '%s'", rfile.FileName, kind)
	s.Tracker.TrackFileFailed(rfile.FileName, model.ParseFailureParseError)
	return documents, false
}

// storeResolvedDocument builds the file metadata of one parsed resolved file
// and saves every document it holds.
func (s *Service) storeResolvedDocument(ctx context.Context, rfile *model.ResolvedHelm, documents *parser.ParsedDocument,
	kind model.FileKind, contextLogger *zerolog.Logger, sourceCache map[string]*resolvedSourceData, scanID string,
	splitPosition int, openAPIResolveReferences bool, maxResolverDepth int) {
	s.setResolvedLineMetadata(ctx, documents, rfile, sourceCache, kind,
		openAPIResolveReferences, documents.IsMinified, maxResolverDepth)

	cached := sourceCache[rfile.FileName]
	if len(documents.IgnoreLines) > 0 {
		sort.Ints(documents.IgnoreLines)
	}
	platform := s.classifyResolvedPlatform(ctx, kind, rfile.FileName, rfile.Content)
	ownedRenderedContent := ownedHelmRenderedContent(kind, rfile.IsCRD, rfile.Content)

	for docIdx, document := range documents.Docs {
		preparedDocument, prepareErr := prepareResolvedScanDocument(document, kind)
		if prepareErr != nil {
			contextLogger.Error().Str(zerolog.ErrorFieldName, redactErrorForLog(prepareErr)).
				Msgf("failed to prepare scan document '%s' with fileType '%s'", rfile.FileName, kind)
			continue
		}
		file := s.resolvedFileMetadata(rfile, documents, preparedDocument, docIdx, kind, scanID,
			cached, platform, ownedRenderedContent, splitPosition, openAPIResolveReferences, documents.IsMinified, maxResolverDepth)
		s.saveToFile(ctx, &file)
	}
}

// resolvedFileMetadata assembles the metadata of one document of a resolved
// file, including the Kustomize and Helm line-info loaders.
func (s *Service) resolvedFileMetadata(rfile *model.ResolvedHelm, documents *parser.ParsedDocument,
	preparedDocument model.Document, docIdx int, kind model.FileKind, scanID string,
	cached *resolvedSourceData, platform string, ownedRenderedContent string, splitPosition int,
	openAPIResolveReferences bool, isMinified bool, maxResolverDepth int) model.FileMetadata {
	var lineInfoDocument model.Document
	if !isRenderedKind(kind) {
		lineInfoDocument = documents.Docs[docIdx]
	}
	key := s.documentKey(rfile.FileName, kind, 0)
	key.ResolverRoot = s.documentPath(rfile.ResolverRoot)
	key.RenderedPath = rfile.RenderedPath
	if rfile.Kustomize != nil {
		key.KustomizeRoot = model.LexicalDocumentPath(rfile.Kustomize.RenderRoot, s.ScanRoot)
	}
	key.SplitPosition = cmp.Or(rfile.SplitPosition, splitPosition)
	key.DocumentIndex = docIdx
	file := model.FileMetadata{
		DocumentKey:       key,
		ID:                key.ID(),
		ScanID:            scanID,
		Document:          preparedDocument,
		OriginalData:      cached.originalData,
		LineInfoDocument:  lineInfoDocument,
		HasYAMLAliases:    documents.HasYAMLAliases(docIdx),
		ParseDiagnostics:  documents.ParseDiagnostics,
		Kind:              kind,
		FilePath:          rfile.FileName,
		Reported:          rfile.Reported,
		Archive:           rfile.Archive,
		HelmID:            rfile.SplitID,
		HelmAttribution:   model.NewHelmAttribution(rfile.HelmInvocations, ownedRenderedContent),
		Commands:          cached.commands,
		IDInfo:            rfile.IDInfo,
		LinesIgnore:       documents.IgnoreLines,
		ResolvedFiles:     documents.ResolvedFiles,
		LinesOriginalData: cached.linesOriginalData,
		IsMinified:        documents.IsMinified,
		Platform:          platform,
	}
	s.setRenderedSource(&file, rfile, kind, ownedRenderedContent, docIdx,
		openAPIResolveReferences, isMinified, maxResolverDepth)
	return file
}

// trackParsedFile records parse counters for a tracked resolved file.
func (s *Service) trackParsedFile(kind model.FileKind, rfile *model.ResolvedHelm, documents *parser.ParsedDocument) {
	s.Tracker.TrackFileParse(rfile.FileName)
	s.Tracker.TrackFileFoundCountLines(documents.CountLines)
	s.Tracker.TrackFileParseCountLines(documents.CountLines - len(documents.IgnoreLines))
	s.Tracker.TrackFileIgnoreCountLines(len(documents.IgnoreLines))

	if kind == model.KindTerraform {
		resourceCount := GetCountTerraformResources(rfile.Content)
		s.Tracker.TrackFileFoundCountResources(resourceCount)
	}
}

func ownedHelmRenderedContent(kind model.FileKind, isCRD bool, content []byte) string {
	if kind != model.KindHELM || isCRD {
		return ""
	}
	return string(content)
}

// Helm line info is reparsed lazily, so its parsed tree is exclusively owned
// by the scan document and can be sanitized without a JSON round-trip.
func prepareResolvedScanDocument(
	document map[string]interface{},
	kind model.FileKind,
) (map[string]interface{}, error) {
	if kind == model.KindHELM {
		prepareScanDocumentRoot(document, kind)
		return document, nil
	}
	return prepareScanDocument(document, kind)
}

type resolvedSourceData struct {
	originalData      string
	linesOriginalData *[]string
	commands          model.CommentsCommands
	countLines        int
	ignoreLines       []int
	ignoreErr         error
	ignorePrepared    bool
}

func (s *Service) setResolvedLineMetadata(
	ctx context.Context,
	documents *parser.ParsedDocument,
	rfile *model.ResolvedHelm,
	sourceCache map[string]*resolvedSourceData,
	kind model.FileKind,
	openAPIResolveReferences, isMinified bool,
	maxResolverDepth int,
) {
	cached := sourceCache[rfile.FileName]
	if cached == nil {
		cached = newResolvedSourceData(ctx, s, rfile)
		sourceCache[rfile.FileName] = cached
	}
	if kind != model.KindHELM && kind != model.KindKUSTOMIZE {
		documents.CountLines = cached.countLines + 1
		return
	}

	if rfile.IsCRD && !bytes.Contains(rfile.OriginalData, []byte("dd-iac-scan")) {
		documents.IgnoreLines = nil
		documents.CountLines = cached.countLines
		return
	}
	if !cached.ignorePrepared {
		cached.ignoreLines, cached.ignoreErr = s.getOriginalIgnoreLines(ctx,
			rfile.FileName, rfile.OriginalData,
			kind, openAPIResolveReferences, isMinified, maxResolverDepth)
		cached.ignorePrepared = true
	}
	if cached.ignoreErr == nil {
		documents.IgnoreLines = cached.ignoreLines
	} else {
		documents.IgnoreLines = filterHelmGeneratedLines(rfile.Content, documents.IgnoreLines)
	}
	documents.CountLines = cached.countLines
}

func newResolvedSourceData(
	ctx context.Context,
	s *Service,
	rfile *model.ResolvedHelm,
) *resolvedSourceData {
	originalData := string(rfile.OriginalData)
	return &resolvedSourceData{
		originalData:      originalData,
		linesOriginalData: utils.SplitLines(originalData),
		commands:          s.Parser.CommentsCommands(ctx, rfile.FileName, rfile.OriginalData),
		countLines:        bytes.Count(rfile.OriginalData, []byte{'\n'}),
	}
}

func (s *Service) parseResolvedFile(
	ctx context.Context,
	filename string,
	content []byte,
	kind model.FileKind,
	openAPIResolveReferences, isMinified bool,
	maxResolverDepth int,
) (parser.ParsedDocument, error) {
	// Rendered Kustomize output is YAML whatever its source file is named.
	if kind == model.KindKUSTOMIZE || isHelmJSONFile(kind, filename) && s.Parser.Parsers.GetKind() == model.KindYAML {
		return s.Parser.ParseContent(
			ctx, filename, content, openAPIResolveReferences, isMinified, maxResolverDepth)
	}
	return s.Parser.Parse(
		ctx, filename, content, openAPIResolveReferences, isMinified, maxResolverDepth)
}

func isHelmJSONFile(kind model.FileKind, filename string) bool {
	return kind == model.KindHELM && strings.EqualFold(filepath.Ext(filename), ".json")
}

func newHelmLineInfoLoader(
	p *parser.Parser,
	rfile *model.ResolvedHelm,
	renderedContent string,
	renderedDocumentIndex int,
	openAPIResolveReferences bool,
	isMinified bool,
	maxResolverDepth int,
) func(context.Context, *model.FileMetadata) (map[string]interface{}, error) {
	if rfile.IsCRD {
		return newOriginalResolvedLineInfoLoader(
			p, model.KindHELM, rfile.FileName, rfile.SourceDocumentIndex,
			openAPIResolveReferences, isMinified, maxResolverDepth)
	}
	return newResolvedLineInfoLoader(
		p, rfile.FileName, renderedContent, renderedDocumentIndex,
		openAPIResolveReferences, isMinified, maxResolverDepth)
}

func newResolvedLineInfoLoader(
	p *parser.Parser,
	filename, renderedContent string,
	docIdx int,
	openAPIResolveReferences bool,
	isMinified bool,
	maxResolverDepth int,
) func(context.Context, *model.FileMetadata) (map[string]interface{}, error) {
	return newLineInfoLoaderWithReparser(filename, docIdx,
		func(ctx context.Context, _ *model.FileMetadata) (parser.ParsedDocument, error) {
			content := []byte(renderedContent)
			if isHelmJSONFile(model.KindHELM, filename) && p.Parsers.GetKind() == model.KindYAML {
				return p.ParseContent(
					ctx, filename, content, openAPIResolveReferences, isMinified, maxResolverDepth)
			}
			return p.Parse(
				ctx, filename, content, openAPIResolveReferences, isMinified, maxResolverDepth)
		})
}

func newOriginalResolvedLineInfoLoader(
	p *parser.Parser,
	kind model.FileKind,
	filename string,
	sourceDocumentIndex int,
	openAPIResolveReferences bool,
	isMinified bool,
	maxResolverDepth int,
) func(context.Context, *model.FileMetadata) (map[string]interface{}, error) {
	return newLineInfoLoaderWithReparser(filename, sourceDocumentIndex,
		func(ctx context.Context, f *model.FileMetadata) (parser.ParsedDocument, error) {
			content := []byte(f.OriginalData)
			if kind == model.KindKUSTOMIZE || isHelmJSONFile(kind, filename) && p.Parsers.GetKind() == model.KindYAML {
				return p.ParseContent(
					ctx, filename, content, openAPIResolveReferences, isMinified, maxResolverDepth)
			}
			return p.Parse(
				ctx, filename, content, openAPIResolveReferences, isMinified, maxResolverDepth)
		})
}

// logResolveError logs a resolve/render failure as debug when it is expected
// at scan time (see classifyHelmRenderError), otherwise as error.
func logResolveError(ctx context.Context, kind model.FileKind, filename string, err error) {
	contextLogger := logger.FromContext(ctx)
	if kind == model.KindHELM && isExpectedHelmRenderError(err) {
		contextLogger.Debug().Str(zerolog.ErrorFieldName, redactErrorForLog(err)).
			Msgf("helm chart '%s' could not be rendered with available values", filename)
		return
	}
	// Render errors quote the offending template/values fragment, so they are
	// redacted for the same reason parse errors are — see redactErrorForLog.
	contextLogger.Error().Str(zerolog.ErrorFieldName, redactErrorForLog(err)).
		Msgf("failed to render file content '%s' with fileType '%s'", filename, kind)
}

// helmRenderFailure is why a chart could not be rendered at scan time.
type helmRenderFailure int

const (
	// helmRenderUnexpected is a chart error worth reporting on its own.
	helmRenderUnexpected helmRenderFailure = iota
	// helmRenderDeployTimeValue is a value only supplied at deploy time: the
	// chart is rendered at scan time with its default values alone.
	helmRenderDeployTimeValue
	// helmRenderMissingHelper is a named template that lives in a parent or
	// library chart outside the scan.
	helmRenderMissingHelper
)

// deployTimeValueSignatures are Go template errors on absent values, and
// "execution error at (", the shape Helm rewrites required and fail to before
// the error reaches the scan. Type errors such as "wrong type for value" or
// "range can't iterate over" are not here: they are as often a chart bug.
var deployTimeValueSignatures = []string{
	"nil pointer evaluating",
	"map has no entry for key",
	"can't evaluate field",
	"execution error at (",
	"interface conversion: interface {} is nil",
	"index of untyped nil",
	"len of nil pointer",
	"on zero Value",
	"invalid value; expected ",
}

// nilValueOfWrongType is the type error Go templates raise for a key that is
// present but empty (`tag:`): the value is a nil interface, a value left for
// deploy time rather than one of the wrong type.
var nilValueOfWrongType = regexp.MustCompile(`wrong type for value; expected [^;]+; got interface \{\}`)

// A template is reported as `template "x" not defined`, a misspelled function
// as `function "x" not defined`: only the first one is a missing helper.
var (
	undefinedHelmTemplate  = regexp.MustCompile(`template "[^"]*" not defined`)
	unassociatedHelmHelper = `" associated with template`
)

func classifyHelmRenderError(err error) helmRenderFailure {
	if err == nil {
		return helmRenderUnexpected
	}
	msg := err.Error()
	switch {
	case containsAny(msg, deployTimeValueSignatures) || nilValueOfWrongType.MatchString(msg):
		return helmRenderDeployTimeValue
	case strings.Contains(msg, unassociatedHelmHelper) || undefinedHelmTemplate.MatchString(msg):
		return helmRenderMissingHelper
	}
	return helmRenderUnexpected
}

func containsAny(msg string, signatures []string) bool {
	for _, sig := range signatures {
		if strings.Contains(msg, sig) {
			return true
		}
	}
	return false
}

func isExpectedHelmRenderError(err error) bool {
	return classifyHelmRenderError(err) != helmRenderUnexpected
}

// helmRenderNeedsNoFiles reports a render failure that re-pushing the chart
// cannot fix because it comes from a missing deploy-time value. A missing
// helper may come from a chart the IDE has not pushed yet, so it does not.
func helmRenderNeedsNoFiles(err error) bool {
	return classifyHelmRenderError(err) == helmRenderDeployTimeValue
}

// unrenderedHelmCharts counts the charts of a scan that failed to render for an
// expected reason. Each is only logged at debug, so the count is reported once
// at warn: those charts were scanned from their raw templates only.
type unrenderedHelmCharts struct {
	deployTimeValue, missingHelper atomic.Int64
}

func (u *unrenderedHelmCharts) record(err error) {
	switch classifyHelmRenderError(err) {
	case helmRenderDeployTimeValue:
		u.deployTimeValue.Add(1)
	case helmRenderMissingHelper:
		u.missingHelper.Add(1)
	case helmRenderUnexpected:
	}
}

func (u *unrenderedHelmCharts) log(ctx context.Context) {
	values, helpers := u.deployTimeValue.Load(), u.missingHelper.Load()
	if values+helpers == 0 {
		return
	}
	contextLogger := logger.FromContext(ctx)
	contextLogger.Warn().Msgf(
		"%d Helm charts could not be rendered and only their raw files were scanned "+
			"(deploy-time values: %d, helpers from charts outside the scan: %d); "+
			"run with --log-level debug to list them", values+helpers, values, helpers)
}

// isCommentOnlyContent returns true when every non-blank line in content starts
// with '#', meaning the Helm renderer produced no real YAML document.
func isCommentOnlyContent(content []byte) bool {
	for _, line := range strings.Split(string(content), "\n") {
		if trimmed := strings.TrimSpace(line); trimmed != "" && !strings.HasPrefix(trimmed, "#") {
			return false
		}
	}
	return true
}

func (s *Service) getOriginalIgnoreLines(ctx context.Context, filename string,
	originalFile []uint8,
	kind model.FileKind,
	openAPIResolveReferences, isMinified bool,
	maxResolverDepth int) (ignoreLines []int, err error) {
	refactor := blankPlainComments(helmaction.Blank(helmmarker.RemoveIDLines(originalFile)))

	documentsOriginal, err := s.parseResolvedFile(
		ctx, filename, refactor, kind, openAPIResolveReferences, isMinified, maxResolverDepth)
	if err == nil {
		ignoreLines = documentsOriginal.IgnoreLines
	}
	return
}

// filterHelmGeneratedLines drops entries from ignoreLines whose corresponding
// line in content is a scanner-injected Helm header ("# Source: …" or
// "# KICS_HELM_ID_T_N:"). These headers are picked up by the YAML parser as
// regular head comments and can coincide with vulnerability.Line, causing false
// suppression. User-authored suppression comments are unaffected.
func filterHelmGeneratedLines(content []byte, ignoreLines []int) []int {
	lines := strings.Split(string(content), "\n")
	out := make([]int, 0, len(ignoreLines))
	for _, n := range ignoreLines {
		if n >= 1 && n <= len(lines) {
			if strings.HasPrefix(strings.TrimSpace(lines[n-1]), "# Source:") {
				continue
			}
			if _, stamp := helmmarker.ParseIDLine(lines[n-1]); stamp {
				continue
			}
		}
		out = append(out, n)
	}
	return out
}

func (s *Service) supportsResolvedFile(kind model.FileKind, path string) bool {
	return !isHelmJSONFile(kind, path) || s.Parser.Parsers.GetKind() == model.KindYAML
}

type helmRenderSet map[string]struct{}

// add reports whether rfile is the first occurrence of its rendered document.
// Rendering a dependency on its own and through another chart can produce the
// same document with different source headers and template stamps. Deduplication
// ignores those differences. A parent that renders different content by
// overriding the dependency's values produces a separate document.
func (s helmRenderSet) add(rfile *model.ResolvedHelm) bool {
	sum := sha256.Sum256(helmmarker.RemoveIDLines(withoutHelmSourceHeader(rfile.Content)))
	// A stamp's template number depends on the chart that rendered it, its line
	// does not.
	position := rfile.SplitID
	if id, ok := helmmarker.ParseIDLine(rfile.SplitID); ok {
		position = strconv.Itoa(id.Line)
	}
	key := fmt.Sprintf("%s\x00%s\x00%s\x00%d:%d\x00%x", rfile.Reported.PathOr(rfile.FileName), rfile.FileName,
		position, rfile.HelmInvocations.First().Line, rfile.HelmInvocations.First().Col, sum)
	if _, seen := s[key]; seen {
		return false
	}
	s[key] = struct{}{}
	return true
}

func withoutHelmSourceHeader(content []byte) []byte {
	trimmed := bytes.TrimLeft(content, "\n")
	if !bytes.HasPrefix(trimmed, []byte("# Source: ")) {
		return content
	}
	if end := bytes.IndexByte(trimmed, '\n'); end >= 0 {
		return trimmed[end+1:]
	}
	return nil
}

// resolvedSourceCache returns the source cache of one storeResolvedFiles call.
// The roots of a scan share their Kustomize bases: one copy of each source.
func (s *Service) resolvedSourceCache(kind model.FileKind) map[string]*resolvedSourceData {
	if kind != model.KindKUSTOMIZE {
		return make(map[string]*resolvedSourceData)
	}
	if s.kustomizeSources == nil {
		s.kustomizeSources = map[string]*resolvedSourceData{}
	}
	return s.kustomizeSources
}

// trackResolvedFileFound counts path as found and reports whether it was
// counted: a Kustomize base rendered by several roots is one file.
func (s *Service) trackResolvedFileFound(kind model.FileKind, path string) bool {
	if kind == model.KindKUSTOMIZE {
		if s.kustomizeTracked == nil {
			s.kustomizeTracked = map[string]struct{}{}
		}
		if _, ok := s.kustomizeTracked[path]; ok {
			return false
		}
		s.kustomizeTracked[path] = struct{}{}
	}
	s.Tracker.TrackFileFound(path)
	return true
}

// classifyResolvedPlatform classifies a rendered file; Kustomize output is
// Kubernetes whatever its source file looks like.
func (s *Service) classifyResolvedPlatform(ctx context.Context, kind model.FileKind, filename string, content []byte) string {
	if kind == model.KindKUSTOMIZE {
		return "kubernetes"
	}
	return s.classifyPlatform(ctx, kind, filename, content)
}

// isRenderedKind reports whether kind's documents are rendered, so their line
// info comes from the source file rather than the scanned document.
func isRenderedKind(kind model.FileKind) bool {
	return kind == model.KindHELM || kind == model.KindKUSTOMIZE
}

// setRenderedSource attaches the Kustomize attribution and the source-file
// line info loader of a rendered document.
func (s *Service) setRenderedSource(file *model.FileMetadata, rfile *model.ResolvedHelm, kind model.FileKind,
	ownedRenderedContent string, docIdx int, openAPIResolveReferences, isMinified bool, maxResolverDepth int) {
	if a := rfile.Kustomize; a != nil {
		// Line detection scopes its search to this document.
		a.SourceDocumentIndex = rfile.SourceDocumentIndex
		file.Kustomize = a
		file.RenderRoot = a.RenderRoot
		if rfile.SourceDocumentIndex >= 0 {
			file.SetLineInfoLoader(newOriginalResolvedLineInfoLoader(
				s.Parser, kind, rfile.FileName, rfile.SourceDocumentIndex,
				openAPIResolveReferences, isMinified, maxResolverDepth))
		}
	}
	if kind == model.KindHELM {
		file.SetLineInfoLoader(newHelmLineInfoLoader(
			s.Parser, rfile, ownedRenderedContent, docIdx,
			openAPIResolveReferences, isMinified, maxResolverDepth))
		file.SetLineInfoOptional()
	}
}
