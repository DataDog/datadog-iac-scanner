/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package runner

import (
	"bytes"
	"context"
	"path/filepath"
	"regexp"
	"slices"
	"sort"

	"github.com/DataDog/datadog-iac-scanner/pkg/analyzer"
	"github.com/DataDog/datadog-iac-scanner/pkg/cdk"
	"github.com/DataDog/datadog-iac-scanner/pkg/logger"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	iacparser "github.com/DataDog/datadog-iac-scanner/pkg/parser"
	yamlparser "github.com/DataDog/datadog-iac-scanner/pkg/parser/yaml"
	"github.com/DataDog/datadog-iac-scanner/pkg/platforms"
	"github.com/DataDog/datadog-iac-scanner/pkg/resolver/helm"
	"github.com/DataDog/datadog-iac-scanner/pkg/utils"
	"github.com/pkg/errors"
	"github.com/rs/zerolog"
	"helm.sh/helm/v3/pkg/release"
)

var (
	lines = map[model.FileKind][]string{
		"TF":     {"pattern"},
		"TFPLAN": {"pattern"},
		"JSON":   {"FilterPattern"},
		"YAML":   {"filter_pattern", "FilterPattern"},
	}
)

// redactErrorForLog renders err for logging with URL credentials stripped.
//
// Parse/render errors are produced by third-party libraries that routinely
// quote the offending fragment of the file being scanned: e.g. the Ansible INI
// parser reports `bad key=value pair supplied: postgres://user:pass@host/db`.
// Since scanned files belong to customer repositories, logging such an error
// verbatim copies whatever credentials it happens to embed into our logs. The
// message is still needed for triage, so redact the credentials rather than
// dropping the error, and log the result under the same field `.Err()` would
// have used so downstream log consumers keep working.
func redactErrorForLog(err error) string {
	if err == nil {
		return ""
	}
	return model.RedactURLCredentials(err.Error())
}

// outOfScope reports a file, known by paths, the configuration's path filters exclude.
func (s *Service) outOfScope(paths ...string) bool {
	return s.Scope.Excludes(paths...)
}

// chartOutOfScope reports a chart whose render failure is not reported.
func (s *Service) chartOutOfScope(root string) bool {
	return s.Scope.ExcludesChart(root)
}

// tracker returns the statistics tracker of a file known by paths: none for an out-of-scope one.
func (s *Service) tracker(paths ...string) Tracker {
	if s.outOfScope(paths...) {
		return noTracker{}
	}
	return s.Tracker
}

// noTracker records nothing.
type noTracker struct{}

func (noTracker) TrackFileFound(string)            {}
func (noTracker) TrackFileParse(string)            {}
func (noTracker) TrackTerraformPlanParse(string)   {}
func (noTracker) TrackFileFailed(string, string)   {}
func (noTracker) TrackFileEmpty(string)            {}
func (noTracker) TrackRenderFailed(string)         {}
func (noTracker) TrackFileFoundCountLines(int)     {}
func (noTracker) TrackFileParseCountLines(int)     {}
func (noTracker) TrackFileIgnoreCountLines(int)    {}
func (noTracker) TrackFileFoundCountResources(int) {}

// logParseFailure logs a file that could not be parsed. Raw templates of a
// failed Helm chart, template syntax outside a chart and deliberately invalid
// test fixtures are expected not to parse, so they stay at debug level.
func (s *Service) logParseFailure(ctx context.Context, filename, reason string, err error) {
	contextLogger := logger.FromContext(ctx)
	switch reason {
	case model.ParseFailureHelmRenderFailed:
		contextLogger.Debug().Str(zerolog.ErrorFieldName, redactErrorForLog(err)).
			Msgf("skipping unparseable raw Helm template: %s", filename)
	case model.ParseFailureTestFixture, model.ParseFailureTemplateSyntax:
		contextLogger.Debug().Str(zerolog.ErrorFieldName, redactErrorForLog(err)).
			Msgf("skipping unparseable templated or fixture file: %s", filename)
	default:
		contextLogger.Error().Str(zerolog.ErrorFieldName, redactErrorForLog(err)).
			Msgf("failed to parse file content: %s", filename)
	}
}

// parseFailureReason classifies a parse failure, for its log level and for
// the exporters, such as the inventory.
func (s *Service) parseFailureReason(filename string, content []byte) string {
	switch {
	case s.isUnderFailedHelmChart(filename):
		return model.ParseFailureHelmRenderFailed
	case utils.IsTestFixturePath(filename):
		return model.ParseFailureTestFixture
	case utils.HasYAMLBreakingTemplate(content):
		return model.ParseFailureTemplateSyntax
	default:
		return model.ParseFailureParseError
	}
}

// recordParseFailure logs and tracks a file the parser gave no documents for.
func (s *Service) recordParseFailure(ctx context.Context, filename string, content []byte, err error) {
	if s.outOfScope(filename) {
		contextLogger := logger.FromContext(ctx)
		contextLogger.Debug().Str(zerolog.ErrorFieldName, redactErrorForLog(err)).
			Msgf("skipping unparseable file excluded by the path filters: %s", filename)
		return
	}
	if errors.Is(err, yamlparser.ErrNoDocuments) {
		// Nothing is missing from a file that holds no document (for example a
		// comment-only values.yaml): not a failure to report.
		contextLogger := logger.FromContext(ctx)
		contextLogger.Debug().Msgf("skipping file with no documents: %s", filename)
		s.tracker(filename).TrackFileEmpty(filename)
		return
	}
	reason := s.parseFailureReason(filename, content)
	s.logParseFailure(ctx, filename, reason, err)
	if errors.Is(err, yamlparser.ErrNoConvertibleDocuments) {
		// Content the scan could not use stays visible in the log, but nothing
		// in it was lost to a failure.
		s.tracker(filename).TrackFileEmpty(filename)
		return
	}
	s.tracker(filename).TrackFileFailed(filename, reason)
}

// sinkContent parses already-read file content; used when one read feeds several parsers.
func (s *Service) sinkContent(ctx context.Context, filename, scanID string,
	c *Content, getErr error,
	maxResolverDepth int) error {
	s.tracker(filename).TrackFileFound(filename)

	*c.Content = resolveCRLFFile(*c.Content)
	content := c.Content
	err := getErr

	s.tracker(filename).TrackFileFoundCountLines(c.CountLines)
	s.tracker(filename).TrackFileFoundCountResources(c.CountResources)

	if err != nil {
		return errors.Wrapf(err, "failed to get file content: %s", filename)
	}
	// Use the same path-derived contract for cache lookup and insertion.
	contract := s.Parser.Contract(filename)
	// Only the file decides which failed chart renders it, so look it up once
	// for all of its documents.
	unrendered := s.unrenderedHelmChart(filename)
	if shared := s.lookupSharedParse(contract, *content); shared != nil {
		fileCommands := s.Parser.CommentsCommands(ctx, filename, *content)
		return s.sinkSharedParse(ctx, filename, scanID, shared.content, shared,
			unrendered, fileCommands, c.IsMinified, maxResolverDepth, *content)
	}

	// Line info is rebuilt on demand (see SetLineInfoLoader below), so the
	// documents' line markers are never read.
	documents, err := s.Parser.Parse(iacparser.WithLazyLineInfo(ctx), filename, *content,
		c.IsMinified, maxResolverDepth)
	if err != nil {
		s.recordParseFailure(ctx, filename, *content, err)
		return nil
	}
	for _, diagnostic := range documents.ParseDiagnostics {
		contextLogger := logger.FromContext(ctx)
		contextLogger.Warn().Int("line", diagnostic.Line).Str("file", filename).Msg(diagnostic.Message)
	}
	var fileCommands model.CommentsCommands
	if documents.Kind == model.KindTerraform {
		// Checkout placeholders carry only the target path. File directives,
		// like line detection, must use the resolved Terraform source.
		fileCommands = s.Parser.CommentsCommandsFromString(ctx, filename, documents.Content)
	} else {
		fileCommands = s.Parser.CommentsCommands(ctx, filename, *content)
	}

	linesResolved := 0
	for _, ref := range documents.ResolvedFiles {
		if ref.Path != filename {
			linesResolved += len(*ref.LinesContent)
		}
	}
	s.tracker(filename).TrackFileFoundCountLines(linesResolved)

	// The ignore-lines slice is shared by every document of this file; sort
	// it once here instead of once per document in sinkDocument.
	if len(documents.IgnoreLines) > 0 {
		sort.Ints(documents.IgnoreLines)
	}

	shareable := shareableParse(&documents)
	var sharedDocs []model.Document

	skipTestHooks := skipsTestHooks(unrendered, *content)
	for docIdx := range documents.Docs {
		if doc := s.sinkDocument(ctx, filename, scanID, &documents, docIdx, unrendered, skipTestHooks, shareable,
			c.IsMinified, maxResolverDepth, *content, fileCommands); doc != nil {
			sharedDocs = append(sharedDocs, doc)
		}
	}
	if shareable && len(sharedDocs) == len(documents.Docs) {
		// Every document sanitized cleanly: cache the sanitized trees for later
		// files with identical content (top-level copies, children shared).
		s.storeSharedParse(contract, s.internContentBytes(*content), &documents, sharedDocs)
	}
	s.tracker(filename).TrackFileParse(filename)
	if documents.TerraformPlan {
		s.tracker(filename).TrackTerraformPlanParse(filename)
	}

	s.tracker(filename).TrackFileParseCountLines(documents.CountLines - len(documents.IgnoreLines))
	s.tracker(filename).TrackFileIgnoreCountLines(len(documents.IgnoreLines))

	return nil
}

// sinkDocument sanitizes, canonicalizes and registers one parsed document of
// a freshly parsed file, returning its top-level map for the shared-parse
// cache (nil when the document was skipped or the parse is not shareable).
func (s *Service) sinkDocument(
	ctx context.Context,
	filename, scanID string,
	documents *iacparser.ParsedDocument,
	docIdx int,
	unrendered *model.UnrenderedChart,
	skipTestHooks, shareable, isMinified bool,
	maxResolverDepth int,
	content []byte,
	fileCommands model.CommentsCommands,
) model.Document {
	contextLogger := logger.FromContext(ctx)
	document := documents.Docs[docIdx]
	if skipTestHooks && testOnlyHook(document) {
		return nil
	}

	// Sanitize in place — safe because the tree is exclusively owned (line info is
	// lazily reparsed) — and reject cycles, as json.Marshal would.
	sanitize := sanitizeScanDocumentInPlace
	if len(documents.ResolvedFiles) > 0 {
		// Documents are only built from shared nodes when files were resolved
		// (see file.Resolver.ResolveYAML); for the others this is the same
		// walk, only costlier.
		sanitize = sanitizeSharedScanDocumentInPlace
	}
	preparedDocument, err := sanitize(document, documents.Kind)
	if err != nil {
		contextLogger.Err(err).Msgf("failed to sanitize document for file: %s", filename)
		return nil
	}

	if shareable {
		// Canonicalize structurally identical subtrees; the top-level map stays
		// per-file (Combine inserts id/file into it).
		preparedDocument = s.consTreeChildren(preparedDocument)
	} else if documents.Kind == model.KindTerraformPlan {
		// A plan repeats most of its values: resource_changes holds each
		// resource's before and after values (equal for a no-op) next to the
		// planned values, and the parser's metadata copies after_unknown.
		// Plans are never module-instantiated, so their trees can be shared
		// like those of shareable parses; the interner is the plan's own.
		preparedDocument = newTreeHashCons().consChildren(preparedDocument)
	}

	key := s.documentKey(filename, documents.Kind, docIdx)
	file := model.FileMetadata{
		SourceDocumentIndex: docIdx,
		HasYAMLAliases:      documents.HasYAMLAliases(docIdx),
		YAMLSourceLine:      documents.YAMLSourceLine(docIdx),
		ParseDiagnostics:    documents.ParseDiagnostics,

		DocumentKey:   key,
		ID:            key.ID(),
		ScanID:        scanID,
		Document:      preparedDocument,
		OriginalData:  s.internContent(documents.Content),
		Kind:          documents.Kind,
		FilePath:      filename,
		Commands:      fileCommands,
		LinesIgnore:   documents.IgnoreLines,
		ResolvedFiles: documents.ResolvedFiles,
		IsMinified:    documents.IsMinified,
		Platform:      s.classifyPlatform(ctx, documents.Kind, filename, content),

		TerragruntTranslation: documents.TerragruntTranslation,
	}
	if docIdx < len(documents.YAMLTextLines) {
		file.YAMLTextLine = documents.YAMLTextLines[docIdx]
	}
	file.Source = sourceLocator(ctx, &file)
	file.UnrenderedHelm = unrendered
	file.SetLineInfoLoader(newLineInfoLoader(
		s.Parser, filename, docIdx, isMinified, maxResolverDepth, s.LineInfoPayload))
	file.SetLineInfoOptional()
	if documents.Kind == model.KindTerraformPlan {
		file.SetLineInfoRetention(s.planLineInfoRetention())
		if !s.LineInfoPayload {
			file.SetLineInfoSectionLoader(newLineInfoSectionLoader(s.Parser, filename))
		}
	}
	// Lazy lines, as in sinkContent.
	file.SetLazyLines()

	s.saveToFile(ctx, &file)
	if !shareable {
		return nil
	}
	return preparedDocument
}

// sinkSharedParse emits FileMetadata for a shared-parse cache hit: shallow
// top-level copies, per-file id and loader, cached tracker counts.
func (s *Service) sinkSharedParse(
	ctx context.Context,
	filename, scanID, key string,
	shared *sharedParse,
	unrendered *model.UnrenderedChart,
	fileCommands model.CommentsCommands,
	isMinified bool,
	maxResolverDepth int,
	content []byte,
) error {
	diagnostics := sharedParseDiagnostics(shared.parseDiagnostics, filename)
	skipTestHooks := skipsTestHooks(unrendered, content)
	for docIdx, sharedDoc := range shared.docs {
		if skipTestHooks && testOnlyHook(sharedDoc) {
			continue
		}
		docKey := s.documentKey(filename, shared.kind, docIdx)
		sourceLine := 0
		if docIdx < len(shared.yamlSourceLines) {
			sourceLine = shared.yamlSourceLines[docIdx]
		}
		file := model.FileMetadata{
			SourceDocumentIndex: docIdx,
			HasYAMLAliases:      docIdx < len(shared.yamlAliasDocuments) && shared.yamlAliasDocuments[docIdx],
			YAMLSourceLine:      sourceLine,
			ParseDiagnostics:    diagnostics,

			DocumentKey:  docKey,
			ID:           docKey.ID(),
			ScanID:       scanID,
			Document:     cloneSharedParseDocument(sharedDoc, filename),
			OriginalData: key,
			Kind:         shared.kind,
			FilePath:     filename,
			Commands:     fileCommands,
			LinesIgnore:  shared.ignoreLines,
			IsMinified:   shared.isMinified,
			Platform:     s.classifyPlatform(ctx, shared.kind, filename, content),
		}
		if docIdx < len(shared.yamlTextLines) {
			file.YAMLTextLine = shared.yamlTextLines[docIdx]
		}
		file.Source = sourceLocator(ctx, &file)
		file.UnrenderedHelm = unrendered
		file.SetLineInfoLoader(newLineInfoLoader(
			s.Parser, filename, docIdx, isMinified, maxResolverDepth, s.LineInfoPayload))
		file.SetLineInfoOptional()
		file.SetLazyLines()
		s.saveToFile(ctx, &file)
	}
	s.tracker(filename).TrackFileParse(filename)
	s.tracker(filename).TrackFileParseCountLines(shared.countLines - len(shared.ignoreLines))
	s.tracker(filename).TrackFileIgnoreCountLines(len(shared.ignoreLines))
	return nil
}

// sourceLocator places the findings of file in the source that generated it:
// a CloudFormation template of a CDK assembly in the plan directory, when the
// scan maps assemblies, in the app that synthesized it.
func sourceLocator(ctx context.Context, file *model.FileMetadata) model.SourceLocator {
	sources := cdk.SourcesFromContext(ctx)
	if sources == nil || file.Platform != platforms.CloudFormation || file.Kind != model.KindJSON {
		return nil
	}
	path, err := filepath.Abs(file.FilePath)
	if err != nil || !model.PlanDirFromContext(ctx).Contains(path) {
		return nil
	}
	return sources.For(path, file.Document)
}

// controlAction matches a template action that can leave text out of a render.
var controlAction = regexp.MustCompile(`\{\{-?\s*(if|else|with|range|end|block)\b`)

// skipsTestHooks reports whether a raw template's documents are checked for
// test-only hooks, once per file: the template belongs to a chart that failed
// to render and has no condition that could leave the annotation out of a
// render.
func skipsTestHooks(unrendered *model.UnrenderedChart, template []byte) bool {
	return unrendered != nil && !controlAction.Match(template)
}

// testOnlyHook reports a raw template document that a render would have left
// out: a hook run only by `helm test`.
func testOnlyHook(document model.Document) bool {
	metadata, _ := document["metadata"].(map[string]interface{})
	annotations, _ := metadata["annotations"].(map[string]interface{})
	value, ok := annotations[release.HookAnnotation].(string)
	return ok && helm.OnlyTestHook(value)
}

// classifyPlatform applies the analyzer path cache, then ClassifyParsedFile.
func (s *Service) classifyPlatform(ctx context.Context, kind model.FileKind, filename string, content []byte) string {
	if platform, ok := s.FilePlatform[filepath.ToSlash(filename)]; ok {
		return platform
	}
	return analyzer.ClassifyParsedFile(ctx, s.Parser.FS(), s.Platforms, kind, filename, content)
}

func resolveCRLFFile(fileContent []byte) []byte {
	// bytes.ReplaceAll copies even when there is nothing to replace.
	if !bytes.Contains(fileContent, []byte("\r\n")) {
		return fileContent
	}
	return bytes.ReplaceAll(fileContent, []byte("\r\n"), []byte("\n"))
}

// A cached parse belongs to this source path, including its diagnostics.
func sharedParseDiagnostics(diagnostics []model.ParseDiagnostic, filename string) []model.ParseDiagnostic {
	if len(diagnostics) == 0 {
		return nil
	}
	result := slices.Clone(diagnostics)
	for i := range result {
		result[i].FilePath = filename
	}
	return result
}
