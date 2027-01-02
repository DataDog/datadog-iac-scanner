/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package detector

import (
	"context"

	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/rs/zerolog"
)

type kindDetectLine interface {
	DetectLine(ctx context.Context, file *model.FileMetadata, searchKey string, outputLines int) model.VulnerabilityLines
}

// DetectLine is a struct that associates a kindDetectLine to its FileKind
type DetectLine struct {
	source          sourceDocumentCache
	detectors       map[model.FileKind]kindDetectLine
	outputLines     int
	logWithFields   *zerolog.Logger
	defaultDetector kindDetectLine
}

// NewDetectLine creates a new DetectLine's reference
func NewDetectLine(outputLines int) *DetectLine {
	return &DetectLine{
		detectors:       make(map[model.FileKind]kindDetectLine),
		logWithFields:   &zerolog.Logger{},
		outputLines:     outputLines,
		defaultDetector: defaultDetectLine{},
	}
}

// OutputLines is the number of lines around a detected line that findings show.
func (d *DetectLine) OutputLines() int {
	return d.outputLines
}

// SetupLogs will change the logger feild to be used in kindDetectLine DetectLine method
func (d *DetectLine) SetupLogs(logger *zerolog.Logger) {
	d.logWithFields = logger
}

// Add adds a new kindDetectLine to the caller and returns it
func (d *DetectLine) Add(detector kindDetectLine, kind model.FileKind) *DetectLine {
	d.detectors[kind] = detector
	return d
}

// scannedFileReporter is a kindDetectLine that reports every line it detects,
// or fails to, on the scanned file itself rather than on a file it references.
type scannedFileReporter interface {
	ReportsScannedFile() bool
}

// ReportsScannedFile reports whether a finding raised on file with a search
// key is always reported on file.FilePath, whatever its search key resolves
// to, so its file is known before its line is detected.
func (d *DetectLine) ReportsScannedFile(file *model.FileMetadata) bool {
	if d == nil {
		return false
	}
	det, ok := d.detectors[file.Kind].(scannedFileReporter)
	return ok && det.ReportsScannedFile()
}

// DetectLine will use the correct kindDetectLine according to the files kind
// if file kind is not in detectors default detect line is called
func (d *DetectLine) DetectLine(ctx context.Context, file *model.FileMetadata, searchKey string) model.VulnerabilityLines {
	if file.Kind == model.KindKUSTOMIZE && file.Kustomize != nil && file.Kustomize.Generator != nil {
		d.source.mu.Lock()
		defer d.source.mu.Unlock()
		return generatorLine(ctx, file, &d.source)
	}
	if det, ok := d.detectors[file.Kind]; ok {
		return det.DetectLine(ctx, file, searchKey, d.outputLines)
	}
	if file.Kind == model.KindKUSTOMIZE {
		return d.detectKustomizeKey(ctx, file, searchKey)
	}
	return d.defaultDetector.DetectLine(ctx, file, searchKey, d.outputLines)
}

// lineLocator is a kindDetectLine that locates a line known to be the
// vulnerable one, as it locates the line a search key detects.
type lineLocator interface {
	LocateLine(ctx context.Context, file *model.FileMetadata, line, outputLines int) model.VulnerabilityLines
}

// LocateLine returns the location of line, 1-based, in file, as DetectLine
// returns the location of the line it detects, and false when the detector of
// the kind of file locates no line it is given.
func (d *DetectLine) LocateLine(ctx context.Context, file *model.FileMetadata, line int) (model.VulnerabilityLines, bool) {
	det, ok := d.detectors[file.Kind].(lineLocator)
	if !ok {
		return model.VulnerabilityLines{}, false
	}
	return det.LocateLine(ctx, file, line, d.outputLines), true
}

// cacheReleaser is implemented by kind detectors that cache parsed ASTs or
// indexes during a scan and can release them once evaluation finishes.
type cacheReleaser interface {
	ReleaseCaches()
}

// ReleaseCaches drops per-scan parse caches held by registered kind detectors.
func (d *DetectLine) ReleaseCaches() {
	if d == nil {
		return
	}
	for _, det := range d.detectors {
		if r, ok := det.(cacheReleaser); ok {
			r.ReleaseCaches()
		}
	}
}

// ForkSourceResolver shares the registered kind handlers and immutable settings,
// but gives one decode context its own bounded written-source cache. Configure
// handlers before forking; a fork must not be copied by value.
func (d *DetectLine) ForkSourceResolver() *DetectLine {
	return &DetectLine{detectors: d.detectors, outputLines: d.outputLines, logWithFields: d.logWithFields, defaultDetector: d.defaultDetector}
}
