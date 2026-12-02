/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package model

// HelmIDLineRange is the inclusive source-line range owned by a Helm marker.
type HelmIDLineRange struct {
	Start int
	End   int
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

// ResolvedFiles keeps the information of all file/template resolved
type ResolvedFiles struct {
	File     []ResolvedHelm
	Excluded []string
	// Covered lists the Helm template files the render loaded, at the paths they
	// are reported at, including those that rendered to nothing. A raw copy of one
	// is not scanned: the render already covered it.
	Covered []string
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
	// Generator is set for generated objects: the generator kind and name in the
	// kustomization file (FileName).
	Generator *KustomizeGenerator
	// ResourceID is the logical object within RenderRoot, independent of source
	// attribution: "group/kind|namespace|name", or an explicit source fallback.
	ResourceID string
	// Objects is the render's immutable object index, shared by its documents.
	Objects *KustomizeObjects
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

// KnownPaths lists the paths a rendered file answers to in the scan's path
// filters: the file itself, where its findings are reported, and the chart
// archive it was rendered from. Every filter checks this same list.
func (r *ResolvedHelm) KnownPaths() []string {
	return knownPaths(r.FileName, r.Reported, r.Archive)
}
