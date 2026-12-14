package model

import "path/filepath"

// DropShadowedRawFindings returns findings without the ones scanned as
// written that a Kustomize render also reports, at the same place and for the
// same rule.
//
// A report holds a place once. The raw scan of a file and the render of a root
// that reads it are two views of the same lines, and both can reach a finding
// there: a patch that an unrendered root also loads stays in the raw scan, so
// that its findings are not lost (see consumption in the runner), while the
// render reports the fields the patch sets on the patch's own lines. The
// render's finding wins, because it knows its root; the raw one only repeats it.
//
// A raw finding is dropped when it is suppressed, or when an unsuppressed
// render finding stands for it. It is kept when only suppressed render
// findings stand for it: a directive in the root kustomization or in the
// object's source suppresses what that render reports, and does not concern
// the as-written scan of a root that was not rendered, which keeps reporting.
//
// A place is a reported file (a finding's report location when it has one),
// line, rule and platform. findings is not modified; it is returned as is when
// nothing is dropped.
func DropShadowedRawFindings(findings []Vulnerability, pathExtractionMap map[string]ExtractedPathObject,
	repoDir string) []Vulnerability {
	type place struct {
		file, rule, platform string
		line                 int
	}
	placeOf := func(v *Vulnerability) place {
		file, line := "", v.Line
		if v.ReportLocation != nil {
			file, line = v.ReportLocation.Filename, v.ReportLocation.LineStart
		} else {
			file = resolvePath(v.FileName, pathExtractionMap, repoDir)
		}
		return place{file: filepath.ToSlash(file), line: line, rule: v.QueryID, platform: v.Platform}
	}
	// rendered holds, for each place a render reports, whether it reports it
	// unsuppressed.
	rendered := map[place]bool{}
	for i := range findings {
		if findings[i].RenderRoot == "" {
			continue
		}
		p := placeOf(&findings[i])
		rendered[p] = rendered[p] || !findings[i].IsSuppressed
	}
	if len(rendered) == 0 {
		return findings
	}
	var out []Vulnerability
	for i := range findings {
		v := &findings[i]
		if v.RenderRoot == "" {
			if active, shadowed := rendered[placeOf(v)]; shadowed && (v.IsSuppressed || active) {
				if out == nil {
					out = append(make([]Vulnerability, 0, len(findings)), findings[:i]...)
				}
				continue
			}
		}
		if out != nil {
			out = append(out, *v)
		}
	}
	if out == nil {
		return findings
	}
	return out
}
