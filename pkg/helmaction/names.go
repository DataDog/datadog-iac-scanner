package helmaction

import (
	"regexp"
	"strings"

	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/platforms"
)

const (
	// knativePlatform is the platform of Knative manifests, which the
	// Kubernetes rules also scan.
	knativePlatform = "knative"
	// maxNameBytes bounds a name worth resolving: Scan revisits the rest of a
	// name for each unterminated opener, and a rendered Kubernetes name never
	// exceeds 253 bytes anyway.
	maxNameBytes    = 1024
	unknownTemplate = "<template>"
)

var (
	fieldRef    = regexp.MustCompile(`\$?\.[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*`)
	variableRef = regexp.MustCompile(`\$[A-Za-z_]\w*`)
	identRef    = regexp.MustCompile(`^[A-Za-z_]\w*`)
	namedRef    = regexp.MustCompile(`^(include|template)\s+"([^"]+)"`)
	stringLit   = regexp.MustCompile("\"(?:[^\"\\\\]|\\\\.)*\"|`[^`]*`")
)

// ResolveFileName is the resource name to display for a document of file. Only
// Kubernetes (and Knative) documents of an unrendered Helm chart carry template
// actions in their names; every other file keeps the name as written. Findings
// and the inventory both use it, so a resource shows one name everywhere.
func ResolveFileName(name string, file *model.FileMetadata) string {
	if file == nil || file.UnrenderedHelm == nil || !strings.Contains(name, "{{") {
		return name
	}
	if !strings.EqualFold(file.Platform, platforms.Kubernetes) && !strings.EqualFold(file.Platform, knativePlatform) {
		return name
	}
	return ResolveName(name, file.UnrenderedHelm)
}

// ResolveName replaces each template action of a resource name written in an
// unrendered chart. An action that is only a known chart or release value
// (.Release.Name, .Release.Namespace, .Chart.Name) becomes that value. Any other
// action is not evaluated: it becomes a placeholder naming what it reads, such
// as "<.Values.env>" or "<include app.fullname>", because its value is only
// known when the chart is deployed.
func ResolveName(name string, chart *model.UnrenderedChart) string {
	if !strings.Contains(name, "{{") {
		return name
	}
	if len(name) > maxNameBytes {
		return unknownTemplate
	}
	var b strings.Builder
	last := 0
	for _, a := range Scan(name) {
		if a.Start < last {
			continue
		}
		action := name[a.Start:a.End]
		trimLeft, trimRight := trimMarkers(action)
		if a.Unterminated {
			trimLeft, trimRight = false, false
		}
		literal := name[last:a.Start]
		if trimLeft {
			literal = strings.TrimRight(literal, trimChars)
		}
		value := ""
		if !a.Comment {
			value = resolveAction(actionCode(action), chart)
		}
		// The output is bounded like the input: a long chart name must not be
		// copied into every action of a name.
		if b.Len()+len(literal)+len(value) > maxNameBytes {
			return unknownTemplate
		}
		b.WriteString(literal)
		b.WriteString(value)
		last = a.End
		if trimRight {
			for last < len(name) && strings.IndexByte(trimChars, name[last]) >= 0 {
				last++
			}
		}
	}
	if b.Len()+len(name[last:]) > maxNameBytes {
		return unknownTemplate
	}
	b.WriteString(name[last:])
	return b.String()
}

// trimChars is the whitespace a trim marker removes from the text around an
// action.
const trimChars = " \t\r\n"

// minTrimmedActionLen is the shortest action that can carry a trim marker: "{{-"
// and a space, or a space and "-}}".
const minTrimmedActionLen = 6

// trimMarkers reports whether action carries a left ("{{- ") and a right
// (" -}}") trim marker. Helm removes the whitespace of the surrounding text
// there, so a name written around such an action has none of it once rendered.
func trimMarkers(action string) (left, right bool) {
	if len(action) < minTrimmedActionLen {
		return false, false
	}
	left = strings.HasPrefix(action, "{{-") && strings.IndexByte(trimChars, action[3]) >= 0
	right = strings.HasSuffix(action, "-}}") && strings.IndexByte(trimChars, action[len(action)-4]) >= 0
	return left, right
}

// actionCode strips the delimiters and trim markers of an action.
func actionCode(action string) string {
	code := strings.TrimSuffix(strings.TrimPrefix(action, "{{"), "}}")
	left, right := trimMarkers(action)
	if left {
		code = code[1:]
	}
	if right {
		code = code[:len(code)-1]
	}
	return strings.TrimSpace(code)
}

func resolveAction(code string, chart *model.UnrenderedChart) string {
	known := map[string]string{}
	if chart != nil {
		known[".Release.Name"] = chart.Release
		known[".Release.Namespace"] = chart.Namespace
		known[".Chart.Name"] = chart.Chart
	}
	field := strings.TrimPrefix(code, "$")
	if value := known[field]; value != "" {
		return value
	}
	return "<" + placeholder(code, known) + ">"
}

// placeholder names what an action reads: the named template it includes, the
// first value it reads that is not known, or else its first function.
func placeholder(code string, known map[string]string) string {
	if m := namedRef.FindStringSubmatch(code); m != nil {
		return m[1] + " " + m[2]
	}
	code = stringLit.ReplaceAllString(code, `""`)
	fields := fieldRef.FindAllString(code, -1)
	for _, f := range fields {
		if f = strings.TrimPrefix(f, "$"); known[f] == "" {
			return f
		}
	}
	if len(fields) > 0 {
		return strings.TrimPrefix(fields[0], "$")
	}
	if v := variableRef.FindString(code); v != "" {
		return v
	}
	if id := identRef.FindString(code); id != "" {
		return id
	}
	return strings.Trim(unknownTemplate, "<>")
}
