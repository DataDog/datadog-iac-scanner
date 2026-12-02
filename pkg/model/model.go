/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package model

import (
	"regexp"
	"sort"
	"strings"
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

// ExtractedPathObject is the struct that contains the path location of extracted source
// and a boolean to check if it is a local source
type ExtractedPathObject struct {
	Path      string
	LocalPath bool
	// DocumentSource is the canonical module address used for document IDs.
	DocumentSource string
	// DocumentPackageRoot locates sibling files in the same package.
	DocumentPackageRoot string
	documentLocation    *moduleDocumentLocation
}

// CommentsCommands list of commands on a file that will be parsed
type CommentsCommands map[string]string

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

// AnalyzedPaths is a slice of types and excluded files obtained from the Analyzer
type AnalyzedPaths struct {
	Types        []string
	Exc          []string
	ExpectedLOC  int
	FilePlatform map[string]string
	Inventory    []string
	ChartRoots   []string
	// KustomizeRoots are the slash directories holding a kustomization file,
	// when collected.
	KustomizeRoots []string
	TotalFiles     int
	ContentCache   map[string][]byte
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
