/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package terraform

import (
	"context"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/DataDog/datadog-iac-scanner/pkg/ctyutil"
	"github.com/DataDog/datadog-iac-scanner/pkg/logger"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	tfaddress "github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/address"
	tfmodules "github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/modules"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/registry"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/utils"
	"github.com/DataDog/datadog-iac-scanner/pkg/tfpath"
	masterUtils "github.com/DataDog/datadog-iac-scanner/pkg/utils"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	hcljson "github.com/hashicorp/hcl/v2/json"
	"github.com/pkg/errors"
	ctyjson "github.com/zclconf/go-cty/cty/json"
)

const (
	// RetriesDefaultValue is default number of times a parser will retry to execute
	RetriesDefaultValue = 50
)

// Converter returns content json, error line, error
type Converter func(
	ctx context.Context,
	file *hcl.File,
	inputVariables VariableMap,
	opts Options,
) (model.Document, error)

// Parser parses individual Terraform/OpenTofu HCL and JSON configuration files
// into structural documents, line metadata, and ignore comments. Directory-wide
// variable, local, data-source, override, and module evaluation is performed
// once by tfeval.
type Parser struct {
	convertFunc  Converter
	numOfRetries int
	sciInfo      model.SCIInfo

	// fsys is the filesystem used for link-placeholder and certificate reads.
	// Defaults to the real disk; the HTTP server injects an in-memory FS.
	fsys vfs.FS

	// terragrunt makes the parser accept terragrunt.hcl units.
	terragrunt bool
	// registry receives the addresses of the blocks the parser reads, for plan findings to be
	// mapped to them. Nil when plan findings are not mapped.
	registry *registry.AddressRegistry
}

// NewDefault initializes a parser with Parser default values
func NewDefault() *Parser {
	return &Parser{
		numOfRetries: RetriesDefaultValue,
		convertFunc:  Convert,
		fsys:         vfs.DiskFS{},
	}
}

// nolint:gocritic
func NewDefaultWithParams(fsys vfs.FS, sciInfo model.SCIInfo) *Parser {
	parser := NewDefault()
	if fsys != nil {
		parser.fsys = fsys
	}
	parser.sciInfo = sciInfo
	return parser
}

// SetAddressRegistry makes the parser register the addresses of the blocks it reads in reg, for
// plan findings to be mapped to them. A nil reg registers nothing.
func (p *Parser) SetAddressRegistry(reg *registry.AddressRegistry) {
	p.registry = reg
}

// Resolve resolves in-memory link-placeholder content before parsing.
func (p *Parser) Resolve(ctx context.Context,
	fileContent []byte,
	filename string, _ int) (resolved []byte, vars VariableMap, err error) {
	// handle panic during resolve process
	defer func() {
		if r := recover(); r != nil {
			errMessage := "Recovered from panic during resolve of file " + filename
			masterUtils.HandlePanic(ctx, r, errMessage)
		}
	}()
	fileContent, err = tfmodules.ResolveConfigContent(ctx, p.fsys, filename, "", fileContent)
	if err != nil {
		return nil, nil, err
	}
	return fileContent, nil, nil
}

// EnrichResourceCertificate replaces a resource's PEM filename with its metadata.
// written is the optional JSON expression from path. It can name the PEM file
// even if the effective value contains the PEM contents or could not be resolved.
func EnrichResourceCertificate(ctx context.Context, fsys vfs.FS, elements model.Document, path, written string) {
	var value string
	switch body := elements["certificate_body"].(type) {
	case string:
		value = body
	case ctyjson.SimpleJSONValue:
		value, _ = ctyutil.ConcreteString(body.Value)
	default:
		return
	}
	filename := utils.CheckCertificate(value)
	if filename == "" && (strings.Contains(value, "-----BEGIN CERTIFICATE-----") || strings.Contains(value, "${")) {
		filename = utils.CheckCertificate(written)
	}
	if filename != "" {
		if info := utils.AddCertificateInfo(ctx, fsys, path, filename); info != nil {
			elements["certificate_body"] = info
		}
	}
}

func (p *Parser) processResourcesElements(ctx context.Context, resourcesElements model.Document, path string) error {
	for _, v2 := range resourcesElements {
		switch t := v2.(type) {
		case []interface{}:
			return errors.New("failed to process resources")
		case interface{}:
			if elements, ok := t.(model.Document); ok {
				EnrichResourceCertificate(ctx, p.fsys, elements, path, "")
			}
		}
	}
	return nil
}

func (p *Parser) processResources(ctx context.Context, doc model.Document, path string) error {
	var resourcesElements model.Document

	defer func() {
		if r := recover(); r != nil {
			errMessage := "Recovered from panic during process of resources in file " + path
			masterUtils.HandlePanic(ctx, r, errMessage)
		}
	}()

	for _, resources := range doc {
		switch t := resources.(type) {
		case []interface{}: // support the case of nameless resources - where we get a list of resources
			for _, value := range t {
				resourcesElements = value.(model.Document)
				err := p.processResourcesElements(ctx, resourcesElements, path)
				if err != nil {
					return err
				}
			}

		case interface{}:
			resourcesElements = t.(model.Document)
			err := p.processResourcesElements(ctx, resourcesElements, path)
			if err != nil {
				return err
			}
		}
	}
	return nil
}

func (p *Parser) addExtraInfo(ctx context.Context, json []model.Document, path string) ([]model.Document, error) {
	// handle panic during resource processing
	defer func() {
		if r := recover(); r != nil {
			errMessage := "Recovered from panic during resource processing for file " + path
			masterUtils.HandlePanic(ctx, r, errMessage)
		}
	}()
	for _, documents := range json { // iterate over documents
		if resources, ok := documents["resource"].(model.Document); ok {
			err := p.processResources(ctx, resources, path)
			if err != nil {
				return []model.Document{}, err
			}
		}
	}

	return json, nil
}

// extractAndRegisterAddresses extracts Terraform resource and module addresses from the parsed HCL file
// and registers them in the address registry for later tfplan mapping
func extractAndRegisterAddresses(ctx context.Context, file *hcl.File, filePath string, reg *registry.AddressRegistry) {
	// If no registry provided, silently skip address registration
	// This allows NewDefault() to be used for non-scan scenarios (e.g., unit tests)
	if reg == nil {
		return
	}

	contextLogger := logger.FromContext(ctx)

	// Get the body as hclsyntax.Body
	body, ok := file.Body.(*hclsyntax.Body)
	if !ok {
		contextLogger.Debug().Str("file", filePath).Msg("Could not cast HCL body to hclsyntax.Body")
		return
	}

	resourceCount := 0
	moduleCount := 0

	// Iterate through all blocks in the file
	for _, block := range body.Blocks {
		addressBlock, ok := addressBlockOf(block.Type, block.Labels)
		if !ok {
			continue
		}
		switch block.Type {
		case tfaddress.KindResource:
			resourceCount++
		case tfaddress.KindModule:
			moduleCount++
		}
		address := tfaddress.Addr(addressBlock)
		defRange := block.DefRange()
		location := registry.Location{
			FilePath: filePath,
			Line:     defRange.Start.Line,
			Column:   defRange.Start.Column,
		}
		// Literals tell roots apart: resource and data arguments copies of one root, module call
		// sources, versions and arguments, and variable defaults.
		location.Literals = registry.BlockLiterals(block.Body)
		reg.Register(address, location)
		contextLogger.Debug().
			Str("address", address).
			Str("file", filePath).
			Int("line", location.Line).
			Msg("HCL: Registered block address")
	}

	contextLogger.Debug().
		Str("file", filePath).
		Int("resources", resourceCount).
		Int("modules", moduleCount).
		Msg("HCL: Completed address registration for file")
}

// addressBlockOf returns the address block of a top-level configuration block the plan mapping
// registers: resource "type" "name", data "type" "name" (data.<type>.<name> in plans), module
// "name", and variable "name" (var.<name>, so a module_default finding maps to its default).
func addressBlockOf(typ string, labels []string) (tfaddress.Block, bool) {
	switch {
	case (typ == tfaddress.KindResource || typ == tfaddress.KindData) && len(labels) >= 2:
		return tfaddress.Block{Kind: typ, Type: labels[0], Name: labels[1]}, true
	case (typ == tfaddress.KindModule || typ == tfaddress.KindVariable) && len(labels) >= 1:
		return tfaddress.Block{Kind: typ, Name: labels[0]}, true
	default:
		return tfaddress.Block{}, false
	}
}

// jsonAddressSchema selects the blocks of a Terraform JSON configuration addressBlockOf registers.
var jsonAddressSchema = &hcl.BodySchema{Blocks: []hcl.BlockHeaderSchema{
	{Type: tfaddress.KindResource, LabelNames: []string{"type", "name"}},
	{Type: tfaddress.KindData, LabelNames: []string{"type", "name"}},
	{Type: tfaddress.KindModule, LabelNames: []string{"name"}},
	{Type: tfaddress.KindVariable, LabelNames: []string{"name"}},
}}

// registerJSONAddresses is extractAndRegisterAddresses for a Terraform JSON configuration
// (.tf.json, .tofu.json), read with the HCL JSON parser: each block is located at its name's key.
func registerJSONAddresses(ctx context.Context, src []byte, filePath string, reg *registry.AddressRegistry) {
	if reg == nil {
		return
	}
	file, diags := hcljson.Parse(src, filePath)
	if diags.HasErrors() || file == nil {
		return
	}
	content, _, _ := file.Body.PartialContent(jsonAddressSchema)
	if content == nil {
		return
	}
	contextLogger := logger.FromContext(ctx)
	for _, block := range content.Blocks {
		addressBlock, ok := addressBlockOf(block.Type, block.Labels)
		if !ok {
			continue
		}
		attributes, _ := block.Body.JustAttributes()
		location := registry.Location{
			FilePath: filePath,
			Line:     block.DefRange.Start.Line,
			Column:   block.DefRange.Start.Column,
			Literals: registry.AttributeLiterals(attributes),
		}
		address := tfaddress.Addr(addressBlock)
		reg.Register(address, location)
		contextLogger.Debug().Str("address", address).Str("file", filePath).Int("line", location.Line).
			Msg("HCL: Registered JSON block address")
	}
}

var ddIgnoreCommentRe = regexp.MustCompile("(?i)dd-iac-scan")

func skipLegacyDoc(ctx context.Context) bool {
	return model.IsSkipLegacyDocument(ctx) && !model.IsLineInfoOnly(ctx)
}

// skipsBeforeParse reports whether a file of resolved needs no parse at all:
// no document is read, no address is registered, and no scanner comment
// needs the lines it ignores.
func (p *Parser) skipsBeforeParse(ctx context.Context, resolved []byte) bool {
	return skipLegacyDoc(ctx) && p.registry == nil && !ddIgnoreCommentRe.Match(resolved)
}

// parseJSONFile is Parse of resolved, the content of the .tf.json file at path.
func (p *Parser) parseJSONFile(ctx context.Context, resolved []byte, path string, inputVariables VariableMap,
	resolvedFiles map[string]model.ResolvedFile,
) (out []byte, documents []model.Document, ignoreLines []int, files map[string]model.ResolvedFile, err error) {
	registerJSONAddresses(ctx, resolved, path, p.registry)
	if skipLegacyDoc(ctx) {
		return resolved, []model.Document{{}}, nil, resolvedFiles, nil
	}
	fc, parseErr := parseJSONConfig(resolved, path, inputVariables)
	json, extraErr := p.addExtraInfo(ctx, []model.Document{fc}, path)
	if extraErr != nil {
		return []byte{}, json, []int{}, map[string]model.ResolvedFile{}, errors.Wrap(extraErr, "failed terraform parse")
	}
	return resolved, json, nil, resolvedFiles, errors.Wrap(parseErr, "failed terraform parse")
}

// Parse execute parser for the content in a file
func (p *Parser) Parse(ctx context.Context, fileContent []byte, path string,
	maxResolverDepth int) (
	resolved []byte,
	documents []model.Document,
	ignoreLines []int,
	resolvedFiles map[string]model.ResolvedFile,
	err error) {
	if out, handled, unitErr := p.ParseUnit(ctx, fileContent, path); handled {
		return out.Resolved, out.Documents, out.IgnoreLines, nil, unitErr
	}
	contextLogger := logger.FromContext(ctx)
	resolved, inputVariables, err := p.Resolve(ctx, fileContent, path, maxResolverDepth)
	if errors.Is(err, tfmodules.ErrSkippedLinkPlaceholder) {
		return nil, nil, nil, nil, nil
	}
	if err != nil {
		return nil, nil, nil, nil, err
	}

	if tfpath.IsJSONConfig(path) {
		return p.parseJSONFile(ctx, resolved, path, inputVariables, resolvedFiles)
	}

	if p.skipsBeforeParse(ctx, resolved) {
		return resolved, []model.Document{{}}, nil, resolvedFiles, nil
	}

	file, diagnostics := hclsyntax.ParseConfig(resolved, path, hcl.InitialPos)
	defer func() {
		if r := recover(); r != nil {
			errMessage := "Recovered from panic during parsing of file " + path
			masterUtils.HandlePanic(ctx, r, errMessage)
			err = fmt.Errorf("%s: %v", errMessage, r)
		}
	}()
	if diagnostics != nil && diagnostics.HasErrors() && len(diagnostics.Errs()) > 0 {
		err := diagnostics.Errs()[0]
		return nil, nil, nil, nil, err
	}

	// Extract and register Terraform addresses for tfplan mapping
	extractAndRegisterAddresses(ctx, file, path, p.registry)

	lineInfoOnly := model.IsLineInfoOnly(ctx)
	var linesToIgnore []int
	if !lineInfoOnly {
		ignore, err := ParseComments(resolved, path)
		if err != nil {
			contextLogger.Err(err).Msg("failed to parse comments")
		}
		linesToIgnore = GetIgnoreLines(ignore, file.Body.(*hclsyntax.Body))
	}

	if skipLegacyDoc(ctx) {
		return resolved, []model.Document{{}}, linesToIgnore, resolvedFiles, nil
	}

	fc, parseErr := p.convertFunc(ctx, file, inputVariables, Options{
		BaseDir:      filepath.Dir(path),
		FS:           p.fsys,
		SkipLineInfo: model.IsLazyLineInfo(ctx),
	})
	docs := []model.Document{fc}
	if !lineInfoOnly {
		docs, err = p.addExtraInfo(ctx, docs, path)
		if err != nil {
			return []byte{}, docs, []int{}, map[string]model.ResolvedFile{}, errors.Wrap(err, "failed terraform parse")
		}
	}

	return resolved, docs, linesToIgnore, resolvedFiles, errors.Wrap(parseErr, "failed terraform parse")
}

// SupportedExtensions returns Terraform/OpenTofu extensions.
func (p *Parser) SupportedExtensions() []string {
	exts := []string{tfpath.ExtTF, tfpath.ExtTofu, tfpath.ExtTFJSON, tfpath.ExtTofuJSON, tfpath.ExtTFVars}
	if p.terragrunt {
		exts = append(exts, tfpath.TerragruntUnit)
	}
	return exts
}

// SupportedTypes returns types supported by this parser, which are terraform
func (p *Parser) SupportedTypes() map[string]bool {
	return map[string]bool{"terraform": true}
}

// GetKind returns Terraform kind parser
func (p *Parser) GetKind() model.FileKind {
	return model.KindTerraform
}

// GetCommentToken return the comment token of Terraform - #
func (p *Parser) GetCommentToken() string {
	return "#"
}

// StringifyContent converts original content into string formatted version
func (p *Parser) StringifyContent(content []byte) (string, error) {
	return string(content), nil
}
