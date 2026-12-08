/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package dockercompose

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"path/filepath"

	"github.com/DataDog/datadog-iac-scanner/pkg/logger"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	yamlParser "github.com/DataDog/datadog-iac-scanner/pkg/parser/yaml"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/yaml/dockercompose/names"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
	"gopkg.in/yaml.v3"
)

// envFileName is the default Compose environment file, read from the
// compose file's directory.
const envFileName = ".env"

// Parser is the DockerCompose-flavored YAML parser: shared YAML handling plus
// Compose-spec interpolation resolved from the sibling .env file (never the
// host environment). Unresolvable references stay in place so rules see the
// original expression instead of a fabricated empty value.
type Parser struct {
	fsys vfs.FS
}

// NewDefaultWithFS returns a Parser reading sibling files (like .env) through
// fsys. A nil fsys falls back to the real disk.
func NewDefaultWithFS(fsys vfs.FS) *Parser {
	if fsys == nil {
		fsys = vfs.DiskFS{}
	}
	return &Parser{fsys: fsys}
}

// Parse parses a Compose YAML file and returns it as Documents, with
// interpolation applied before line tracking so every rewritten value keeps
// the line it was declared on.
func (p *Parser) Parse(ctx context.Context, fileContent []byte, filePath string,
	maxResolverDepth int) (
	resolved []byte,
	documents []model.Document,
	ignoreLines []int,
	resolvedFiles map[string]model.ResolvedFile,
	err error) {
	// Cheap byte scans decide whether the semantic path (sibling reads) pays
	// off; deliberately loose: a false positive only costs the extra work.
	needsEnv := bytes.IndexByte(fileContent, '$') >= 0 || bytes.Contains(fileContent, []byte("env_file"))
	needsSiblings := needsEnv || bytes.Contains(fileContent, []byte("extends")) ||
		names.IsDefaultBaseFileName(filePath)
	if !needsSiblings {
		resolved, documents, ignoreLines, resolvedFiles, err = yamlParser.Parse(
			ctx, p.fsys, fileContent, filePath, maxResolverDepth)
		if err != nil {
			return nil, nil, nil, nil, err
		}
		documents = yamlParser.AddExtraInfo(ctx, p.fsys, documents, filePath)
		return resolved, yamlParser.ConvertKeysToString(documents), ignoreLines, resolvedFiles, nil
	}

	dir := filepath.Dir(filePath)
	t := &transformer{
		fsys: p.fsys,
		dir:  dir,
		confine: func(target string) error {
			return vfs.ConfineRead(ctx, p.fsys, dir, target)
		},
		self:   filePath,
		logger: logger.FromContext(ctx),
	}
	if needsEnv {
		t.env = p.loadEnv(ctx, filePath)
	}
	if names.IsDefaultBaseFileName(filePath) {
		t.overrideContent, t.overrideName = p.loadOverride(ctx, filePath)
	}

	transform := func(node *yaml.Node) {
		t.transform(node)
	}

	documents, ignoreLines, err = yamlParser.ParseWithNodeTransformNoResolve(
		ctx, fileContent, filePath, transform)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	documents = yamlParser.AddExtraInfo(ctx, p.fsys, documents, filePath)
	return fileContent, yamlParser.ConvertKeysToString(documents), ignoreLines, resolvedFiles, nil
}

// loadEnv reads the .env file next to the compose file, returning nil when it
// does not exist or cannot be read (Compose also just proceeds without it).
func (p *Parser) loadEnv(ctx context.Context, filePath string) map[string]string {
	contextLogger := logger.FromContext(ctx)
	content, err := p.readSibling(ctx, filePath, envFileName)
	if err != nil {
		contextLogger.Debug().Msgf("dockercompose: no .env loaded for %s: %s", filePath, err)
		return nil
	}
	return ParseEnvFile(content)
}

// loadOverride reads the sibling Compose override file paired with this base
// file's name (compose.yaml with compose.override.yaml, docker-compose.yaml
// with docker-compose.override.yaml), returning its content and name, or nil
// content when no paired override exists. Only the paired default name is
// auto-merged, mirroring Compose's own discovery rule.
func (p *Parser) loadOverride(ctx context.Context, filePath string) (content []byte, name string) {
	contextLogger := logger.FromContext(ctx)
	name = names.OverrideNameFor(filePath)
	if name == "" {
		return nil, ""
	}
	content, err := p.readSibling(ctx, filePath, name)
	if err == nil {
		return content, name
	}
	if !errors.Is(err, fs.ErrNotExist) {
		contextLogger.Debug().Msgf("dockercompose: could not read override %s: %s", name, err)
	}
	return nil, ""
}

// readSibling reads the file name next to filePath, refusing a symlink that
// leads outside the compose file's read root.
func (p *Parser) readSibling(ctx context.Context, filePath, name string) ([]byte, error) {
	dir := filepath.Dir(filePath)
	target := filepath.Join(dir, name)
	if err := vfs.ConfineRead(ctx, p.fsys, dir, target); err != nil {
		return nil, err
	}
	return p.fsys.ReadFile(target)
}

// SupportedExtensions returns extensions supported by this parser, which are yaml and yml extension
func (p *Parser) SupportedExtensions() []string {
	return yamlParser.SupportedExtensions()
}

// SupportedTypes returns types supported by this parser, which is dockercompose
func (p *Parser) SupportedTypes() map[string]bool {
	return map[string]bool{
		"dockercompose": true,
	}
}

// GetKind returns YAML constant kind
func (p *Parser) GetKind() model.FileKind {
	return model.KindYAML
}

// GetCommentToken return the comment token of YAML - #
func (p *Parser) GetCommentToken() string {
	return "#"
}

// StringifyContent converts original content into string formatted version
func (p *Parser) StringifyContent(content []byte) (string, error) {
	return string(content), nil
}

// DirectoryDependent reports that this parser's output can depend on files
// other than the one being parsed: Compose semantics resolve .env, override
// and extends targets from the file's directory, so two files with identical
// content in different directories can parse differently. The runner must
// not share such parses across files with identical content.
func (p *Parser) DirectoryDependent() bool {
	return true
}
