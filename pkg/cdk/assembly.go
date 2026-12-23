/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2026 Datadog, Inc.
 */
package cdk

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/DataDog/datadog-iac-scanner/pkg/evaluate"
)

const (
	manifestFile = "manifest.json"
	// stackArtifact and nestedAssembly are the artifact types the scan reads.
	stackArtifact  = "aws:cloudformation:stack"
	nestedAssembly = "cdk:cloud-assembly"
	assetManifest  = "cdk:asset-manifest"
	// filePackaging and nestedTemplateSuffix mark the file assets that are
	// nested stack templates.
	filePackaging        = "file"
	nestedTemplateSuffix = ".nested.template.json"
	// EvaluationFile, at the top of an assembly iac-eval wrote, says where the
	// repository was when the app ran, so stack traces map to its files.
	EvaluationFile = "evaluation.json"
	dirPerm        = 0o700
	filePerm       = 0o600
)

type manifest struct {
	Artifacts map[string]artifact `json:"artifacts"`
	Missing   []struct {
		Key string `json:"key"`
	} `json:"missing"`
}

type artifact struct {
	Type       string `json:"type"`
	Properties struct {
		// TemplateFile is the template of a stack artifact.
		TemplateFile string `json:"templateFile"`
		// DirectoryName is the directory of a nested assembly artifact.
		DirectoryName string `json:"directoryName"`
		// File is the file of an asset manifest artifact.
		File string `json:"file"`
	} `json:"properties"`
	Metadata               map[string][]metadataEntry `json:"metadata"`
	AdditionalMetadataFile string                     `json:"additionalMetadataFile"`
}

type metadataEntry struct {
	Type  string          `json:"type"`
	Data  json.RawMessage `json:"data"`
	Trace []string        `json:"trace"`
}

// errIncomplete reports an assembly whose manifest names a file the app did
// not write: its stacks would be scanned only in part.
var errIncomplete = errors.New("the assembly is incomplete")

// readManifest reads the manifest of the assembly at dir. A missing manifest is fs.ErrNotExist.
func readManifest(dir string) (manifest, error) {
	var m manifest
	data, err := evaluate.ReadFileIn(dir, manifestFile)
	if err == nil {
		err = json.Unmarshal(data, &m)
	}
	return m, err
}

// copyAssembly copies to dst what the scan reads of the assembly at src, a
// real path, as its manifest names it: the manifest, each stack's templates
// (nested stacks' included) and metadata, and its nested assemblies, the same
// way; never an asset of the app's own files or their bundles. It returns the
// context keys the app looked up and got placeholders for. A missing src
// manifest is fs.ErrNotExist.
func copyAssembly(src, dst string) ([]string, error) {
	return copyNested(src, dst, map[string]bool{})
}

func copyNested(src, dst string, seen map[string]bool) ([]string, error) {
	if seen[src] {
		return nil, fmt.Errorf("%w: an assembly nests itself", errIncomplete)
	}
	seen[src] = true
	m, err := readManifest(src)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dst, dirPerm); err != nil {
		return nil, err
	}
	files, err := m.files(src)
	if err != nil {
		return nil, err
	}
	for _, rel := range append([]string{manifestFile}, files...) {
		if err := copyNamed(src, dst, rel); err != nil {
			return nil, err
		}
	}
	missing := make([]string, 0, len(m.Missing))
	for _, entry := range m.Missing {
		missing = append(missing, entry.Key)
	}
	for _, a := range m.Artifacts {
		if a.Type != nestedAssembly {
			continue
		}
		dir := a.Properties.DirectoryName
		// Confined to its parent once resolved, so a link cannot make another directory an assembly of the app.
		nestedSrc, err := evaluate.DirIn(src, dir)
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("%w: nested assembly %s was not written", errIncomplete, dir)
		}
		if err != nil {
			return nil, fmt.Errorf("%w: nested assembly %q: %w", errIncomplete, dir, err)
		}
		nested, err := copyNested(nestedSrc, filepath.Join(dst, dir), seen)
		if err != nil {
			return nil, err
		}
		missing = append(missing, nested...)
	}
	slices.Sort(missing)
	return slices.Compact(missing), nil
}

// files lists the files of the assembly at dir its stacks need: their
// templates and metadata files, and their asset manifests.
func (m *manifest) files(dir string) ([]string, error) {
	templates, err := m.templates(dir)
	if err != nil {
		return nil, err
	}
	files := templates
	for _, a := range m.Artifacts {
		switch {
		case a.Type == stackArtifact && a.AdditionalMetadataFile != "":
			files = append(files, a.AdditionalMetadataFile)
		case a.Type == assetManifest:
			files = append(files, a.Properties.File)
		}
	}
	slices.Sort(files)
	return slices.Compact(files), nil
}

// templates lists the CloudFormation templates of the assembly at dir: each
// stack's, and each nested stack's, which CDK writes as a file asset of its
// parent's asset manifest.
func (m *manifest) templates(dir string) ([]string, error) {
	var templates []string
	for _, a := range m.Artifacts {
		switch a.Type {
		case stackArtifact:
			templates = append(templates, a.Properties.TemplateFile)
		case assetManifest:
			data, err := evaluate.ReadFileIn(dir, a.Properties.File)
			if err != nil {
				return nil, fmt.Errorf("%w: %s: %w", errIncomplete, a.Properties.File, err)
			}
			var assets struct {
				Files map[string]struct {
					Source struct {
						Path      string `json:"path"`
						Packaging string `json:"packaging"`
					} `json:"source"`
				} `json:"files"`
			}
			if err := json.Unmarshal(data, &assets); err != nil {
				return nil, fmt.Errorf("%w: %s: %w", errIncomplete, a.Properties.File, err)
			}
			for _, f := range assets.Files {
				if f.Source.Packaging == filePackaging && strings.HasSuffix(f.Source.Path, nestedTemplateSuffix) {
					templates = append(templates, f.Source.Path)
				}
			}
		}
	}
	slices.Sort(templates)
	return slices.Compact(templates), nil
}

// copyNamed copies the file rel of the assembly at src, which its manifest names, to dst.
func copyNamed(src, dst, rel string) error {
	source, err := evaluate.FileIn(src, rel)
	if err != nil {
		return fmt.Errorf("%w: %s: %w", errIncomplete, rel, err)
	}
	target := filepath.Join(dst, rel)
	if err := os.MkdirAll(filepath.Dir(target), dirPerm); err != nil {
		return err
	}
	_, err = evaluate.CopyFile(source, target, filePerm)
	return err
}

// Templates lists the CloudFormation templates of the cloud assemblies under
// dir, as their manifests name them, by real path: the JSON files a scan reads
// as CloudFormation. A JSON file no manifest names is not one, whatever it holds.
func Templates(dir string) map[string]bool {
	templates := map[string]bool{}
	// The directory itself may be a link: WalkDir does not follow it.
	dir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return templates
	}
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.Name() != manifestFile || !d.Type().IsRegular() {
			return nil //nolint:nilerr // an unreadable directory names no template
		}
		assembly := filepath.Dir(p)
		m, err := readManifest(assembly)
		if err != nil {
			return nil //nolint:nilerr // not an assembly manifest
		}
		names, err := m.templates(assembly)
		if err != nil {
			return nil //nolint:nilerr // an incomplete assembly names no template
		}
		for _, name := range names {
			if template, err := evaluate.FileIn(assembly, name); err == nil {
				templates[template] = true
			}
		}
		return nil
	})
	return templates
}

type evaluation struct {
	Roots []string `json:"roots"`
	// Project is the app's directory, a slash path relative to the repository.
	Project string `json:"project,omitempty"`
	// Traces are the creation stacks of constructs the app made in a language
	// whose frames CDK does not record, by construct path.
	Traces map[string][]string `json:"traces,omitempty"`
}

// writeEvaluation records in the assembly at dir that the app of project ran
// in root, and the construct traces it wrote.
func writeEvaluation(dir, root, project string, traces map[string][]string) error {
	roots := []string{root}
	if resolved, err := filepath.EvalSymlinks(root); err == nil && resolved != root {
		roots = append(roots, resolved)
	}
	data, err := json.Marshal(evaluation{Roots: roots, Project: project, Traces: traces})
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, EvaluationFile), data, filePerm)
}

// readEvaluation reads the EvaluationFile of the assembly holding dir; the
// zero evaluation when there is none: an assembly synthesized elsewhere maps
// only frames under the scanned repository.
func readEvaluation(dir string) evaluation {
	for {
		data, err := evaluate.ReadFileIn(dir, EvaluationFile)
		if err == nil {
			var e evaluation
			if json.Unmarshal(data, &e) != nil {
				return evaluation{}
			}
			if !filepath.IsLocal(filepath.FromSlash(e.Project)) {
				e.Project = ""
			}
			return e
		}
		parent := filepath.Dir(dir)
		if !errors.Is(err, fs.ErrNotExist) || parent == dir || !isAssembly(parent) {
			return evaluation{} // dir is the top assembly
		}
		dir = parent
	}
}

// isAssembly reports whether dir holds an assembly manifest.
func isAssembly(dir string) bool {
	_, err := evaluate.FileIn(dir, manifestFile)
	return err == nil
}
