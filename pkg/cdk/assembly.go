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

	"github.com/DataDog/datadog-iac-scanner/pkg/evaluate"
)

const (
	manifestFile = "manifest.json"
	// stackArtifact and nestedAssembly are the artifact types the scan reads.
	stackArtifact  = "aws:cloudformation:stack"
	nestedAssembly = "cdk:cloud-assembly"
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

// copyAssembly copies to dst what the scan reads of the assembly at src, as
// its manifest names it: the manifest, each stack's template and metadata, and
// its nested assemblies, the same way; never an asset, which is the app's own
// files or their bundles. It returns the context keys the app looked up and
// got placeholders for. A missing src manifest is fs.ErrNotExist.
func copyAssembly(src, dst string) ([]string, error) {
	return copyNested(src, dst, map[string]bool{})
}

func copyNested(src, dst string, seen map[string]bool) ([]string, error) {
	m, err := readManifest(src)
	if err != nil {
		return nil, err
	}
	resolved, err := filepath.EvalSymlinks(src)
	if err != nil || seen[resolved] {
		return nil, fmt.Errorf("%w: an assembly nests itself", errIncomplete)
	}
	seen[resolved] = true
	if err := os.MkdirAll(dst, dirPerm); err != nil {
		return nil, err
	}
	if err := copyNamed(src, dst, manifestFile); err != nil {
		return nil, err
	}
	missing := make([]string, 0, len(m.Missing))
	for _, entry := range m.Missing {
		missing = append(missing, entry.Key)
	}
	for _, a := range m.Artifacts {
		switch a.Type {
		case stackArtifact:
			if err := copyStack(src, dst, &a); err != nil {
				return nil, err
			}
		case nestedAssembly:
			dir := a.Properties.DirectoryName
			if !filepath.IsLocal(dir) {
				return nil, fmt.Errorf("%w: nested assembly %q is outside it", errIncomplete, dir)
			}
			nested, err := copyNested(filepath.Join(src, dir), filepath.Join(dst, dir), seen)
			if err != nil {
				if errors.Is(err, fs.ErrNotExist) {
					err = fmt.Errorf("%w: nested assembly %s was not written", errIncomplete, dir)
				}
				return nil, err
			}
			missing = append(missing, nested...)
		}
	}
	slices.Sort(missing)
	return slices.Compact(missing), nil
}

// copyStack copies the template of the stack artifact a and its metadata.
func copyStack(src, dst string, a *artifact) error {
	if err := copyNamed(src, dst, a.Properties.TemplateFile); err != nil {
		return err
	}
	if a.AdditionalMetadataFile == "" {
		return nil
	}
	return copyNamed(src, dst, a.AdditionalMetadataFile)
}

// copyNamed copies the file rel of the assembly at src, which its manifest names, to dst.
func copyNamed(src, dst, rel string) error {
	data, err := evaluate.ReadFileIn(src, rel)
	if err != nil {
		return fmt.Errorf("%w: %s: %w", errIncomplete, rel, err)
	}
	target := filepath.Join(dst, rel)
	if err := os.MkdirAll(filepath.Dir(target), dirPerm); err != nil {
		return err
	}
	return os.WriteFile(target, data, filePerm)
}

// Templates lists the CloudFormation templates of the cloud assemblies under
// dir, as their manifests name them, by real path: the JSON files a scan reads
// as CloudFormation. A JSON file no manifest names is not one, whatever it holds.
func Templates(dir string) map[string]bool {
	templates := map[string]bool{}
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.Name() != manifestFile || !d.Type().IsRegular() {
			return nil //nolint:nilerr // an unreadable directory names no template
		}
		assembly := filepath.Dir(p)
		m, err := readManifest(assembly)
		if err != nil {
			return nil //nolint:nilerr // not an assembly manifest
		}
		for _, a := range m.Artifacts {
			if a.Type != stackArtifact {
				continue
			}
			if template, err := evaluate.FileIn(assembly, a.Properties.TemplateFile); err == nil {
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
