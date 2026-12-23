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
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

const (
	manifestFile = "manifest.json"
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
		TemplateFile string `json:"templateFile"`
	} `json:"properties"`
	Metadata               map[string][]metadataEntry `json:"metadata"`
	AdditionalMetadataFile string                     `json:"additionalMetadataFile"`
}

type metadataEntry struct {
	Type  string          `json:"type"`
	Data  json.RawMessage `json:"data"`
	Trace []string        `json:"trace"`
}

// kept reports whether an assembly file is copied: what the scan reads, never
// an asset, which is the app's own files (code, Dockerfiles) or their bundles.
func kept(name string) bool {
	return name == manifestFile || strings.HasSuffix(name, ".template.json") || strings.HasSuffix(name, ".metadata.json")
}

// copyAssembly copies the scanned files of the assembly in src, and of its
// nested assemblies, to dst. It returns the context keys the app looked up and
// got placeholders for. A missing src manifest is fs.ErrNotExist.
func copyAssembly(src, dst string) ([]string, error) {
	data, err := readAssemblyFile(src, manifestFile)
	if err != nil {
		return nil, err
	}
	var m manifest
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, err
	}
	err = filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		switch {
		case d.IsDir() && strings.HasPrefix(d.Name(), "asset."):
			return filepath.SkipDir
		case d.IsDir():
			return os.MkdirAll(filepath.Join(dst, rel), dirPerm)
		case d.Type().IsRegular() && kept(d.Name()):
			return copyFile(p, filepath.Join(dst, rel))
		}
		return nil // links and every other file are left out
	})
	missing := make([]string, 0, len(m.Missing))
	for _, entry := range m.Missing {
		missing = append(missing, entry.Key)
	}
	slices.Sort(missing)
	return slices.Compact(missing), err
}

func copyFile(src, dst string) error {
	in, err := os.Open(src) //nolint:gosec // a regular file of the assembly the app just wrote
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, filePerm) //nolint:gosec // under the output directory
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

// readAssemblyFile reads the file rel of the assembly at dir. Only a regular
// file that resolves into the assembly is read: not a link out of it, nor a
// pipe that would block. A missing file is fs.ErrNotExist.
func readAssemblyFile(dir, rel string) ([]byte, error) {
	if !filepath.IsLocal(rel) {
		return nil, fmt.Errorf("%s is outside the assembly", rel)
	}
	realDir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return nil, err
	}
	resolved, err := filepath.EvalSymlinks(filepath.Join(dir, rel))
	if err != nil {
		return nil, err
	}
	if r, err := filepath.Rel(realDir, resolved); err != nil || !filepath.IsLocal(r) {
		return nil, fmt.Errorf("%s is outside the assembly", rel)
	}
	if !isRegular(resolved) {
		return nil, fmt.Errorf("%s is not a regular file", rel)
	}
	return os.ReadFile(resolved) //nolint:gosec // a regular file of the assembly
}

// readRegular reads name if it is a regular file, never a device or a pipe it
// may link to.
func readRegular(name string) ([]byte, error) {
	info, err := os.Stat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", filepath.Base(name))
	}
	return os.ReadFile(name) //nolint:gosec // a regular file of the project or its assembly
}

func isRegular(name string) bool {
	info, err := os.Stat(name)
	return err == nil && info.Mode().IsRegular()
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
		data, err := readAssemblyFile(dir, EvaluationFile)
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
		if !errors.Is(err, fs.ErrNotExist) || parent == dir || !isRegular(filepath.Join(parent, manifestFile)) {
			return evaluation{} // dir is the top assembly
		}
		dir = parent
	}
}
