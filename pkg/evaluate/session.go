/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2026 Datadog, Inc.
 */

package evaluate

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// ErrProcessesSurvived reports programs whose processes could not all be
// killed: one may still write after the repository was verified.
var ErrProcessesSurvived = errors.New("programs kept starting processes after they ended")

const outputPerm = 0o700

// Session is one evaluation of the programs of a repository. It holds what
// makes running them safe for the scan that reads the result:
//   - the programs install into and run in a copy of the repository (Workspace);
//   - every process a Step starts is gone when the Step returns;
//   - the output is staged outside the repository and published, whole, only
//     once no program is left running and the repository is verified unchanged.
type Session struct {
	repo      string
	out       string
	outInfo   fs.FileInfo
	workspace *Workspace
	staging   string
}

// Open starts the evaluation of the repository at repo into out, an empty
// directory in the repository, made if missing.
func Open(repo, out string) (*Session, error) {
	// Only Linux lets this process adopt, and so kill, every process the programs leave.
	if err := AdoptDescendants(); err != nil {
		return nil, err
	}
	repo, err := realPath(repo)
	if err != nil {
		return nil, err
	}
	out, err = filepath.Abs(out)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(out, outputPerm); err != nil {
		return nil, err
	}
	if out, err = realPath(out); err != nil {
		return nil, err
	}
	s := &Session{repo: repo, out: out}
	if s.outInfo, err = os.Lstat(out); err != nil {
		return nil, err
	}
	if err := s.checkOutput(); err != nil {
		return nil, err
	}
	rel, err := filepath.Rel(repo, out)
	if err != nil || !filepath.IsLocal(rel) {
		return nil, fmt.Errorf("the output %s is not in the repository %s", out, repo)
	}
	// Next to the repository, on its disk, rather than in a temporary directory that may be in memory.
	s.workspace, err = NewWorkspace(repo, filepath.Dir(repo), filepath.ToSlash(rel))
	if err != nil {
		s.workspace, err = NewWorkspace(repo, os.TempDir(), filepath.ToSlash(rel))
	}
	if err != nil {
		return nil, err
	}
	if s.staging, err = os.MkdirTemp(filepath.Dir(s.workspace.Root), "output-"); err != nil {
		_ = s.workspace.Remove()
		return nil, err
	}
	return s, nil
}

// Root is the copy of the repository the programs run in.
func (s *Session) Root() string { return s.workspace.Root }

// OutDir makes and returns the staged output directory of project, a slash
// path relative to the repository.
func (s *Session) OutDir(project string) (string, error) {
	dir := filepath.Join(s.staging, filepath.FromSlash(project))
	if rel, err := filepath.Rel(s.staging, dir); err != nil || rel != "." && !filepath.IsLocal(rel) {
		return "", fmt.Errorf("project %s is outside the repository", project)
	}
	return dir, os.MkdirAll(dir, outputPerm)
}

// Step runs fn, which runs programs, then kills every process they left.
// ErrProcessesSurvived ends the session: nothing it staged is published.
func (s *Session) Step(fn func()) error {
	fn()
	return KillDescendants()
}

// Publish writes outcomes with the staged output and moves both into the
// output directory: all of it, or nothing. It returns ErrRepositoryModified
// if the repository, the output directory included, changed while the
// programs ran.
func (s *Session) Publish(outcomes []Outcome) error {
	if err := KillDescendants(); err != nil {
		return err
	}
	if err := s.workspace.Verify(); err != nil {
		return err
	}
	if err := s.checkOutput(); err != nil {
		return fmt.Errorf("%w: %w", ErrRepositoryModified, err)
	}
	if err := WriteOutcomes(s.staging, outcomes); err != nil {
		return err
	}
	entries, err := os.ReadDir(s.staging)
	if err != nil {
		return err
	}
	// published holds what this call created in the output, and only that:
	// another run that wrote the same names first keeps them.
	var published []string
	for _, e := range entries {
		// The outcomes last: a scan reads an output only with them.
		if e.Name() == OutcomesFile {
			continue
		}
		target := filepath.Join(s.out, e.Name())
		if err = os.Mkdir(target, outputPerm); err != nil {
			break
		}
		published = append(published, e.Name())
		if err = copyTree(filepath.Join(s.staging, e.Name()), target); err != nil {
			break
		}
	}
	if err == nil {
		// Under another name, then linked: the outcomes are there whole or not
		// at all, and never over those another run published.
		partial := filepath.Join(s.out, OutcomesFile+".partial")
		_, err = CopyFile(filepath.Join(s.staging, OutcomesFile), partial, outcomesPerm)
		if !errors.Is(err, fs.ErrExist) { // CopyFile created it
			if err == nil {
				err = os.Link(partial, filepath.Join(s.out, OutcomesFile))
			}
			_ = os.Remove(partial)
		}
	}
	if err != nil {
		// No program runs anymore and the directory is the one opened.
		for _, name := range published {
			_ = os.RemoveAll(filepath.Join(s.out, name))
		}
		return err
	}
	return nil
}

// Close removes the copy of the repository and the staged output.
func (s *Session) Close() error {
	err := s.workspace.Remove()
	if rerr := os.RemoveAll(s.staging); err == nil {
		err = rerr
	}
	return err
}

// checkOutput fails unless the output directory is still the empty directory Open opened.
func (s *Session) checkOutput() error {
	info, err := os.Lstat(s.out)
	if err != nil {
		return err
	}
	if !info.IsDir() || !os.SameFile(info, s.outInfo) {
		return fmt.Errorf("the output %s was replaced", s.out)
	}
	entries, err := os.ReadDir(s.out)
	if err != nil {
		return err
	}
	if len(entries) > 0 {
		return fmt.Errorf("the output %s is not empty", s.out)
	}
	return nil
}

// copyTree copies the directories and regular files under source to target, an empty directory.
func copyTree(source, target string) error {
	return filepath.WalkDir(source, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(source, p)
		if err != nil {
			return err
		}
		dst := filepath.Join(target, rel)
		switch {
		case rel == ".":
			return nil
		case d.IsDir():
			return os.Mkdir(dst, outputPerm)
		case d.Type().IsRegular():
			_, err := CopyFile(p, dst, outcomesPerm)
			return err
		}
		return nil
	})
}

func realPath(p string) (string, error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(abs)
}
