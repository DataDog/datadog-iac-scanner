package kustomize

import (
	"fmt"
	"os"
	"path/filepath"

	securefs "github.com/fluxcd/pkg/kustomize/filesys"
	"sigs.k8s.io/kustomize/kyaml/filesys"
)

// workCopy is a temporary directory holding a copy of what Argo CD's or Flux's
// own code reads of the repository, at the same relative paths, so that code
// runs on disk, confined to the copy, on bytes that all came through the
// bounded reader.
type workCopy struct {
	root string
	// dir is the copy of the directory the tool builds.
	dir string
	fs  filesys.FileSystem
}

// newWorkCopy makes an empty copy for the directory dir of repo.
func newWorkCopy(repo, dir string) (*workCopy, error) {
	rel, err := filepath.Rel(repo, dir)
	if err != nil {
		return nil, err
	}
	tmp, err := os.MkdirTemp("", "deployed-kustomization-")
	if err != nil {
		return nil, err
	}
	w := &workCopy{root: tmp}
	if w.root, err = filepath.EvalSymlinks(tmp); err != nil {
		w.root = tmp
		w.close()
		return nil, err
	}
	if w.fs, err = securefs.MakeFsOnDiskSecure(w.root); err != nil {
		w.close()
		return nil, err
	}
	w.dir = filepath.Join(w.root, rel)
	if err := w.fs.MkdirAll(w.dir); err != nil {
		w.close()
		return nil, err
	}
	return w, nil
}

// write copies content to name, relative to the copy of the built directory.
func (w *workCopy) write(name string, content []byte) error {
	p := filepath.Join(w.dir, name)
	if err := w.fs.MkdirAll(filepath.Dir(p)); err != nil {
		return err
	}
	return w.fs.WriteFile(p, content)
}

// mkdir copies the directory name, relative to the copy of the built
// directory, without its content.
func (w *workCopy) mkdir(name string) error {
	return w.fs.MkdirAll(filepath.Join(w.dir, name))
}

func (w *workCopy) close() {
	if err := os.RemoveAll(w.root); err != nil {
		return
	}
}

// toolBuild runs one of the tools' build steps, turning a panic in their code,
// on input the scanned repository chose, into a failed build.
func toolBuild(build func() ([]byte, error)) (out []byte, err error) {
	defer func() {
		if r := recover(); r != nil {
			out, err = nil, fmt.Errorf("build panicked: %v", r)
		}
	}()
	return build()
}
