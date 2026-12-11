//go:build unix

package kustomize

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
	"github.com/stretchr/testify/require"
)

func TestFragmentsReadNoFIFOThePlanReadAsAFile(t *testing.T) {
	// Empty, so it has the size of the FIFO.
	dir := writeTree(t, map[string]string{"app/kustomization.yaml": "", "app/replicas.yaml": deployment})
	reads := &countReads{FS: vfs.Default()}
	r := NewRenderer(reads, dir, 5<<20)
	dirs := []string{filepath.Join(dir, "app")}
	_, err := r.Plan(context.Background(), dirs, nil)
	require.NoError(t, err)
	kust := filepath.Join(dir, "app", "kustomization.yaml")
	require.NoError(t, os.Remove(kust))
	require.NoError(t, syscall.Mkfifo(kust, 0o600))
	reads.n.Store(0)
	// Reading it would block until a writer opens it.
	require.Nil(t, result(r.Fragments(context.Background(), dirs)))
	require.Zero(t, reads.n.Load())
}
