//go:build windows

package kustomize

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// TestLocalFilesSkipsEntriesOnAnotherVolume pins that a path on a network
// share never reaches the canonicalizer, which resolves it on the file system
// before checking confinement.
func TestLocalFilesSkipsEntriesOnAnotherVolume(t *testing.T) {
	var resolved []string
	canonical := func(p string) (string, bool) {
		resolved = append(resolved, p)
		return p, true
	}
	got := localFiles(`C:\repo\overlay`, []string{"//host/share/p.yaml", `\\host\share\q.yaml`, `D:\other\r.yaml`, `C:\repo\abs.yaml`, `c:\repo\lower.yaml`}, canonical)
	// Drive letters compare regardless of case.
	require.Equal(t, []string{`C:\repo\abs.yaml`, `c:\repo\lower.yaml`}, got)
	require.Equal(t, got, resolved)
}
