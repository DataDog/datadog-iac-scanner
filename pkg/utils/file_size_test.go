package utils

import (
	"math"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestMaxFileBytes pins the one meaning of the --max-file-size value: negative
// is unlimited, zero admits only empty files, positive counts mebibytes.
func TestMaxFileBytes(t *testing.T) {
	require.Equal(t, int64(math.MaxInt64), MaxFileBytes(-1))
	require.Equal(t, int64(math.MaxInt64), MaxFileBytes(math.MinInt))
	require.Equal(t, int64(0), MaxFileBytes(0))
	require.Equal(t, int64(5<<20), MaxFileBytes(5))
	require.Equal(t, int64(math.MaxInt64), MaxFileBytes(math.MaxInt), "a limit too large to count in bytes is unlimited")
	require.Equal(t, int64(math.MaxInt64>>20)<<20, MaxFileBytes(int(math.MaxInt64>>20)))
}
