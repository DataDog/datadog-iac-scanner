package utils

import "math"

const bytesPerMiB = 1 << 20

// MaxFileBytes converts the --max-file-size value, in mebibytes, to a byte
// limit that a file may not exceed. A negative value is unlimited, zero admits
// only empty files and a positive value counts mebibytes, saturating at the
// largest representable size instead of overflowing. The file analyzer and the
// Kustomize renderer both read the flag through this function.
func MaxFileBytes(mebibytes int) int64 {
	switch {
	case mebibytes < 0:
		return math.MaxInt64
	case int64(mebibytes) > math.MaxInt64>>20:
		return math.MaxInt64
	}
	return int64(mebibytes) * bytesPerMiB
}
