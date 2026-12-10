//go:build windows

package kustomize

import (
	"errors"
	"syscall"
)

// errorInvalidName is ERROR_INVALID_NAME, the error Windows returns for a path
// with a character it does not allow in a name, such as ':' in a directory.
const errorInvalidName = syscall.Errno(123)

func isInvalidName(err error) bool {
	return errors.Is(err, errorInvalidName)
}
