//go:build !windows

package kustomize

// isInvalidName reports whether err is the filesystem refusing a name. Only
// Windows refuses characters a kustomization entry may hold.
func isInvalidName(error) bool { return false }
