//go:build !linux

/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2026 Datadog, Inc.
 */

package evaluate

// AdoptDescendants does nothing: only Linux lets a process adopt its orphans.
// Elsewhere each program's process group is still killed when it ends.
func AdoptDescendants() error { return nil }

// KillDescendants does nothing; see AdoptDescendants.
func KillDescendants() error { return nil }
