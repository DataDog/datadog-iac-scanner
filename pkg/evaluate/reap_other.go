//go:build !linux

/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2026 Datadog, Inc.
 */

package evaluate

import (
	"fmt"
	"runtime"
)

// AdoptDescendants fails: only Linux lets a process adopt the processes its
// children leave, so that none outlives the programs that started it.
func AdoptDescendants() error {
	return fmt.Errorf("programs are run only on Linux, not %s: elsewhere what they leave running cannot be killed", runtime.GOOS)
}

// KillDescendants does nothing: no session opens outside Linux.
func KillDescendants() error { return nil }
