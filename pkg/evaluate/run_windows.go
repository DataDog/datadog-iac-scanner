//go:build windows

/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2026 Datadog, Inc.
 */

package evaluate

import "os/exec"

// isolate keeps the default: canceling c kills the program itself.
func isolate(*exec.Cmd) {}

// killGroup does nothing: the program itself has exited.
func killGroup(*exec.Cmd) {}
