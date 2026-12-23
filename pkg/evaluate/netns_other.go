//go:build !linux

/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2026 Datadog, Inc.
 */
package evaluate

import "os/exec"

// withoutNetwork is Linux only.
func withoutNetwork(*exec.Cmd) error { return ErrNetworkIsolation }
