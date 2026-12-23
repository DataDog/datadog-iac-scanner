//go:build linux

/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2026 Datadog, Inc.
 */
package evaluate

import (
	"os"
	"os/exec"
	"syscall"
)

// withoutNetwork starts c in new user and network namespaces: the program sees
// only a loopback interface that is down, whatever network the host has. It
// keeps the caller's user and group IDs. Unix sockets of the file system, such
// as a resolver's or a proxy's, stay reachable: where they exist, the offline
// gate, which takes the network from the whole sandbox, is what isolates.
func withoutNetwork(c *exec.Cmd) error {
	if c.SysProcAttr == nil {
		c.SysProcAttr = &syscall.SysProcAttr{}
	}
	c.SysProcAttr.Cloneflags |= syscall.CLONE_NEWUSER | syscall.CLONE_NEWNET
	c.SysProcAttr.UidMappings = []syscall.SysProcIDMap{{ContainerID: os.Getuid(), HostID: os.Getuid(), Size: 1}}
	c.SysProcAttr.GidMappings = []syscall.SysProcIDMap{{ContainerID: os.Getgid(), HostID: os.Getgid(), Size: 1}}
	c.SysProcAttr.GidMappingsEnableSetgroups = false
	return nil
}
