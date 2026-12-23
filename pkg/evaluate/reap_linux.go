//go:build linux

/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2026 Datadog, Inc.
 */

package evaluate

import (
	"errors"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// reapTimeout bounds KillDescendants against programs that keep forking: a
// killed process can take a while to end, one that keeps starting others never
// lets the count reach zero.
const reapTimeout = 30 * time.Second

// reapPause is the wait between two rounds, for killed processes to end.
const reapPause = 10 * time.Millisecond

// AdoptDescendants makes this process the parent of every process its
// children leave behind, even one that left their process group, so that
// KillDescendants finds them.
func AdoptDescendants() error {
	return unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0)
}

// KillDescendants kills every child of this process and reaps it, until none
// is left. Call it only while no program it runs is meant to be running.
func KillDescendants() error {
	self := os.Getpid()
	deadline := time.Now().Add(reapTimeout)
	for {
		children := childrenOf(self)
		if len(children) == 0 {
			return nil
		}
		for _, pid := range children {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
		for {
			pid, err := syscall.Wait4(-1, nil, syscall.WNOHANG, nil)
			if pid <= 0 || err != nil {
				break
			}
		}
		if time.Now().After(deadline) {
			return errors.New("programs kept starting processes after they ended")
		}
		time.Sleep(reapPause)
	}
}

// childrenOf lists the processes whose parent is pid.
func childrenOf(pid int) []int {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	var children []int
	for _, e := range entries {
		child, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		stat, err := os.ReadFile("/proc/" + e.Name() + "/stat")
		if err != nil {
			continue
		}
		// The command name, in parentheses, may hold spaces: state and parent follow its last ')'.
		s := string(stat)
		fields := strings.Fields(s[strings.LastIndexByte(s, ')')+1:])
		if len(fields) > 1 && fields[1] == strconv.Itoa(pid) {
			children = append(children, child)
		}
	}
	return children
}
