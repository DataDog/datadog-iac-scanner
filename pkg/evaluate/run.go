/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2026 Datadog, Inc.
 */
package evaluate

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"syscall"
	"time"
)

// detailBytes is how much of the end of a failed program's error output is kept.
const detailBytes = 1024

// waitDelay is how long a killed program's output pipes may stay open.
const waitDelay = 5 * time.Second

// Command is a program to run.
type Command struct {
	Name string
	Args []string
	Dir  string
	// Env is the whole environment: nothing is inherited.
	Env     []string
	Timeout time.Duration
	// NoNetwork runs the program without any network (Linux only). A program
	// that cannot be isolated is not run: Run returns ErrNetworkIsolation.
	NoNetwork bool
}

// ErrNetworkIsolation reports a program that was not run because it could not be cut off the network.
var ErrNetworkIsolation = errors.New("the program cannot be run without network")

// Result is how a program ended.
type Result struct {
	ExitCode int
	TimedOut bool
	// Stderr is the end of the error output.
	Stderr string
}

// Run runs cmd in its own process group and kills the whole group when the
// timeout or ctx ends, and when the program exits, so no child it started
// outlives it. Standard output is discarded. err reports only a program that
// could not be started.
func Run(ctx context.Context, cmd *Command) (Result, error) {
	if cmd.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, cmd.Timeout)
		defer cancel()
	}
	c := exec.CommandContext(ctx, cmd.Name, cmd.Args...) //nolint:gosec // running the project's program is the point
	c.Dir = cmd.Dir
	c.Env = cmd.Env
	if c.Env == nil {
		c.Env = []string{}
	}
	// A pipe of our own, so that waiting for the program does not wait for
	// children that keep its error output open: they are killed first.
	r, w, err := os.Pipe()
	if err != nil {
		return Result{}, err
	}
	defer func() { _ = r.Close() }()
	c.Stderr = w
	c.Stdout = nil
	c.WaitDelay = waitDelay
	isolate(c)
	if cmd.NoNetwork {
		if err := withoutNetwork(c); err != nil {
			_ = w.Close()
			return Result{}, err
		}
	}
	err = c.Start()
	_ = w.Close()
	if err != nil {
		if cmd.NoNetwork && noUserNamespaces(err) {
			return Result{}, fmt.Errorf("%w: %w", ErrNetworkIsolation, err)
		}
		return Result{}, err
	}
	stderr := &tailBuffer{limit: detailBytes}
	read := make(chan struct{})
	go func() {
		_, _ = io.Copy(stderr, r)
		close(read)
	}()
	err = c.Wait()
	// The program is over: whatever it left running goes with it.
	killGroup(c)
	select {
	case <-read:
	case <-time.After(waitDelay):
		// Something outside the group still holds the output: stop reading.
		_ = r.Close()
		<-read
	}
	res := Result{Stderr: stderr.String(), TimedOut: errors.Is(ctx.Err(), context.DeadlineExceeded)}
	switch {
	case res.TimedOut:
		res.ExitCode = -1
	case c.ProcessState != nil:
		// Also when a child it left held the output open (exec.ErrWaitDelay).
		res.ExitCode = c.ProcessState.ExitCode()
	case err != nil:
		return res, err
	}
	return res, nil
}

// tailBuffer keeps the last limit bytes written to it.
type tailBuffer struct {
	limit int
	buf   []byte
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.buf = append(t.buf, p...)
	if over := len(t.buf) - t.limit; over > 0 {
		t.buf = t.buf[over:]
	}
	return len(p), nil
}

func (t *tailBuffer) String() string { return string(bytes.TrimSpace(t.buf)) }

// noUserNamespaces reports a start that failed because the host allows no user
// namespace: refused (EPERM), none left to create (ENOSPC) or none at all (EINVAL).
func noUserNamespaces(err error) bool {
	return errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EINVAL)
}

// BaseEnv is the environment a program starts from: the PATH of this process,
// a locale, and HOME and TMPDIR in fresh directories under scratch, so that no
// credential or setting of the calling user reaches the program. No runtime
// version manager is configured: one reads the project's files to pick, fetch
// or hook its tools, which would run the repository's choices while the
// network is on. The runtimes must be on PATH themselves.
func BaseEnv(scratch string) ([]string, error) {
	home, err := os.MkdirTemp(scratch, "home-")
	if err != nil {
		return nil, err
	}
	tmp, err := os.MkdirTemp(scratch, "tmp-")
	if err != nil {
		return nil, err
	}
	env := []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + home,
		"TMPDIR=" + tmp,
		"TMP=" + tmp,
		"TEMP=" + tmp,
		"LANG=C.UTF-8",
		"CI=true",
	}
	return env, nil
}
