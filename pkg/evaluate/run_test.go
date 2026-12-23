/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2026 Datadog, Inc.
 */
package evaluate

import (
	"context"
	"errors"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestRunKillsTheProgramGroupOnTimeout(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("process groups are unix")
	}
	env, err := BaseEnv(t.TempDir())
	require.NoError(t, err)
	start := time.Now()
	// The background sleep holds the output pipe: only killing the group ends the run.
	res, err := Run(context.Background(), &Command{
		Name: "sh", Args: []string{"-c", "echo started >&2; sleep 30 & sleep 30"}, Env: env, Timeout: 500 * time.Millisecond,
	})
	require.NoError(t, err)
	require.True(t, res.TimedOut)
	require.Equal(t, "started", res.Stderr)
	require.Less(t, time.Since(start), 5*time.Second)
}

func TestRunKillsWhatTheProgramLeaves(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("process groups are unix")
	}
	env, err := BaseEnv(t.TempDir())
	require.NoError(t, err)
	start := time.Now()
	res, err := Run(context.Background(), &Command{Name: "sh", Args: []string{"-c", "sleep 30 & exit 0"}, Env: env, Timeout: time.Minute})
	require.NoError(t, err)
	require.False(t, res.TimedOut)
	require.Equal(t, 0, res.ExitCode)
	require.Less(t, time.Since(start), 3*time.Second)
}

func TestRunWithoutNetwork(t *testing.T) {
	env, err := BaseEnv(t.TempDir())
	require.NoError(t, err)
	// Only a loopback interface: no route anywhere.
	res, err := Run(context.Background(), &Command{
		Name: "sh", Args: []string{"-c", "cat /proc/net/dev | tail -n +3 | grep -v '^ *lo:' >&2; true"},
		Env: env, Timeout: 10 * time.Second, NoNetwork: true,
	})
	if runtime.GOOS != "linux" || errors.Is(err, ErrNetworkIsolation) {
		require.ErrorIs(t, err, ErrNetworkIsolation)
		t.Skip("no network isolation here")
	}
	require.NoError(t, err)
	require.Empty(t, res.Stderr)
}
