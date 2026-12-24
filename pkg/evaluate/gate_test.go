/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2026 Datadog, Inc.
 */
package evaluate

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// answer writes name in dir once the command signaled there.
func answer(dir, name string) {
	for {
		if _, err := os.Stat(filepath.Join(dir, GateInstalled)); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if name != "" {
		_ = os.WriteFile(filepath.Join(dir, name), nil, 0o600)
	}
}

func TestAwaitOffline(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	reachable := listener.Addr().String()
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	unreachable := closed.Addr().String()
	require.NoError(t, closed.Close())
	defer func() { _ = listener.Close() }()

	for _, tc := range []struct {
		name   string
		answer string
		probes []string
		want   error
	}{
		{"offline", GateOffline, nil, nil},
		{"refused", GateRefused, nil, ErrStillOnline},
		{"no answer", "", nil, ErrStillOnline},
		{"probe still reachable", GateOffline, []string{reachable}, ErrStillOnline},
		{"probe unreachable before", GateOffline, []string{unreachable}, ErrStillOnline},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &Session{repo: t.TempDir()}
			dir := t.TempDir()
			gate, err := s.Gate(dir)
			require.NoError(t, err)
			go answer(dir, tc.answer)
			require.ErrorIs(t, gate.AwaitOffline(context.Background(), time.Second, tc.probes), tc.want)
		})
	}
}

func TestGate(t *testing.T) {
	repo, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	s := &Session{repo: repo}
	stale := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(stale, GateOffline), nil, 0o600))
	inRepo := filepath.Join(repo, "gate")
	require.NoError(t, os.Mkdir(inRepo, 0o700))
	for _, dir := range []string{"", stale, inRepo, repo} {
		_, err := s.Gate(dir)
		require.Error(t, err, dir)
	}
}
