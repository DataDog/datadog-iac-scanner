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

func TestAwaitOffline(t *testing.T) {
	for _, tc := range []struct {
		name   string
		answer string
		want   error
	}{
		{"offline", GateOffline, nil},
		{"refused", GateRefused, ErrStillOnline},
		{"no answer", "", ErrStillOnline},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			go func() {
				for {
					if _, err := os.Stat(filepath.Join(dir, GateInstalled)); err == nil {
						break
					}
					time.Sleep(10 * time.Millisecond)
				}
				if tc.answer != "" {
					_ = os.WriteFile(filepath.Join(dir, tc.answer), nil, 0o600)
				}
			}()
			require.ErrorIs(t, AwaitOffline(context.Background(), dir, time.Second, nil), tc.want)
		})
	}
}

func TestAwaitOfflineProbes(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = listener.Close() }()
	dir := t.TempDir()
	// A stale answer does not count: only one written after the signal.
	require.NoError(t, os.WriteFile(filepath.Join(dir, GateOffline), nil, 0o600))
	go func() {
		for {
			if _, err := os.Stat(filepath.Join(dir, GateInstalled)); err == nil {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		_ = os.WriteFile(filepath.Join(dir, GateOffline), nil, 0o600)
	}()
	require.ErrorIs(t, AwaitOffline(context.Background(), dir, time.Second, []string{listener.Addr().String()}), ErrStillOnline)
}
