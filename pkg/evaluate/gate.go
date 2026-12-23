/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2026 Datadog, Inc.
 */
package evaluate

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"time"
)

// The offline gate lets a host that can take the network away, such as a
// sandbox, do it between installing the dependencies and running any program:
// the command writes GateInstalled in the gate directory, then waits for the
// host to write GateOffline, once no program can reach the network, or
// GateRefused.
const (
	GateInstalled = "installed"
	GateOffline   = "offline"
	GateRefused   = "refused"
)

const (
	gatePerm     = 0o600
	gatePollTime = 200 * time.Millisecond
)

// GateTimeout is how long the host has to answer.
const GateTimeout = 2 * time.Minute

// ErrStillOnline reports a gate the host did not close in time, or refused to
// close, or a network the command could not check.
var ErrStillOnline = errors.New("the host did not take the network away")

// Gate is the offline gate of a session.
type Gate struct {
	dir string
}

// Gate returns the offline gate at dir: an empty directory, made for this
// run, outside the repository, whose files would otherwise be verified.
func (s *Session) Gate(dir string) (*Gate, error) {
	if dir == "" {
		return nil, errors.New("the offline gate names no directory")
	}
	dir, err := realPath(dir)
	if err != nil {
		return nil, err
	}
	if rel, err := filepath.Rel(s.repo, dir); err == nil && (rel == "." || filepath.IsLocal(rel)) {
		return nil, fmt.Errorf("the offline gate %s is in the repository", dir)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	// An answer already there would answer a signal not yet given.
	if len(entries) > 0 {
		return nil, fmt.Errorf("the offline gate %s is not empty", dir)
	}
	return &Gate{dir: dir}, nil
}

// AwaitOffline signals that the dependencies are installed and waits up to
// timeout for the host's answer. It returns nil only once the host wrote
// GateOffline and each of probes, host:port addresses that accept a
// connection before the signal, refuses one after the answer.
func (g *Gate) AwaitOffline(ctx context.Context, timeout time.Duration, probes []string) error {
	// The addresses are resolved and dialed while the network is on: once it is
	// off a name may no longer resolve while its addresses are still reachable,
	// and a probe unreachable before proves nothing after.
	addresses, err := reachable(ctx, probes)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(g.dir, GateInstalled), []byte("1\n"), gatePerm); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	ticker := time.NewTicker(gatePollTime)
	defer ticker.Stop()
	for {
		if _, err := os.Stat(filepath.Join(g.dir, GateRefused)); err == nil {
			return ErrStillOnline
		}
		if _, err := os.Stat(filepath.Join(g.dir, GateOffline)); err == nil {
			// Each probe gets its whole timeout, even when the answer came late:
			// a probe the gate's deadline cut short has checked nothing.
			return stillReachable(context.WithoutCancel(ctx), addresses)
		}
		select {
		case <-ctx.Done():
			return ErrStillOnline
		case <-ticker.C:
		}
	}
}

// probeTimeout bounds one connection attempt to a probe.
const probeTimeout = 3 * time.Second

// reachable lists every IP address of each host:port probe. A probe none of
// whose addresses accepts a connection now could not show that the network
// went away, so it is an error. All addresses are kept: one that refused
// before may accept after.
func reachable(ctx context.Context, probes []string) ([]string, error) {
	dialer := net.Dialer{Timeout: probeTimeout}
	var addresses []string
	for _, probe := range probes {
		host, port, err := net.SplitHostPort(probe)
		if err != nil {
			return nil, err
		}
		ips, err := net.DefaultResolver.LookupHost(ctx, host)
		if err != nil {
			return nil, fmt.Errorf("%w: %s does not resolve before the gate", ErrStillOnline, host)
		}
		connected := false
		for _, ip := range ips {
			address := net.JoinHostPort(ip, port)
			addresses = append(addresses, address)
			if conn, err := dialer.DialContext(ctx, "tcp", address); err == nil {
				_ = conn.Close()
				connected = true
			}
		}
		if !connected {
			return nil, fmt.Errorf("%w: %s is unreachable before the gate", ErrStillOnline, probe)
		}
	}
	return addresses, nil
}

// stillReachable returns ErrStillOnline if any address accepts a connection.
func stillReachable(ctx context.Context, probes []string) error {
	dialer := net.Dialer{Timeout: probeTimeout}
	for _, address := range probes {
		conn, err := dialer.DialContext(ctx, "tcp", address)
		if err == nil {
			_ = conn.Close()
			return fmt.Errorf("%w: %s is reachable", ErrStillOnline, address)
		}
	}
	return nil
}
