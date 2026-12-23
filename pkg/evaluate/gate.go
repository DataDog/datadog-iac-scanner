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

// ErrStillOnline reports a gate the host did not close in time, or refused to close.
var ErrStillOnline = errors.New("the host did not take the network away")

// AwaitOffline signals at dir that the dependencies are installed and waits up
// to timeout for the host's answer. It returns nil only once the host wrote
// GateOffline and none of probes, host:port addresses that were reachable
// before, accepts a connection.
func AwaitOffline(ctx context.Context, dir string, timeout time.Duration, probes []string) error {
	// Only an answer to this signal counts.
	for _, name := range []string{GateOffline, GateRefused} {
		if err := os.Remove(filepath.Join(dir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	// The addresses are resolved while the network is on: once it is off a
	// name may no longer resolve while its addresses are still reachable.
	addresses, err := resolve(ctx, probes)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, GateInstalled), []byte("1\n"), gatePerm); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	ticker := time.NewTicker(gatePollTime)
	defer ticker.Stop()
	for {
		if _, err := os.Stat(filepath.Join(dir, GateRefused)); err == nil {
			return ErrStillOnline
		}
		if _, err := os.Stat(filepath.Join(dir, GateOffline)); err == nil {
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

// resolve lists the IP addresses of each host:port probe. A probe that does
// not resolve now could not be checked later, so it is an error.
func resolve(ctx context.Context, probes []string) ([]string, error) {
	var addresses []string
	for _, probe := range probes {
		host, port, err := net.SplitHostPort(probe)
		if err != nil {
			return nil, err
		}
		ips, err := net.DefaultResolver.LookupHost(ctx, host)
		if err != nil || len(ips) == 0 {
			return nil, fmt.Errorf("%w: %s does not resolve before the gate", ErrStillOnline, host)
		}
		for _, ip := range ips {
			addresses = append(addresses, net.JoinHostPort(ip, port))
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
