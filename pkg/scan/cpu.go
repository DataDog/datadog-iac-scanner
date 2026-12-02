/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package scan

import (
	"bufio"
	"os"
	"runtime"
	"strconv"
	"strings"

	"github.com/rs/zerolog/log"
)

const cpuQuotaDivisor = float32(100000)

// getNumCPU returns the number of CPUs available, accounting for Docker cgroup limits.
func getNumCPU() float32 {
	if _, err := os.Stat("/.dockerenv"); err == nil {
		if numCPU, err := getCPUFromQuotaUS(); err == nil {
			return numCPU
		}
		if numCPU, err := getCPUFromCPUMax(); err == nil {
			return numCPU
		}
	}
	return float32(runtime.NumCPU())
}

func getCPUFromQuotaUS() (float32, error) {
	f, err := os.Open("/sys/fs/cgroup/cpu/cpu.cfs_quota_us")
	if err != nil {
		return -1, err
	}
	defer func() {
		if err := f.Close(); err != nil {
			log.Err(err).Msg("failed to close '/sys/fs/cgroup/cpu/cpu.cfs_quota_us'")
		}
	}()

	scanner := bufio.NewScanner(f)
	if scanner.Scan() {
		cpus, err := strconv.Atoi(scanner.Text())
		if err != nil {
			return float32(cpus) / cpuQuotaDivisor, err
		}
		if cpus != -1 {
			return float32(cpus) / cpuQuotaDivisor, nil
		}
	}
	return float32(runtime.NumCPU()), nil
}

func getCPUFromCPUMax() (float32, error) {
	f, err := os.Open("/sys/fs/cgroup/cpu.max")
	if err != nil {
		return -1, err
	}
	defer func() {
		if err := f.Close(); err != nil {
			log.Err(err).Msg("failed to close '/sys/fs/cgroup/cpu.max'")
		}
	}()

	scanner := bufio.NewScanner(f)
	if scanner.Scan() {
		stringCpus := strings.Split(scanner.Text(), " ")[0]
		cpus, err := strconv.Atoi(stringCpus)
		if err != nil {
			return float32(cpus) / cpuQuotaDivisor, err
		}
		if cpus != -1 {
			return float32(cpus) / cpuQuotaDivisor, nil
		}
	}
	return float32(runtime.NumCPU()), nil
}
