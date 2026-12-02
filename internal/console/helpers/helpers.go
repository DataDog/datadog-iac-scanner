/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package helpers

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"

	"github.com/BurntSushi/toml"
	"github.com/hashicorp/hcl"
	"github.com/rs/zerolog/log"
	"gopkg.in/yaml.v3"
)

// FileAnalyzer determines the type of extension in the passed config file by its content
func FileAnalyzer(path string) (string, error) {
	rc, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return "", err
	}
	var temp map[string]interface{}

	// CxSAST query under review
	if err := json.Unmarshal(rc, &temp); err == nil {
		return "json", nil
	}

	// CxSAST query under review
	if err := yaml.Unmarshal(rc, &temp); err == nil {
		return "yaml", nil
	}

	// CxSAST query under review
	if _, err := toml.Decode(string(rc), &temp); err == nil {
		return "toml", nil
	}

	// CxSAST query under review
	if c, err := hcl.Parse(string(rc)); err == nil {
		if err = hcl.DecodeObject(&temp, c); err == nil {
			return "hcl", nil
		}
	}

	return "", errors.New("invalid configuration file format")
}

// GetExecutableDirectory - returns the path to the directory containing the scanner executable
func GetExecutableDirectory() string {
	log.Debug().Msg("helpers.GetExecutableDirectory()")
	path, err := os.Executable()
	if err != nil {
		log.Error().Msgf("%v/n", err)
	}
	return filepath.Dir(path)
}

// GetDefaultQueryPath - returns the default query path
func GetDefaultQueryPath(queriesPath string) (string, error) {
	log.Debug().Msg("helpers.GetDefaultQueryPath()")
	queriesDirectory, err := GetFullPath(queriesPath)
	if err != nil {
		return "", err
	}
	log.Debug().Msgf("Queries found in %s", queriesDirectory)
	return queriesDirectory, nil
}

// GetFullPath returns the full path of a partial path used for queries or experimental queries json path.
// The returned path is only used for logging/display purposes.
func GetFullPath(partialPath string) (string, error) {
	executableDirPath := GetExecutableDirectory()
	fullPath := filepath.Join(executableDirPath, partialPath)
	return fullPath, nil
}

// GetNumCPU returns the number of CPUs available to the process.
// Go 1.25+ natively respects Linux cgroup CPU quotas in GOMAXPROCS.
func GetNumCPU() float32 {
	return float32(runtime.GOMAXPROCS(0))
}
