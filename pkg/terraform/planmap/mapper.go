/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package planmap

import (
	"sync"

	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/registry"
)

// Mapper maps the findings raised on a scan's Terraform plans back to the HCL that declares them.
//
// One Mapper serves a scan: it reads the blocks the scan's Terraform parser registered, once every
// file is parsed.
type Mapper struct {
	registry     *registry.AddressRegistry
	remoteModule RemoteModuleResolver
	isExternal   func(filePath string) bool
	configFiles  ConfigSelector

	// mutex guards the directory index, built from the registry at version, and the plan scopes
	// resolved against it.
	mutex   sync.Mutex
	index   *dirIndex
	version uint64
	scopes  map[string]*PlanScope
}

// Options tells a Mapper what the scan knows of its Terraform configuration.
type Options struct {
	// RemoteModule locates the modules the scan downloaded; nil when it downloaded none.
	RemoteModule RemoteModuleResolver
	// IsExternal reports whether a file is in a module the scan downloaded, outside the scanned
	// code; nil when it downloaded none.
	IsExternal func(filePath string) bool
	// ConfigFiles selects the configuration files the evaluation reads in a directory; nil reads
	// every registered file.
	ConfigFiles ConfigSelector
}

// New returns a Mapper resolving plan addresses to the blocks reg holds.
func New(reg *registry.AddressRegistry, opts Options) *Mapper {
	return &Mapper{registry: reg, remoteModule: opts.RemoteModule, isExternal: opts.IsExternal, configFiles: opts.ConfigFiles}
}
