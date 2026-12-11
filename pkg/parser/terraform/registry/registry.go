/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package registry

import (
	"context"
	"slices"
	"sort"
	"sync"

	"github.com/DataDog/datadog-iac-scanner/pkg/logger"
	tfaddress "github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/address"
)

type Location struct {
	FilePath string
	Line     int
	Column   int
	// Literals holds a block's top-level arguments set to a literal
	// scalar, by name, as Literal writes them.
	Literals map[string]string
}

// AddressRegistry records, for one scan, where the HCL blocks the parser reads are declared, by
// address. Multiple locations can exist for the same address (e.g., module "vpc" in different
// directories).
type AddressRegistry struct {
	mutex    sync.RWMutex
	mappings map[string][]Location // Stores ALL locations per address
	// version changes with every registration, so readers know when what they built from the
	// registry is stale.
	version uint64
}

func New() *AddressRegistry {
	return &AddressRegistry{
		mappings: make(map[string][]Location),
	}
}

// Register adds an address->location mapping to the registry
func (r *AddressRegistry) Register(ctx context.Context, address string, location Location) {
	r.mutex.Lock()
	defer r.mutex.Unlock()

	normalizedAddr := tfaddress.Config(address)

	existingLocations := r.mappings[normalizedAddr]
	for _, existing := range existingLocations {
		if existing.FilePath == location.FilePath && existing.Line == location.Line {
			return
		}
	}

	// Kept sorted, so which of an address's locations comes first does not depend on the order
	// files were parsed in.
	existingLocations = append(existingLocations, location)
	sort.SliceStable(existingLocations, func(i, j int) bool { return LocationLess(existingLocations[i], existingLocations[j]) })
	r.mappings[normalizedAddr] = existingLocations
	r.version++

	if len(r.mappings[normalizedAddr]) > 1 {
		contextLogger := logger.FromContext(ctx)
		contextLogger.Debug().
			Str("address", normalizedAddr).
			Int("locationCount", len(r.mappings[normalizedAddr])).
			Str("newFile", location.FilePath).
			Int("newLine", location.Line).
			Msg("Multiple locations registered for address - will use scope-based disambiguation")
	}
}

// Locations returns the locations registered for address, its instance keys stripped, in
// LocationLess order.
func (r *AddressRegistry) Locations(address string) []Location {
	r.mutex.RLock()
	defer r.mutex.RUnlock()
	return slices.Clone(r.mappings[tfaddress.Config(address)])
}

// Snapshot returns a copy of every registered location by address, and the registry's version.
func (r *AddressRegistry) Snapshot() (mappings map[string][]Location, version uint64) {
	r.mutex.RLock()
	defer r.mutex.RUnlock()
	mappings = make(map[string][]Location, len(r.mappings))
	for address, locations := range r.mappings {
		mappings[address] = slices.Clone(locations)
	}
	return mappings, r.version
}

// Version changes with every registration.
func (r *AddressRegistry) Version() uint64 {
	r.mutex.RLock()
	defer r.mutex.RUnlock()
	return r.version
}

// LocationLess orders locations deterministically for tie-breaking: lexicographically smallest
// FilePath first, then smallest Line. Independent of registration order, so the same set of
// candidate locations always resolves the same way regardless of concurrent parsing order.
func LocationLess(a, b Location) bool {
	if a.FilePath != b.FilePath {
		return a.FilePath < b.FilePath
	}
	return a.Line < b.Line
}
