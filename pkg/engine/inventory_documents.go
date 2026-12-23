/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package engine

import (
	"context"
	"sync"

	"github.com/DataDog/datadog-iac-scanner/pkg/inventory"
	"github.com/DataDog/datadog-iac-scanner/pkg/logger"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/occurrence"
	"github.com/DataDog/datadog-iac-scanner/pkg/platforms"
)

// InventorySink receives the resources a scan's inventory lists.
type InventorySink interface {
	AddResource(r *inventory.Resource)
	// Fail marks the inventory as unusable: some resources may be missing.
	Fail(reason string)
}

// SetInventory makes the inspector report evaluated resources to sink.
// Reporting changes nothing in the scan.
func (c *Inspector) SetInventory(sink InventorySink) {
	// Only the units of root modules, decoded for results rules, list
	// resources the legacy evaluation may have listed.
	if sink != nil && len(c.scopedRules) > 0 {
		sink = recordingSink{InventorySink: sink, c: c}
	}
	c.inventory = sink
}

// DocumentOccurrenceIndex belongs to one Inspect call. It is only allocated
// for inventory scans, or when findings need their resources, and becomes
// read-only before query decoding starts.
type DocumentOccurrenceIndex map[string][]*model.ResourceOccurrence

// ProjectInventoryResource projects a resource occurrence into an inventory row.
func ProjectInventoryResource(o *model.ResourceOccurrence) inventory.Resource {
	return projectInventoryResource(o, nil)
}

// inventoryDocuments indexes parsed non-Terraform occurrences before anything
// rewrites or releases the documents. A panic fails the inventory. Without an
// inventory, an inspector indexing resource occurrences gets an empty index
// for the Terraform evaluation to fill.
func (c *Inspector) inventoryDocuments(ctx context.Context, files model.FileMetadatas) (index DocumentOccurrenceIndex) {
	if c.inventory == nil {
		if c.indexOccurrences {
			return make(DocumentOccurrenceIndex)
		}
		return nil
	}
	defer func() {
		if r := recover(); r != nil {
			contextLogger := logger.FromContext(ctx)
			contextLogger.Error().Interface("panic", r).Msg("inventory: recovered from panic while listing documents")
			c.inventory.Fail(inventory.FailureDocumentsPanic)
		}
	}()
	index = make(DocumentOccurrenceIndex)
	loadAnsibleModules := sync.OnceValue(func() ansibleInventoryModules {
		return c.loadAnsibleInventoryModules(ctx)
	})
	occurrence.Documents(ctx, files, func(file *model.FileMetadata, resource *model.ResourceOccurrence) {
		index[file.ID] = append(index[file.ID], resource)
		// Matched on every path of the document, as its findings: a rendered overlay's base.
		if c.scope.Excludes(file.KnownPaths()...) {
			return
		}
		var ansible ansibleInventoryModules
		if resource.Platform == platforms.Ansible {
			ansible = loadAnsibleModules()
		}
		row := projectInventoryResource(resource, ansible)
		c.inventory.AddResource(&row)
	})
	return index
}
