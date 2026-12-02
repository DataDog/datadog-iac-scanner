package scan

import (
	"time"
)

type ScanMetadata struct {
	// StartTime contains the instant in which the analysis started.
	StartTime time.Time
	// EndTime contains the instant in which the analysis ended.
	EndTime time.Time
	// DiffAware contains whether the analyzer could use Diff-Aware scanning.
	DiffAware bool
	// CoresAvailable contains the number of cores that were available to the analyzer.
	CoresAvailable int
	// Stats contains statistics about the analysis.
	Stats ScanStats
	// RuleStats contains statistics about rules.
	RuleStats RuleStats
	// Incomplete reports that an unexpected duplicate ID caused a document to be rejected.
	Incomplete bool `json:",omitempty"`
	// KustomizeSafetyNet reports that a Kustomize render exceeded a root or phase deadline.
	KustomizeSafetyNet bool `json:",omitempty"`
	// PeakRSSBytes is the scanner process high-water resident set size.
	PeakRSSBytes uint64 `json:",omitempty"`
	// PeakRSSPhase is the scan phase in which PeakRSSBytes was reached.
	PeakRSSPhase string `json:",omitempty"`
	// Inventory reports the resource inventory, when the scan was asked for one.
	Inventory *InventoryMetadata `json:",omitempty"`
}

// InventoryMetadata reports what happened to the resource inventory.
type InventoryMetadata struct {
	// Status is "written" or "failed". A failed inventory writes no file.
	Status string
	// Reason is a short code for a failure: stale_file, write_error, panic,
	// path_conflict, terraform_evaluation_panic, documents_panic or ansible_catalog_error.
	Reason string `json:",omitempty"`
	// Error is the failure message.
	Error string `json:",omitempty"`
	// Resources, Files and FilesFailed count what the written inventory holds.
	Resources   int
	Files       int
	FilesFailed int
}

type ScanStats struct {
	// Violations contains the number of violations that were found.
	Violations int
	// Files contains the number of files that were analyzed.
	Files int
	// Rules contains the number of rules that were evaluated.
	Rules int
	// Duration contains the time it took to complete the analysis.
	Duration time.Duration
	// ViolationBreakdowns contains a breakdown of the violations by severity.
	ViolationBreakdowns map[string]map[string]int
	// ResourcesFound contains the number of resources that were analyzed.
	ResourcesScanned int
	// DuplicateDocumentIDs counts documents rejected for ID reuse.
	DuplicateDocumentIDs int
}

type RuleStats struct {
	// TimedOut contains a list of rules that timed out.
	TimedOut []string
	// MostExpensiveRule contains the rule that spent the most time executing during the analysis.
	MostExpensiveRule RuleTiming
	// SlowestRule contains the rule that spent the most time executing per file.
	SlowestRule RuleTiming
}

type RuleTiming struct {
	Name string
	Time time.Duration
}
