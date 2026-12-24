/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2026 Datadog, Inc.
 */
package evaluate

import (
	"encoding/json"
	"os"
	"path/filepath"
)

// OutcomesFile is the file, in the command's output directory, that lists every project's Outcome.
const OutcomesFile = "outcomes.json"

const outcomesPerm = 0o600

// Outcomes is the content of OutcomesFile.
type Outcomes struct {
	Outcomes []Outcome `json:"outcomes"`
}

// WriteOutcomes writes outcomes to dir/OutcomesFile.
func WriteOutcomes(dir string, outcomes []Outcome) error {
	if outcomes == nil {
		outcomes = []Outcome{}
	}
	data, err := json.MarshalIndent(Outcomes{Outcomes: outcomes}, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, OutcomesFile), append(data, '\n'), outcomesPerm)
}
