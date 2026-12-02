/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package report

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"

	"github.com/DataDog/datadog-iac-scanner/pkg/logger"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
)

const (
	filePerms     = 0644
	jsonExtension = ".json"
)

func fileCreationReport(ctx context.Context, path, filename string) {
	contextLogger := logger.FromContext(ctx)
	contextLogger.Info().Str("fileName", filename).Msgf("Results saved to file %s", path)
}

func closeFile(ctx context.Context, path, filename string, file *os.File) {
	contextLogger := logger.FromContext(ctx)
	err := file.Close()
	if err != nil {
		contextLogger.Err(err).Msgf("Failed to close file %s", path)
	}

	fileCreationReport(ctx, path, filename)
}

// ExportJSONReport - encodes a given body to a JSON file in a given filepath
func ExportJSONReport(ctx context.Context, path, filename string, body interface{}) error {
	if !strings.Contains(filename, ".") {
		filename += jsonExtension
	}
	fullPath := filepath.Join(path, filename)

	f, err := os.OpenFile(filepath.Clean(fullPath), os.O_WRONLY|os.O_CREATE|os.O_TRUNC, filePerms)
	if err != nil {
		return err
	}

	defer closeFile(ctx, fullPath, filename, f)

	return json.NewEncoder(f).Encode(body)
}

func getSummary(body interface{}) (sum model.Summary, err error) {
	switch summary := body.(type) {
	case model.Summary:
		return summary, nil
	case *model.Summary:
		if summary == nil {
			return model.Summary{}, nil
		}
		return *summary, nil
	}

	var summary model.Summary
	result, err := json.Marshal(body)
	if err != nil {
		return model.Summary{}, err
	}
	if err := json.Unmarshal(result, &summary); err != nil {
		return model.Summary{}, err
	}

	return summary, nil
}
