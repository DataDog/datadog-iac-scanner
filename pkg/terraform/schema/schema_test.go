/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package schema

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/schema/wire"
)

// TestEmbedded checks that providers.json.gz matches its sources and that
// every schema of every major it holds decodes, so that no lookup panics.
func TestEmbedded(t *testing.T) {
	digest, err := wire.Digest(".")
	if err != nil {
		t.Fatal(err)
	}
	zr, err := gzip.NewReader(bytes.NewReader(providersGz))
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		SourcesSHA256 string `json:"sources_sha256"`
	}
	if err := json.NewDecoder(zr).Decode(&file); err != nil {
		t.Fatal(err)
	}
	if file.SourcesSHA256 != digest {
		t.Errorf("providers.json.gz is stale: run make provider-schemas")
	}
	for source := range pinned() {
		for _, major := range Majors(source) {
			p := providerAt(source, major)
			if major != majorOf(p.version) {
				t.Errorf("%s %d: got version %s", source, major, p.version)
			}
			for typ, l := range p.types {
				if l.resource() == nil {
					t.Errorf("%s %d: %s has no schema", source, major, typ)
				}
			}
		}
	}
}
