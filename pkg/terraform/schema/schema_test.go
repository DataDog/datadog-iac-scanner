/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package schema

import (
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/schema/wire"
)

func TestEmbeddedSchemasMatchSources(t *testing.T) {
	want, err := wire.Digest(".")
	if err != nil {
		t.Fatal(err)
	}
	if got := load().sourcesSHA256; got != want {
		t.Fatal("providers.json.gz was not generated from the current versions.tf, generator or wire layout; run make provider-schemas")
	}
}
