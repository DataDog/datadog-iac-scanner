/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package terraform

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/partial"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/unknownval"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
	"github.com/stretchr/testify/require"
)

// Certificate enrichment reads an unresolved body in both modes. Legacy
// documents carry "${...}" text; with markers the body is a marker map or a
// string holding PartialRune. The written expression names the file in both.
func TestEnrichResourceCertificateUnresolvedBody(t *testing.T) {
	certFile := filepath.Join("..", "..", "..", "test", "fixtures", "test_certificate", "certificate.pem")
	cfgPath := filepath.Join("..", "..", "test", "fixtures", "test_certificate", "certificate.pem")
	wantInfo := map[string]interface{}{
		"expiration_date": [3]int{2022, 3, 27},
		"file":            certFile,
		"rsa_key_bytes":   512,
	}

	// doc builds a resource body from sentinel text the way the parser does,
	// then finalizes it in the current mode.
	doc := func(body string) model.Document {
		d := model.Document{"certificate_body": body}
		unknownval.Finalize(d)
		return d
	}
	whole := partial.Open + "aws_s3_bucket.b.body" + partial.Close
	part := "prefix-" + partial.Open + "var.name" + partial.Close

	for _, on := range []bool{false, true} {
		t.Run(map[bool]string{false: "legacy", true: "markers"}[on], func(t *testing.T) {
			prev := unknownval.Enabled.Load()
			unknownval.Enabled.Store(on)
			t.Cleanup(func() { unknownval.Enabled.Store(prev) })
			ctx := context.Background()

			// A whole unknown body is enriched from the written expression.
			d := doc(whole)
			EnrichResourceCertificate(ctx, vfs.Default(), d, cfgPath, certFile)
			require.Equal(t, wantInfo, d["certificate_body"], "whole body")

			// A partly known body is enriched too.
			d = doc(part)
			EnrichResourceCertificate(ctx, vfs.Default(), d, cfgPath, certFile)
			require.Equal(t, wantInfo, d["certificate_body"], "partial body")

			// Without a written file name an unresolved body stays as it is.
			d = doc(whole)
			before := d["certificate_body"]
			EnrichResourceCertificate(ctx, vfs.Default(), d, cfgPath, "")
			require.Equal(t, before, d["certificate_body"], "no written name")
			require.True(t, unknownval.IsUnresolved(d["certificate_body"]))
		})
	}
}
