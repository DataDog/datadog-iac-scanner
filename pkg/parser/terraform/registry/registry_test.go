/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package registry

import (
	"context"
	"fmt"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

// Registering one block twice, as parsing a file again does, keeps one location for it, under the
// address with its instance keys stripped.
func TestRegisterKeepsOneLocationPerBlock(t *testing.T) {
	reg := New()
	reg.Register(context.Background(), "aws_instance.web", Location{FilePath: "main.tf", Line: 10, Column: 1})
	reg.Register(context.Background(), "aws_instance.web[0]", Location{FilePath: "main.tf", Line: 10, Column: 1})
	require.Equal(t, []Location{{FilePath: "main.tf", Line: 10, Column: 1}}, reg.Locations("aws_instance.web"))
}

// A scan registers the blocks of the files it parses in parallel: every block is kept, in an order
// that does not depend on the parsing order. Run with -race.
func TestConcurrentRegistration(t *testing.T) {
	const roots = 32
	reg := New()
	mainTF := func(i int) string { return fmt.Sprintf("/repo/env/%02d/main.tf", i) }
	var wg sync.WaitGroup
	for i := range roots {
		wg.Add(1)
		go func() {
			defer wg.Done()
			reg.Register(context.Background(), "aws_instance.web", Location{FilePath: mainTF(i), Line: 1})
			_ = reg.Version()
		}()
	}
	wg.Wait()
	locations := reg.Locations("aws_instance.web")
	require.Len(t, locations, roots)
	for i, location := range locations {
		require.Equal(t, mainTF(i), location.FilePath)
	}
	snapshot, version := reg.Snapshot()
	require.Equal(t, locations, snapshot["aws_instance.web"])
	require.Equal(t, reg.Version(), version)
}
