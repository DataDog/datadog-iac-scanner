/*
 * Unless otherwise stated, all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com) Copyright 2024 Datadog, Inc.
 */
package scanstate

import (
	"context"
	"sync/atomic"
)

type contextKey struct{}

// State carries internal scan health across the runner/scan package boundary.
type State struct {
	kustomizeSafetyNet atomic.Bool
}

// WithState adds a fresh internal health state to ctx.
func WithState(ctx context.Context) (context.Context, *State) {
	state := &State{}
	return context.WithValue(ctx, contextKey{}, state), state
}

// MarkKustomizeSafetyNet records that Kustomize rendering hit its wall-clock safety net.
func MarkKustomizeSafetyNet(ctx context.Context) {
	if state, ok := ctx.Value(contextKey{}).(*State); ok {
		state.kustomizeSafetyNet.Store(true)
	}
}

// KustomizeSafetyNet reports whether this scan's Kustomize safety net tripped.
func (s *State) KustomizeSafetyNet() bool {
	return s != nil && s.kustomizeSafetyNet.Load()
}
