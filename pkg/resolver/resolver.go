/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package resolver

import (
	"context"

	"github.com/DataDog/datadog-iac-scanner/pkg/logger"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
)

// kindResolver is a type of resolver interface (ex: helm resolver)
// Resolve will render file/template
// SupportedTypes will return the file kinds that the resolver supports
// GetType reports which of those kinds a path is, or KindCOMMON when it is none
// of them; each resolver reads the path through its own filesystem
type kindResolver interface {
	Resolve(ctx context.Context, filePath string) (model.ResolvedFiles, error)
	SupportedTypes() []model.FileKind
	GetType(filePath string) model.FileKind
}

// Resolver is a struct containing the resolvers by file kind
type Resolver struct {
	resolvers map[model.FileKind]kindResolver
	// ordered keeps registration order so GetType asks resolvers deterministically.
	ordered []kindResolver
}

// Builder is a struct used to create a new resolver
type Builder struct {
	resolvers []kindResolver
}

// NewBuilder creates a new Builder's reference
func NewBuilder() *Builder {
	return &Builder{}
}

// Add will add kindResolvers for building the resolver
func (b *Builder) Add(ctx context.Context, p kindResolver) *Builder {
	contextLogger := logger.FromContext(ctx)
	contextLogger.Debug().Msgf("resolver.Add()")
	b.resolvers = append(b.resolvers, p)
	return b
}

// Build will create a new instance of a resolver
func (b *Builder) Build(ctx context.Context) (*Resolver, error) {
	contextLogger := logger.FromContext(ctx)
	contextLogger.Debug().Msg("resolver.Build()")

	resolvers := make(map[model.FileKind]kindResolver, len(b.resolvers))
	for _, resolver := range b.resolvers {
		for _, typeRes := range resolver.SupportedTypes() {
			resolvers[typeRes] = resolver
		}
	}

	return &Resolver{
		resolvers: resolvers,
		ordered:   append([]kindResolver(nil), b.resolvers...),
	}, nil
}

// Resolve will resolve the files according to its type
func (r *Resolver) Resolve(ctx context.Context, filePath string, kind model.FileKind) (model.ResolvedFiles, error) {
	contextLogger := logger.FromContext(ctx)
	if r, ok := r.resolvers[kind]; ok {
		obj, err := r.Resolve(ctx, filePath)
		if err != nil {
			return model.ResolvedFiles{}, err
		}
		contextLogger.Debug().Msgf("resolver.Resolve() rendered file: %s", filePath)
		return obj, nil
	}
	// need to log here
	return model.ResolvedFiles{}, nil
}

// unrenderedResolver says what is known of a file it failed to resolve.
type unrenderedResolver interface {
	Unrendered(ctx context.Context, filePath string) model.UnrenderedChart
}

// Unrendered returns what the resolver of kind knows of filePath, which it
// failed to resolve, for the resource names its templates write.
func (r *Resolver) Unrendered(ctx context.Context, filePath string, kind model.FileKind) (model.UnrenderedChart, bool) {
	if r == nil {
		return model.UnrenderedChart{}, false
	}
	if u, ok := r.resolvers[kind].(unrenderedResolver); ok {
		return u.Unrendered(ctx, filePath), true
	}
	return model.UnrenderedChart{}, false
}

// cacheReleaser drops caches only needed during source preparation.
type cacheReleaser interface {
	ReleaseCaches()
}

// ReleaseCaches releases per-scan caches held by registered resolvers once the
// prepare phase has finished rendering sources.
func (r *Resolver) ReleaseCaches() {
	if r == nil {
		return
	}
	for _, sub := range r.ordered {
		if c, ok := sub.(cacheReleaser); ok {
			c.ReleaseCaches()
		}
	}
}

// GetType returns the kind of the first registered resolver that claims
// filePath, or KindCOMMON when none does (including when no resolver for that
// kind is registered, e.g. the Helm resolver behind its feature flag).
func (r *Resolver) GetType(filePath string) model.FileKind {
	for _, resolver := range r.ordered {
		if kind := resolver.GetType(filePath); kind != model.KindCOMMON {
			return kind
		}
	}
	return model.KindCOMMON
}
