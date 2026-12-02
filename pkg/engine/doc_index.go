/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package engine

import (
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/open-policy-agent/opa/v1/ast"
)

const (
	tfSectionsCap  = 8
	tfTypesCap     = 64
	k8sKindsCap    = 32
	k8sKeysCap     = 128
	k8sSeenCap     = 64
	cfnTypesCap    = 64
	cfnSeenCap     = 16
	aliasExtraCap  = 4
	maxSubtreePass = 5
	maxCFNPass     = 4

	regoInputArgumentsKey = "arguments"
	regoInputDocumentKey  = "document"
	tfSectionResource     = "resource"
	tfSectionProvider     = "provider"
	tfSectionModule       = "module"
	tfSectionLocals       = "locals"
	tfSectionVariable     = "variable"
	tfSectionOutput       = "output"
)

var trivialTrueExpr = ast.MustParseExpr("true")

// docIndex indexes per-platform documents so rules with statically provable
// document requirements can skip evaluation when no document can match, or
// evaluate against only the matching document subset when proven single-document.
type docIndex struct {
	platformTerms map[string][]*ast.Term
	unknownCount  int

	tfSections map[string][]int
	tfTypes    map[tfResourceKey][]int
	tfIndexed  bool

	k8sExact   map[string][]int
	k8sLower   map[string][]int
	k8sKeys    map[string][]int
	k8sIndexed bool

	cfnTypes   map[string][]int
	cfnIndexed bool

	mu      sync.Mutex
	subsets map[subsetCacheKey]ast.Value
}

type tfResourceKey struct {
	section string
	typ     string
}

type subsetCacheKey struct {
	platform string
	key      string
}

type nodeVisitKey struct {
	ptr uintptr
	n   int // -1 for maps, slice length for slices
}

// docIndexBuilder incrementally indexes documents during buildPlatformPayloads
// so source document maps can be released immediately after conversion without
// being pinned until the end of the loop.
type docIndexBuilder struct {
	neededPlatforms map[string]bool
	tfSections      map[string][]int
	tfTypes         map[tfResourceKey][]int
	k8sExact        map[string][]int
	k8sLower        map[string][]int
	k8sKeys         map[string][]int
	k8sSeen         map[string]struct{}
	cfnTypes        map[string][]int
	cfnSeen         map[string]struct{}
	visited         map[nodeVisitKey]struct{}

	bucketPos   map[string]int
	unknownDocs []unknownDocEntry
}

type unknownDocEntry struct {
	tfSections []string
	tfTypes    []tfResourceKey
	k8sKind    string
	k8sKeys    []string
	cfnTypes   []string
}

func newDocIndexBuilder(neededPlatforms map[string]bool) *docIndexBuilder {
	b := &docIndexBuilder{
		neededPlatforms: neededPlatforms,
		bucketPos:       make(map[string]int, len(neededPlatforms)),
	}
	if neededPlatforms[platformTerraform] {
		b.tfSections = make(map[string][]int, tfSectionsCap)
		b.tfTypes = make(map[tfResourceKey][]int, tfTypesCap)
	}
	if neededPlatforms[platformKubernetes] {
		b.k8sExact = make(map[string][]int, k8sKindsCap)
		b.k8sLower = make(map[string][]int, k8sKindsCap)
		b.k8sKeys = make(map[string][]int, k8sKeysCap)
		b.k8sSeen = make(map[string]struct{}, k8sSeenCap)
	}
	if neededPlatforms[platformCloudFormation] {
		b.cfnTypes = make(map[string][]int, cfnTypesCap)
		b.cfnSeen = make(map[string]struct{}, cfnSeenCap)
	}
	if neededPlatforms[platformKubernetes] || neededPlatforms[platformCloudFormation] {
		b.visited = make(map[nodeVisitKey]struct{}, k8sSeenCap)
	}
	return b
}

func (b *docIndexBuilder) addDoc(doc interface{}, keys []string) {
	if len(keys) == 0 {
		b.addUnknownDoc(doc)
		return
	}
	m, ok := asStringMap(doc)
	for _, key := range keys {
		if !b.neededPlatforms[key] {
			continue
		}
		pos := b.bucketPos[key]
		b.bucketPos[key] = pos + 1
		if ok {
			b.indexPlatformDoc(key, pos, m)
		}
	}
}

func (b *docIndexBuilder) addUnknownDoc(doc interface{}) {
	var entry unknownDocEntry
	if m, ok := asStringMap(doc); ok {
		if b.neededPlatforms[platformTerraform] {
			entry.tfSections, entry.tfTypes = extractTerraformDocFacts(m)
		}
		if b.neededPlatforms[platformKubernetes] {
			if k, ok := m["kind"].(string); ok {
				entry.k8sKind = k
			}
			clear(b.k8sSeen)
			clear(b.visited)
			collectObjectKeys(m, b.k8sSeen, b.visited)
			for k := range b.k8sSeen {
				entry.k8sKeys = append(entry.k8sKeys, k)
			}
		}
		if b.neededPlatforms[platformCloudFormation] {
			clear(b.cfnSeen)
			clear(b.visited)
			collectCFNTypes(m, b.cfnSeen, b.visited)
			for t := range b.cfnSeen {
				entry.cfnTypes = append(entry.cfnTypes, t)
			}
		}
	}
	b.unknownDocs = append(b.unknownDocs, entry)
}

func (b *docIndexBuilder) indexPlatformDoc(key string, pos int, m map[string]interface{}) {
	switch key {
	case platformTerraform:
		secs, types := extractTerraformDocFacts(m)
		for _, sec := range secs {
			b.tfSections[sec] = append(b.tfSections[sec], pos)
		}
		for _, tk := range types {
			b.tfTypes[tk] = append(b.tfTypes[tk], pos)
		}
	case platformKubernetes:
		if kind, ok := m["kind"].(string); ok && kind != "" {
			b.k8sExact[kind] = append(b.k8sExact[kind], pos)
			b.k8sLower[strings.ToLower(kind)] = append(b.k8sLower[strings.ToLower(kind)], pos)
		}
		clear(b.k8sSeen)
		clear(b.visited)
		collectObjectKeys(m, b.k8sSeen, b.visited)
		for k := range b.k8sSeen {
			b.k8sKeys[k] = append(b.k8sKeys[k], pos)
		}
	case platformCloudFormation:
		clear(b.cfnSeen)
		clear(b.visited)
		collectCFNTypes(m, b.cfnSeen, b.visited)
		for typ := range b.cfnSeen {
			b.cfnTypes[typ] = append(b.cfnTypes[typ], pos)
		}
	}
}

func extractTerraformDocFacts(doc map[string]interface{}) (sections []string, types []tfResourceKey) {
	for _, sec := range [...]string{tfSectionResource, dataRoot, tfSectionProvider} {
		raw, exists := doc[sec]
		if !exists {
			continue
		}
		m, ok := asStringMap(raw)
		if !ok {
			continue
		}
		sections = append(sections, sec)
		for typ := range m {
			if strings.HasPrefix(typ, "_") {
				continue
			}
			types = append(types, tfResourceKey{section: sec, typ: typ})
		}
	}
	for _, sec := range [...]string{tfSectionModule, tfSectionLocals, tfSectionVariable, tfSectionOutput, platformTerraform} {
		if _, exists := doc[sec]; exists {
			sections = append(sections, sec)
		}
	}
	return sections, types
}

func (b *docIndexBuilder) finish(platformTerms map[string][]*ast.Term) *docIndex {
	for i := range b.unknownDocs {
		b.appendUnknownEntry(&b.unknownDocs[i])
	}
	return &docIndex{
		platformTerms: platformTerms,
		unknownCount:  len(b.unknownDocs),
		tfSections:    b.tfSections,
		tfTypes:       b.tfTypes,
		tfIndexed:     b.neededPlatforms[platformTerraform],
		k8sExact:      b.k8sExact,
		k8sLower:      b.k8sLower,
		k8sKeys:       b.k8sKeys,
		k8sIndexed:    b.neededPlatforms[platformKubernetes],
		cfnTypes:      b.cfnTypes,
		cfnIndexed:    b.neededPlatforms[platformCloudFormation],
		subsets:       make(map[subsetCacheKey]ast.Value),
	}
}

func (b *docIndexBuilder) appendUnknownEntry(entry *unknownDocEntry) {
	if b.neededPlatforms[platformTerraform] {
		pos := b.bucketPos[platformTerraform]
		b.bucketPos[platformTerraform] = pos + 1
		for _, sec := range entry.tfSections {
			b.tfSections[sec] = append(b.tfSections[sec], pos)
		}
		for _, tk := range entry.tfTypes {
			b.tfTypes[tk] = append(b.tfTypes[tk], pos)
		}
	}
	if b.neededPlatforms[platformKubernetes] {
		pos := b.bucketPos[platformKubernetes]
		b.bucketPos[platformKubernetes] = pos + 1
		if entry.k8sKind != "" {
			b.k8sExact[entry.k8sKind] = append(b.k8sExact[entry.k8sKind], pos)
			b.k8sLower[strings.ToLower(entry.k8sKind)] = append(b.k8sLower[strings.ToLower(entry.k8sKind)], pos)
		}
		for _, k := range entry.k8sKeys {
			b.k8sKeys[k] = append(b.k8sKeys[k], pos)
		}
	}
	if b.neededPlatforms[platformCloudFormation] {
		pos := b.bucketPos[platformCloudFormation]
		b.bucketPos[platformCloudFormation] = pos + 1
		for _, typ := range entry.cfnTypes {
			b.cfnTypes[typ] = append(b.cfnTypes[typ], pos)
		}
	}
}

func markNodeVisited(visited map[nodeVisitKey]struct{}, ptr uintptr, n int) bool {
	if ptr == 0 || visited == nil {
		return false
	}
	k := nodeVisitKey{ptr: ptr, n: n}
	if _, seen := visited[k]; seen {
		return true
	}
	visited[k] = struct{}{}
	return false
}

func collectObjectKeys(node interface{}, seen map[string]struct{}, visited map[nodeVisitKey]struct{}) {
	if v, ok := asStringMap(node); ok {
		if markNodeVisited(visited, reflect.ValueOf(v).Pointer(), -1) {
			return
		}
		for k, child := range v {
			if k != "" && k[0] != '_' {
				seen[k] = struct{}{}
			}
			collectObjectKeys(child, seen, visited)
		}
		return
	}
	if v, ok := node.([]interface{}); ok {
		if markNodeVisited(visited, reflect.ValueOf(v).Pointer(), len(v)) {
			return
		}
		for _, elem := range v {
			collectObjectKeys(elem, seen, visited)
		}
	}
}

func collectCFNTypes(node interface{}, seen map[string]struct{}, visited map[nodeVisitKey]struct{}) {
	if v, ok := asStringMap(node); ok {
		if markNodeVisited(visited, reflect.ValueOf(v).Pointer(), -1) {
			return
		}
		if t, ok := v["Type"].(string); ok && t != "" {
			seen[t] = struct{}{}
		}
		for _, child := range v {
			collectCFNTypes(child, seen, visited)
		}
		return
	}
	if v, ok := node.([]interface{}); ok {
		if markNodeVisited(visited, reflect.ValueOf(v).Pointer(), len(v)) {
			return
		}
		for _, elem := range v {
			collectCFNTypes(elem, seen, visited)
		}
	}
}

// ruleDocFilter describes a conservative, provably sound prefilter derived from
// a rule's AST.
type ruleDocFilter struct {
	constrained bool
	canSubset   bool
	platform    string

	tfPreds         []tfResourceKey
	k8sExact        []string
	k8sLower        []string
	k8sKeyConjuncts [][]string
	cfnTypes        []string

	cacheKey string
}

// resolve returns (subsetPayload, subsetKey, skip). When skip is true, the rule
// is mathematically guaranteed to produce zero findings against idx. When skip
// is false and subsetPayload != nil, evaluating against subsetPayload produces
// the exact same results as evaluating against the full platform payload.
func (f *ruleDocFilter) resolve(idx *docIndex) (subsetPayload ast.Value, subsetKey string, skip bool) {
	if idx == nil || !f.constrained {
		return nil, "", false
	}
	pTerms := idx.platformTerms[f.platform]
	if len(pTerms) == 0 {
		return nil, "", true
	}

	matched, effectiveKey, indexed := f.matchDocs(idx)
	if !indexed {
		return nil, "", false
	}
	if len(matched) == 0 {
		return nil, "", true
	}
	if !f.canSubset || len(matched) >= len(pTerms) {
		return nil, "", false
	}
	return idx.getOrBuildSubset(f.platform, effectiveKey, pTerms, matched), effectiveKey, false
}

func (f *ruleDocFilter) matchDocs(idx *docIndex) (matched []int, effectiveKey string, ok bool) {
	switch f.platform {
	case platformTerraform:
		if !idx.tfIndexed {
			return nil, "", false
		}
		return idx.matchTerraform(f.tfPreds), f.cacheKey, true
	case platformKubernetes:
		if !idx.k8sIndexed {
			return nil, "", false
		}
		if len(f.k8sExact) > 0 || len(f.k8sLower) > 0 {
			return idx.matchKubernetes(f.k8sExact, f.k8sLower), f.cacheKey, true
		}
		if len(f.k8sKeyConjuncts) > 0 {
			m, k := idx.matchKubernetesKeyConjuncts(f.k8sKeyConjuncts)
			return m, k, true
		}
		return nil, "", false
	case platformCloudFormation:
		if !idx.cfnIndexed {
			return nil, "", false
		}
		return idx.matchCloudFormation(f.cfnTypes), f.cacheKey, true
	default:
		return nil, "", false
	}
}

func (idx *docIndex) getOrBuildSubset(platform, key string, pTerms []*ast.Term, matched []int) ast.Value {
	ck := subsetCacheKey{platform: platform, key: key}
	idx.mu.Lock()
	if cached, ok := idx.subsets[ck]; ok {
		idx.mu.Unlock()
		return cached
	}
	idx.mu.Unlock()

	subTerms := make([]*ast.Term, len(matched))
	for i, pos := range matched {
		subTerms[i] = pTerms[pos]
	}
	pv := assembleDocumentPayload(subTerms)

	idx.mu.Lock()
	if existing, ok := idx.subsets[ck]; ok {
		idx.mu.Unlock()
		return existing
	}
	idx.subsets[ck] = pv
	idx.mu.Unlock()
	return pv
}

func (idx *docIndex) matchKubernetesKeyConjuncts(conjuncts [][]string) (best []int, bestKey string) {
	bestLen := -1
	for _, group := range conjuncts {
		var lists [][]int
		for _, k := range group {
			if l := idx.k8sKeys[k]; len(l) > 0 {
				lists = append(lists, l)
			}
		}
		m := unionSortedInts(lists)
		if len(m) == 0 {
			return nil, ""
		}
		if bestLen < 0 || len(m) < bestLen {
			best = m
			bestLen = len(m)
			bestKey = "k:" + strings.Join(group, ",")
		}
	}
	return best, bestKey
}

func (idx *docIndex) matchTerraform(preds []tfResourceKey) []int {
	if len(preds) == 1 {
		p := preds[0]
		if p.typ != "" {
			return idx.tfTypes[p]
		}
		return idx.tfSections[p.section]
	}
	var lists [][]int
	for _, p := range preds {
		var l []int
		if p.typ != "" {
			l = idx.tfTypes[p]
		} else {
			l = idx.tfSections[p.section]
		}
		if len(l) > 0 {
			lists = append(lists, l)
		}
	}
	return unionSortedInts(lists)
}

func (idx *docIndex) matchKubernetes(exact, lower []string) []int {
	if len(exact) == 1 && len(lower) == 0 {
		return idx.k8sExact[exact[0]]
	}
	if len(lower) == 1 && len(exact) == 0 {
		return idx.k8sLower[lower[0]]
	}
	var lists [][]int
	for _, k := range exact {
		if l := idx.k8sExact[k]; len(l) > 0 {
			lists = append(lists, l)
		}
	}
	for _, k := range lower {
		if l := idx.k8sLower[k]; len(l) > 0 {
			lists = append(lists, l)
		}
	}
	return unionSortedInts(lists)
}

func (idx *docIndex) matchCloudFormation(types []string) []int {
	if len(types) == 1 {
		return idx.cfnTypes[types[0]]
	}
	var lists [][]int
	for _, t := range types {
		if l := idx.cfnTypes[t]; len(l) > 0 {
			lists = append(lists, l)
		}
	}
	return unionSortedInts(lists)
}

func unionSortedInts(lists [][]int) []int {
	if len(lists) == 0 {
		return nil
	}
	if len(lists) == 1 {
		return lists[0]
	}
	total := 0
	for _, l := range lists {
		total += len(l)
	}
	out := make([]int, 0, total)
	for _, l := range lists {
		out = append(out, l...)
	}
	sort.Ints(out)
	w := 1
	for i := 1; i < len(out); i++ {
		if out[i] != out[w-1] {
			out[w] = out[i]
			w++
		}
	}
	return out[:w]
}

