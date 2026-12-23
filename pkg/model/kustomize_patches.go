package model

import (
	"slices"
	"strings"
)

// KustomizePatchStepKind is what a step of a patched path picks.
type KustomizePatchStepKind int

const (
	// PatchKey picks a mapping key.
	PatchKey KustomizePatchStepKind = iota
	// PatchIndex picks a list element by position.
	PatchIndex
	// PatchName picks a list element by the value of its name field.
	PatchName
	// PatchAnyElement picks a list element that cannot be told apart: one a
	// JSON patch appends, one a strategic merge patch writes without a name,
	// or one a search key selects by another field, its Key.
	PatchAnyElement
	// PatchNumber is a JSON patch token that is a number: a list position or
	// a mapping key, depending on what the object holds there.
	PatchNumber
	// PatchElement picks a list element known both by its position and by
	// its name in the rendered object.
	PatchElement
)

// KustomizePatchStep is one step of a path in a rendered object.
type KustomizePatchStep struct {
	Kind KustomizePatchStepKind
	// Key is the mapping key, the name of a PatchName or PatchElement
	// element, the token of a PatchNumber step, or the field a search key
	// selects a PatchAnyElement element by.
	Key string
	// Index is the position of a PatchIndex, PatchNumber or PatchElement
	// step.
	Index int
}

// KustomizePatchNodeKind is how a patch writes the value at a node's path.
type KustomizePatchNodeKind int

const (
	// PatchMerge is a mapping whose fields merge into the object's: only the
	// nodes below it are written.
	PatchMerge KustomizePatchNodeKind = iota
	// PatchSet sets the value at the path as a whole: a scalar, a list, an
	// empty mapping, or any node of a value a JSON patch adds or replaces.
	PatchSet
	// PatchOpaque may change anything at or below its path, at no line that
	// holds the result: a deletion, a move or copy, or a strategic merge
	// directive.
	PatchOpaque
)

// KustomizePatchNode is a node a patch provably applied to an object writes.
type KustomizePatchNode struct {
	Path []KustomizePatchStep
	Kind KustomizePatchNodeKind
	// Group tells apart the patches that write an object, in no particular
	// order: one strategic merge document, or one JSON patch operation.
	Group int
	// File is the canonical path of the file holding the node, a key of
	// KustomizePatches.Sources, and Line its 1-based line there, 0 when
	// unknown.
	File string
	Line int
	// Overlay is set when an overlay of the object declares the patch: the
	// render root's kustomization, or one between it and the kustomization
	// that lists the object's source. Its findings are reported where they
	// are written, not at the root's entry loading the source: the overlay is
	// what a fix edits. The source's own kustomization is part of what the
	// root loads, as a module body is, and its patches are reported at the
	// entry, as the source's fields are.
	Overlay bool
}

// KustomizePatchSource is a file holding patches, as a kustomization declares
// it: by the file itself or by a link to it, which are two sources of one
// content, so that the scan's scope judges each declaration.
type KustomizePatchSource struct {
	Lines []string
	// Path is the name findings are reported under, set once the file is known
	// to be in the scan's scope; "" until then, and the file's nodes give no
	// location.
	Path string
	// Comments are the file's dd-iac-scan comments, those of the patches it
	// embeds included.
	Comments *FileComments
	// Embedded are the patches the file holds as text, as a kustomization
	// holds an inline patch in a literal block scalar.
	Embedded []KustomizePatchText
}

// KustomizePatchText is a patch embedded in a file as text: line n of Text is
// line Offset+n of the file.
type KustomizePatchText struct {
	Offset int
	Text   string
	// Unread is set when its comments could not be read: its lines give no
	// location.
	Unread bool
}

// Locates reports whether line of the file can locate a finding: it is not in
// a patch the file holds whose comments could not be read.
func (s *KustomizePatchSource) Locates(line int) bool {
	for _, text := range s.Embedded {
		if text.Unread && line > text.Offset && line <= text.Offset+strings.Count(text.Text, "\n")+1 {
			return false
		}
	}
	return true
}

// KustomizePatches are the nodes the patches applied to an object write. A
// node the object's source holds and no patch writes keeps the source's line;
// one a single patch writes is reported on that patch's line.
type KustomizePatches struct {
	Nodes []KustomizePatchNode
	// Reordered are the lists in which a patch may have moved elements,
	// inserting, removing or merging them by name: a position in them is
	// neither the source's nor a patch's, except in the patch that wrote it.
	Reordered []KustomizePatchList
	// Sources are the files the nodes are in, shared by a render's objects.
	Sources map[string]*KustomizePatchSource
}

// KustomizePatchList is a list a patch of Group may have reordered.
type KustomizePatchList struct {
	Path  []KustomizePatchStep
	Group int
}

// KustomizePatchVerdict says where a finding at a path in a patched object is.
type KustomizePatchVerdict int

const (
	// PatchUntouched: no patch writes the path, above or below it; the
	// source holds it, if anything does.
	PatchUntouched KustomizePatchVerdict = iota
	// PatchBelow: patches merge fields below the path; the source holds it if
	// it is written there, else the patch node returned, if any.
	PatchBelow
	// PatchWritten: one patch sets the value at the path, at the node
	// returned.
	PatchWritten
	// PatchUnknown: the path may be written by several patches, at no line,
	// or at a position a patch moved: only the object's start is known.
	PatchUnknown
)

type pathRelation int

const (
	relDisjoint pathRelation = iota
	relEqual
	// relAbove: the first path is above the second.
	relAbove
	// relBelow: the first path is below the second.
	relBelow
	relUnknown
)

// Locate returns where a finding at path q of the object is.
func (p *KustomizePatches) Locate(q []KustomizePatchStep) (KustomizePatchVerdict, *KustomizePatchNode) {
	if p == nil {
		return PatchUntouched, nil
	}
	if p.movesPosition(q) {
		return PatchUnknown, nil
	}
	sets, merges, touching, known := p.touching(q)
	if !known {
		return PatchUnknown, nil
	}
	switch {
	case len(touching) == 0:
		return PatchUntouched, nil
	case len(sets) > 0:
		return written(q, sets, touching)
	}
	if one := singleGroup(touching); one && len(merges) == 1 && merges[0].Line > 0 {
		return PatchBelow, merges[0]
	}
	return PatchBelow, nil
}

// WritesElement reports whether a patch writes, in the list at parent, an
// element named name: a list the source document may not hold.
func (p *KustomizePatches) WritesElement(parent []KustomizePatchStep, name string) bool {
	if p == nil {
		return false
	}
	return slices.ContainsFunc(p.Nodes, func(n KustomizePatchNode) bool {
		if len(n.Path) <= len(parent) || relate(parent, n.Path[:len(parent)]) != relEqual {
			return false
		}
		step := n.Path[len(parent)]
		return (step.Kind == PatchElement || step.Kind == PatchName) && step.Key == name
	})
}

// touching returns the nodes that touch q: those that set it or a value
// holding it, merge into it, or write below it, and of them those that set
// and those that merge into q itself. known is false when a node may touch q
// or not, or touches it at no line.
func (p *KustomizePatches) touching(q []KustomizePatchStep) (sets, merges, touching []*KustomizePatchNode, known bool) {
	for i := range p.Nodes {
		n := &p.Nodes[i]
		rel := relate(q, n.Path)
		switch {
		case rel == relDisjoint:
			continue
		case rel == relUnknown || n.Kind == PatchOpaque:
			return nil, nil, nil, false
		case rel == relBelow && n.Kind == PatchMerge:
			// The fields below q other nodes write, if any, are its own.
			continue
		}
		touching = append(touching, n)
		switch {
		case n.Kind == PatchSet && (rel == relEqual || rel == relBelow):
			sets = append(sets, n)
		case n.Kind == PatchMerge && rel == relEqual:
			merges = append(merges, n)
		}
	}
	return sets, merges, touching, true
}

// written returns the node that sets q when one patch alone touches it.
func written(q []KustomizePatchStep, sets, touching []*KustomizePatchNode) (KustomizePatchVerdict, *KustomizePatchNode) {
	if !singleGroup(touching) {
		return PatchUnknown, nil
	}
	for _, n := range sets {
		if relate(q, n.Path) == relEqual && n.Line > 0 {
			return PatchWritten, n
		}
	}
	// Set as part of a value whose node for q is unknown, such as a field
	// missing from the value a patch sets.
	return PatchUnknown, nil
}

func singleGroup(nodes []*KustomizePatchNode) bool {
	for _, n := range nodes {
		if n.Group != nodes[0].Group {
			return false
		}
	}
	return true
}

// movesPosition reports whether q picks an element by position in a list a
// patch may have reordered, other than the one that writes q itself.
func (p *KustomizePatches) movesPosition(q []KustomizePatchStep) bool {
	for i, step := range q {
		if step.Kind != PatchIndex {
			continue
		}
		for _, list := range p.Reordered {
			// A list above or below q[:i] holds another of q's steps.
			switch relate(q[:i], list.Path) {
			case relEqual:
				if !p.writesOnly(q, i, list.Group) {
					return true
				}
			case relUnknown:
				return true
			}
		}
	}
	return false
}

// Overlaps reports whether paths a and b may pick the same node, or one a
// node above the other.
func Overlaps(a, b []KustomizePatchStep) bool {
	return relate(a, b) != relDisjoint
}

// Reorders reports whether a patch may have moved the elements of the list at
// path.
func (p *KustomizePatches) Reorders(path []KustomizePatchStep) bool {
	for _, list := range p.Reordered {
		if relate(path, list.Path) != relDisjoint {
			return true
		}
	}
	return false
}

// writesOnly reports whether every node touching q is of group, and one of
// them writes the element q picks at step at, or below it: a merge into what
// holds the list, which the patch writes on its way to another element, does
// not tell where the element q picks went.
func (p *KustomizePatches) writesOnly(q []KustomizePatchStep, at, group int) bool {
	found := false
	for i := range p.Nodes {
		n := &p.Nodes[i]
		if relate(q, n.Path) == relDisjoint {
			continue
		}
		if n.Group != group {
			return false
		}
		found = found || len(n.Path) > at
	}
	return found
}

// relate compares path a to path b step by step. Past two steps that may
// pick the same element or not, a later one that picks different nodes still
// tells the paths apart. Past a key against an element, the later steps may
// not line up: a search key leaves out a list's positions.
func relate(a, b []KustomizePatchStep) pathRelation {
	for i := 0; i < len(a) && i < len(b); i++ {
		switch r := relateStep(a[i], b[i]); r {
		case relEqual:
		case relUnknown:
			for j := i; j < len(a) && j < len(b); j++ {
				switch relateStep(a[j], b[j]) {
				case relDisjoint:
					return relDisjoint
				case relUnknown:
					if keyAgainstElement(a[j], b[j]) || writesSelector(a, b, j) || writesSelector(b, a, j) {
						return relUnknown
					}
				}
			}
			return r
		default:
			return r
		}
	}
	switch {
	case len(a) == len(b):
		return relEqual
	case len(a) < len(b):
		return relAbove
	}
	return relBelow
}

// relateStep compares two steps at the same depth: equal, disjoint, or
// unknown when they may pick the same node or not.
// writesSelector reports whether path b goes, past step at, through the field
// path a selects the element at that step by: the element b picks may then be
// another than the one a picks.
func writesSelector(a, b []KustomizePatchStep, at int) bool {
	return a[at].Kind == PatchAnyElement && a[at].Key != "" && at+1 < len(b) && b[at+1] == KustomizePatchStep{Key: a[at].Key}
}

// keyAgainstElement reports whether one of two steps that may pick the same
// node or not is a key: the other picks a list element.
func keyAgainstElement(a, b KustomizePatchStep) bool {
	return a.Kind == PatchKey || b.Kind == PatchKey
}

func relateStep(a, b KustomizePatchStep) pathRelation {
	if a.Kind == PatchNumber || a.Kind == PatchElement && b.Kind != PatchNumber {
		a, b = b, a
	}
	switch {
	case b.Kind == PatchNumber:
		return relateNumber(a, b)
	case b.Kind == PatchElement:
		return relateElement(a, b)
	case a.Kind != b.Kind || a.Kind == PatchAnyElement:
		// Elements picked differently, or a key against an element.
		return relUnknown
	case a.Kind == PatchIndex:
		return equalOr(a.Index == b.Index)
	}
	return equalOr(a.Key == b.Key)
}

// relateNumber compares step a to a JSON patch number token b. A key other
// than the number may still be the same node: the token may be a position in
// a list a search key leaves out.
func relateNumber(a, b KustomizePatchStep) pathRelation {
	switch a.Kind {
	case PatchNumber:
		return equalOr(a.Key == b.Key)
	case PatchKey:
		if a.Key == b.Key {
			return relEqual
		}
		return relUnknown
	case PatchIndex, PatchElement:
		// The JSON patch library reads a position as a number: 01 is 1.
		return equalOr(a.Index == b.Index)
	}
	return relUnknown
}

// relateElement compares step a to an element b known by position and name.
func relateElement(a, b KustomizePatchStep) pathRelation {
	switch a.Kind {
	case PatchIndex:
		return equalOr(a.Index == b.Index)
	case PatchName:
		return equalOr(a.Key == b.Key)
	case PatchElement:
		return equalOr(a.Index == b.Index && a.Key == b.Key)
	}
	return relUnknown
}

func equalOr(equal bool) pathRelation {
	if equal {
		return relEqual
	}
	return relDisjoint
}
