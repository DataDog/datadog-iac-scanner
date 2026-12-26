/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package config

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/zclconf/go-cty/cty"
)

// pathMarks are the marks of a value by the key of the path they mark
// (pathKey). A lookup at a path and its ancestors costs the depth of the path,
// where a scan of the marks of a value costs their number, which grows with
// the value: the tracer marks every attribute an instance reads.
type pathMarks map[string]cty.ValueMarks

func indexMarks(marks []cty.PathValueMarks) pathMarks {
	idx := make(pathMarks, len(marks))
	for _, m := range marks {
		k := pathKey(m.Path)
		if have, ok := idx[k]; ok {
			idx[k] = cty.NewValueMarks(have, m.Marks)
			continue
		}
		idx[k] = m.Marks
	}
	return idx
}

// pathKey is a key of p: two paths have the same key when cty.Path.Equals
// holds, which compares index keys with RawEquals.
func pathKey(p cty.Path) string {
	var b strings.Builder
	for _, s := range p {
		writeStep(&b, s)
	}
	return b.String()
}

func writeStep(b *strings.Builder, s cty.PathStep) {
	switch s := s.(type) {
	case cty.GetAttrStep:
		b.WriteString(".")
		b.WriteString(strconv.Quote(s.Name))
	case cty.IndexStep:
		b.WriteString("[")
		b.WriteString(indexKey(s.Key))
		b.WriteString("]")
	default:
		b.WriteString("?")
	}
}

func indexKey(k cty.Value) string {
	switch {
	case !k.IsKnown() || k.IsNull() || k.IsMarked():
		return fmt.Sprintf("%#v", k)
	case k.Type() == cty.String:
		return strconv.Quote(k.AsString())
	case k.Type() == cty.Number:
		if i, acc := k.AsBigFloat().Int64(); acc == 0 {
			return strconv.FormatInt(i, 10)
		}
		return k.AsBigFloat().Text('g', -1)
	}
	return fmt.Sprintf("%#v", k)
}

// along calls f with the marks at p and at each of its ancestors, the root
// first.
func (idx pathMarks) along(p cty.Path, f func(cty.ValueMarks)) {
	if len(idx) == 0 {
		return
	}
	var b strings.Builder
	if m, ok := idx[""]; ok {
		f(m)
	}
	for _, s := range p {
		writeStep(&b, s)
		if m, ok := idx[b.String()]; ok {
			f(m)
		}
	}
}

// refsAt returns the refs the marks give the value at p or one of its
// ancestors.
func (idx pathMarks) refsAt(p cty.Path) []ref {
	var out []ref
	idx.along(p, func(ms cty.ValueMarks) {
		for mark := range ms {
			if r, ok := mark.(ref); ok {
				out = append(out, r)
			}
		}
	})
	return out
}

// openAt reports whether the marks give the value at p, or one of its
// ancestors, the open mark.
func (idx pathMarks) openAt(p cty.Path) bool {
	open := false
	idx.along(p, func(ms cty.ValueMarks) { open = open || ms.Has(openMark{}) })
	return open
}

// markWithPaths is v.MarkWithPaths(marks), in one walk of v: cty's compares
// every path of v with every path of marks.
func markWithPaths(v cty.Value, marks []cty.PathValueMarks) cty.Value {
	if len(marks) == 0 {
		return v
	}
	idx := indexMarks(marks)
	out, _ := cty.TransformWithTransformer(v, markTransformer{idx})
	return out
}

type markTransformer struct{ idx pathMarks }

func (markTransformer) Enter(_ cty.Path, v cty.Value) (cty.Value, error) { return v, nil }

func (t markTransformer) Exit(p cty.Path, v cty.Value) (cty.Value, error) {
	if m, ok := t.idx[pathKey(p)]; ok {
		return v.WithMarks(m), nil
	}
	return v, nil
}
