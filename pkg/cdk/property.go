/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2026 Datadog, Inc.
 */
package cdk

import (
	"bytes"
	"strings"
)

// propertyLine returns the line where the call at line and col (one-based;
// col 0 is the start of the line) writes property, or 0. The props are an
// object literal argument, as in TypeScript, Go or C# (bucketName: or
// BucketName =), or keyword arguments, as in Python (bucket_name=). Names match
// whatever their case and underscores. A property the call does not write
// itself, through a variable or a spread, is not found.
func propertyLine(data []byte, ext string, line, col int, property string) int {
	s := newScanner(data, ext == ".py")
	if !s.seek(line, col) || !s.toCall() {
		return 0
	}
	want := normalize(property)
	// open holds the brackets the scanner is in, from the call's own "(".
	open := []byte{'('}
	s.pos++
	for s.pos < len(s.data) && len(open) > 0 {
		if s.skipTrivia() {
			continue
		}
		switch c := s.data[s.pos]; c {
		case '(', '{', '[':
			open = append(open, c)
			s.pos++
		case ')', '}', ']':
			open = open[:len(open)-1]
			s.pos++
		default:
			if line := s.key(open); line > 0 && normalize(s.last) == want {
				return line
			}
		}
	}
	return 0
}

// keyAt reports whether a name at the brackets open can be a key of the props:
// directly in an object literal argument, or a keyword argument in Python.
func keyAt(open []byte, python bool) bool {
	if python {
		return len(open) == 1
	}
	return len(open) == 2 && open[1] == '{'
}

func normalize(name string) string {
	return strings.ToLower(strings.ReplaceAll(name, "_", ""))
}

func isIdentStart(c byte) bool {
	return c == '_' || c == '$' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func isIdent(c byte) bool { return isIdentStart(c) || c >= '0' && c <= '9' }

// scanner walks source code, skipping strings and comments, and counts lines.
type scanner struct {
	data   []byte
	python bool
	pos    int
	line   int
	// last is the name or string key last read.
	last string
}

func newScanner(data []byte, python bool) *scanner {
	return &scanner{data: data, python: python, line: 1}
}

// key reads the name or string at the scanner and returns its line when it is
// a key of the props, or 0. Anything else is skipped one byte at a time.
func (s *scanner) key(open []byte) int {
	line := s.line
	switch c := s.data[s.pos]; {
	case c == '"' || c == '\'' || c == '`':
		s.last = s.str()
	case isIdentStart(c):
		s.last = s.ident()
	default:
		s.pos++
		return 0
	}
	if keyAt(open, s.python) && s.assigns() {
		return line
	}
	return 0
}

// seek moves to line and col; a column past the end of the line is refused.
func (s *scanner) seek(line, col int) bool {
	for s.line < line {
		i := bytes.IndexByte(s.data[s.pos:], '\n')
		if i < 0 {
			return false
		}
		s.pos += i + 1
		s.line++
	}
	if col > 1 {
		end := bytes.IndexByte(s.data[s.pos:], '\n')
		if end < 0 {
			end = len(s.data) - s.pos
		}
		if col-1 > end {
			return false
		}
		s.pos += col - 1
	}
	return s.pos < len(s.data)
}

// toCall moves to the "(" of the call, which comes before any statement ends.
func (s *scanner) toCall() bool {
	for s.pos < len(s.data) {
		if s.skipTrivia() {
			continue
		}
		switch s.data[s.pos] {
		case '(':
			return true
		case ';', '{', '}', ')':
			return false
		case '"', '\'', '`':
			s.str()
		default:
			s.pos++
		}
	}
	return false
}

// skipTrivia skips one run of white space or one comment, and reports whether it did.
func (s *scanner) skipTrivia() bool {
	switch s.data[s.pos] {
	case '\n':
		s.line++
		s.pos++
	case ' ', '\t', '\r':
		s.pos++
	default:
		return s.skipComment()
	}
	return true
}

func (s *scanner) skipComment() bool {
	c := s.data[s.pos]
	switch {
	case s.python && c == '#', !s.python && c == '/' && s.next() == '/':
		s.skipLine()
	case !s.python && c == '/' && s.next() == '*':
		s.pos += 2
		for s.pos < len(s.data) && (s.data[s.pos] != '*' || s.next() != '/') {
			s.advance()
		}
		s.pos += 2
	default:
		return false
	}
	return true
}

func (s *scanner) next() byte {
	if s.pos+1 < len(s.data) {
		return s.data[s.pos+1]
	}
	return 0
}

func (s *scanner) advance() {
	if s.data[s.pos] == '\n' {
		s.line++
	}
	s.pos++
}

func (s *scanner) skipLine() {
	for s.pos < len(s.data) && s.data[s.pos] != '\n' {
		s.pos++
	}
}

// str reads a quoted string and returns its content.
func (s *scanner) str() string {
	quote := s.data[s.pos]
	s.pos++
	start := s.pos
	for s.pos < len(s.data) && s.data[s.pos] != quote {
		if s.data[s.pos] == '\\' {
			s.pos++
		}
		if s.pos < len(s.data) {
			s.advance()
		}
	}
	end := min(s.pos, len(s.data))
	s.pos++
	return string(s.data[start:end])
}

func (s *scanner) ident() string {
	start := s.pos
	for s.pos < len(s.data) && isIdent(s.data[s.pos]) {
		s.pos++
	}
	return string(s.data[start:s.pos])
}

// assigns reports whether the name just read is followed by ":" or "=", as a
// key or a keyword argument, rather than "==", "=>" or "::".
func (s *scanner) assigns() bool {
	i := s.pos
	for i < len(s.data) && (s.data[i] == ' ' || s.data[i] == '\t') {
		i++
	}
	if i+1 >= len(s.data) {
		return false
	}
	c, n := s.data[i], s.data[i+1]
	return c == ':' && n != ':' || c == '=' && n != '=' && n != '>'
}
