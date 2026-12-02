/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package unknownval

import "bytes"

// SanitizeSource replaces, in configuration text, the three runes that mean
// sentinel text (U+E000, U+E001, U+E002) with U+FFFD, so user text can never be
// read as an unresolved value. It replaces the UTF-8 encodings and the escape
// sequences HCL and JSON accept for them (, \UE0000E001). Every
// replacement has the same length, so byte offsets and ranges are unchanged.
//
// src is returned as it is, without a copy, when it holds none of them. It does
// not depend on Enabled.
func SanitizeSource(src []byte) []byte {
	// Fast path: no UTF-8 lead byte of U+E000..U+E002 (0xEE) and no escape.
	if bytes.IndexByte(src, 0xEE) < 0 && bytes.IndexByte(src, '\\') < 0 {
		return src
	}
	out := src
	copied := false
	set := func(i int, repl []byte) {
		if !copied {
			out = append([]byte(nil), src...)
			copied = true
		}
		copy(out[i:], repl)
	}
	for i := 0; i < len(src); {
		switch {
		case src[i] == 0xEE && i+2 < len(src) && src[i+1] == 0x80 && src[i+2] >= 0x80 && src[i+2] <= 0x82:
			set(i, fffdUTF8[:])
			i += 3
		case src[i] == '\\' && i+1 < len(src) && src[i+1] == '\\':
			// An escaped backslash: the text after it is not an escape.
			i += 2
		case src[i] == '\\' && i+6 <= len(src) && src[i+1] == 'u' && isSentinelHex(src[i+2:i+6], "E00"):
			set(i+2, []byte("FFFD"))
			i += 6
		case src[i] == '\\' && i+10 <= len(src) && src[i+1] == 'U' && isSentinelHex(src[i+2:i+10], "0000E00"):
			set(i+2+4, []byte("FFFD"))
			i += 10
		default:
			i++
		}
	}
	return out
}

var fffdUTF8 = [3]byte{0xEF, 0xBF, 0xBD}

// isSentinelHex reports whether the hex digits b are prefix followed by 0, 1
// or 2 (case-insensitive): an escape for one of the three runes.
func isSentinelHex(b []byte, prefix string) bool {
	if len(b) < len(prefix)+1 || !bytes.EqualFold(b[:len(prefix)], []byte(prefix)) {
		return false
	}
	last := b[len(b)-1]
	return last == '0' || last == '1' || last == '2'
}
