// Copyright 2026 Quantum Pipes Technologies, LLC
// SPDX-License-Identifier: Apache-2.0

package capsule

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Float-typed field paths from CPS Section 2.3 and Algorithm 2.
// These must always serialize with at least one decimal place.
var floatPaths = map[string]bool{
	"reasoning.confidence":          true,
	"reasoning.options.feasibility": true,
	"reasoning.options.score":       true,
}

// isFloatPath checks whether a JSON path corresponds to a CPS float-typed field.
// Array indices are stripped before matching, so "reasoning.options.2.feasibility"
// matches "reasoning.options.feasibility".
func isFloatPath(path string) bool {
	if floatPaths[path] {
		return true
	}
	parts := strings.Split(path, ".")
	filtered := make([]string, 0, len(parts))
	for _, p := range parts {
		if _, err := strconv.Atoi(p); err != nil {
			filtered = append(filtered, p)
		}
	}
	return floatPaths[strings.Join(filtered, ".")]
}

// Canonicalize produces the CPS canonical JSON string from a capsule dict.
// Returns empty string if canonicalization fails (for example on NaN, Infinity,
// invalid JSON numbers, or unpaired UTF-16 surrogates) so callers fail closed.
//
// The input map MUST have been decoded with json.Decoder.UseNumber() so that
// the integer/float distinction is preserved via json.Number values.
func Canonicalize(capsuleDict map[string]any) string {
	out, err := CanonicalizeStrict(capsuleDict)
	if err != nil {
		return ""
	}
	return out
}

// CanonicalizeStrict produces the CPS canonical JSON string from a capsule dict
// and returns an error on any non-canonical or unsafe input.
//
// Rules (CPS Section 2, RFC 8259, RFC 8785):
//   - Keys sorted lexicographically by Unicode code point, recursively
//   - Zero whitespace (no spaces after : or ,)
//   - RFC 8259 short escapes for \b, \t, \n, \f, \r, \", \\; \u00xx for other < 0x20
//   - Solidus (/) is not escaped
//   - Literal UTF-8 for non-ASCII characters; invalid UTF-8 and surrogates rejected
//   - Strict RFC 8259 json.Number validation; NaN/Infinity/leading zeros rejected
//   - Float-typed fields always include a decimal point or exponent
//   - Array element order preserved
func CanonicalizeStrict(capsuleDict map[string]any) (string, error) {
	return canonicalValueStrict(capsuleDict, "")
}

func canonicalValueStrict(v any, path string) (string, error) {
	switch val := v.(type) {
	case nil:
		return "null", nil
	case bool:
		if val {
			return "true", nil
		}
		return "false", nil
	case string:
		return escapeStringStrict(val)
	case json.Number:
		return canonicalNumberStrict(val, path)
	case float64:
		if math.IsNaN(val) || math.IsInf(val, 0) {
			return "", fmt.Errorf("non-finite float at %q is not valid JSON", path)
		}
		if val == 0 {
			val = 0
		}
		return formatFloatCanonical(val), nil
	case int:
		return strconv.Itoa(val), nil
	case int64:
		return strconv.FormatInt(val, 10), nil
	case map[string]any:
		return canonicalObjectStrict(val, path)
	case []any:
		return canonicalArrayStrict(val, path)
	default:
		return "", fmt.Errorf("unsupported value type %T at %q", v, path)
	}
}

// isValidJSONNumber verifies strict RFC 8259 Section 6 JSON number syntax.
// Rejects NaN, Infinity, leading plus, leading zeros, and bare decimal points.
func isValidJSONNumber(s string) bool {
	if len(s) == 0 {
		return false
	}
	i := 0
	if s[i] == '-' {
		i++
		if i >= len(s) {
			return false
		}
	}
	if s[i] == '0' {
		i++
	} else if s[i] >= '1' && s[i] <= '9' {
		i++
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
	} else {
		return false
	}
	if i < len(s) && s[i] == '.' {
		i++
		if i >= len(s) || s[i] < '0' || s[i] > '9' {
			return false
		}
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
	}
	if i < len(s) && (s[i] == 'e' || s[i] == 'E') {
		i++
		if i < len(s) && (s[i] == '+' || s[i] == '-') {
			i++
		}
		if i >= len(s) || s[i] < '0' || s[i] > '9' {
			return false
		}
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
	}
	return i == len(s)
}

func formatFloatCanonical(f float64) string {
	if f == 0 {
		return "0.0"
	}
	abs := math.Abs(f)
	var out string
	if abs < 1e-4 || abs >= 1e16 {
		out = strconv.FormatFloat(f, 'e', -1, 64)
	} else {
		out = strconv.FormatFloat(f, 'f', -1, 64)
	}
	if !strings.ContainsAny(out, ".e") {
		out += ".0"
	}
	return out
}

func canonicalNumberStrict(n json.Number, path string) (string, error) {
	s := n.String()
	if !isValidJSONNumber(s) {
		return "", fmt.Errorf("invalid JSON number %q at %q", s, path)
	}
	if isFloatPath(path) {
		f, err := strconv.ParseFloat(s, 64)
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return "", fmt.Errorf("non-finite or unparseable float %q at %q", s, path)
		}
		if f == 0 {
			f = 0
		}
		return formatFloatCanonical(f), nil
	}
	if !strings.ContainsAny(s, ".eE") {
		i, err := strconv.ParseInt(s, 10, 64)
		if err == nil {
			if i == 0 {
				return "0", nil
			}
			return strconv.FormatInt(i, 10), nil
		}
		if s == "-0" {
			return "0", nil
		}
		return s, nil
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
		return "", fmt.Errorf("non-finite or unparseable number %q at %q", s, path)
	}
	if f == 0 {
		f = 0
	}
	return formatFloatCanonical(f), nil
}

func canonicalObjectStrict(m map[string]any, path string) (string, error) {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var buf bytes.Buffer
	buf.WriteByte('{')
	for i, k := range keys {
		if i > 0 {
			buf.WriteByte(',')
		}
		ek, err := escapeStringStrict(k)
		if err != nil {
			return "", fmt.Errorf("invalid object key at %q: %w", path, err)
		}
		buf.WriteString(ek)
		buf.WriteByte(':')

		childPath := k
		if path != "" {
			childPath = path + "." + k
		}
		ev, err := canonicalValueStrict(m[k], childPath)
		if err != nil {
			return "", err
		}
		buf.WriteString(ev)
	}
	buf.WriteByte('}')
	return buf.String(), nil
}

func canonicalArrayStrict(arr []any, path string) (string, error) {
	var buf bytes.Buffer
	buf.WriteByte('[')
	for i, item := range arr {
		if i > 0 {
			buf.WriteByte(',')
		}
		childPath := path + "." + strconv.Itoa(i)
		ev, err := canonicalValueStrict(item, childPath)
		if err != nil {
			return "", err
		}
		buf.WriteString(ev)
	}
	buf.WriteByte(']')
	return buf.String(), nil
}

// escapeStringStrict produces a JSON string following RFC 8259 / RFC 8785 Section 3.2.2.2:
//   - Escape ", \, \b, \t, \n, \f, \r using short forms
//   - Escape remaining control characters (U+0000 through U+001F) as lowercase \u00xx
//   - Leave / (solidus) unescaped
//   - Emit literal UTF-8 for U+0080 and above
//   - Reject invalid UTF-8 sequences and unpaired UTF-16 surrogates (U+D800..U+DFFF)
func escapeStringStrict(s string) (string, error) {
	var buf bytes.Buffer
	buf.WriteByte('"')
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			return "", fmt.Errorf("invalid UTF-8 byte at offset %d", i)
		}
		if r >= 0xD800 && r <= 0xDFFF {
			return "", fmt.Errorf("unpaired UTF-16 surrogate U+%04X at offset %d", r, i)
		}
		switch r {
		case '"':
			buf.WriteString(`\"`)
		case '\\':
			buf.WriteString(`\\`)
		case '\b':
			buf.WriteString(`\b`)
		case '\t':
			buf.WriteString(`\t`)
		case '\n':
			buf.WriteString(`\n`)
		case '\f':
			buf.WriteString(`\f`)
		case '\r':
			buf.WriteString(`\r`)
		default:
			if r < 0x20 {
				fmt.Fprintf(&buf, `\u%04x`, r)
			} else {
				buf.WriteRune(r)
			}
		}
		i += size
	}
	buf.WriteByte('"')
	return buf.String(), nil
}
