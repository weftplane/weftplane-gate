package audit

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
)

// Canonicalize renders v as RFC 8785 canonical JSON for the value subset the
// chain hashes (§4.2): strings, booleans, null, integers, arrays, and
// objects with string keys sorted by byte order. Strings are escaped per
// ES6 JSON.stringify (RFC 8785 §3.2.2.2): only ", \ and control characters
// are escaped, with the \b \t \n \f \r shorthands and \u00XX otherwise;
// non-ASCII passes through as UTF-8.
//
// Floats are rejected: the chain's number model is integers (§3.2.2.2.2
// serializes integers exactly; float rendering is the classic
// non-determinism trap). Evidence must carry integers (counts, ages in
// seconds); a float in a hashed payload fails the write, which callers
// surface as fail-closed-audit — never silently re-rendered.
//
// The deviation from full RFC 8785 is intentional: keys are byte-order sorted (identical to code-unit order for all
// BMP keys; the policy vocabulary is ASCII), and floats are errors rather
// than ES6-rendered.
func Canonicalize(v any) ([]byte, error) {
	var buf bytes.Buffer
	if err := writeCanonical(&buf, v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// CanonicalEvidence parses a JSON object and re-renders it canonically,
// rejecting floats. Evidence arrives as raw JSON from input sources; the
// re-render is what the chain hashes. UseNumber keeps integers exact —
// the default float64 decode would both lose precision and trip the
// float rejection.
func CanonicalEvidence(raw []byte) ([]byte, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return []byte("{}"), nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, fmt.Errorf("audit: evidence is not valid JSON: %w", err)
	}
	return Canonicalize(v)
}

func writeCanonical(buf *bytes.Buffer, v any) error {
	switch x := v.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if x {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case string:
		writeString(buf, x)
	case int:
		fmt.Fprintf(buf, "%d", x)
	case int64:
		fmt.Fprintf(buf, "%d", x)
	case uint64:
		fmt.Fprintf(buf, "%d", x)
	case json.Number:
		if !isInteger(x.String()) {
			return fmt.Errorf("audit: canonical JSON rejects non-integer number %s", x.String())
		}
		buf.WriteString(x.String())
	case float32, float64:
		return fmt.Errorf("audit: canonical JSON rejects float %v", x)
	case []any:
		buf.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonical(buf, e); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case []string:
		buf.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				buf.WriteByte(',')
			}
			writeString(buf, e)
		}
		buf.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			writeString(buf, k)
			buf.WriteByte(':')
			if err := writeCanonical(buf, x[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		return fmt.Errorf("audit: canonical JSON rejects value of type %T", v)
	}
	return nil
}

func isInteger(s string) bool {
	if s == "" {
		return false
	}
	i := 0
	neg := false
	if s[0] == '-' {
		neg = true
		i = 1
		if len(s) == 1 {
			return false
		}
	}
	allZero := true
	for ; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
		if s[i] != '0' {
			allZero = false
		}
	}
	// jsonb renormalizes a negative zero to 0 on storage: a "-0" bound at
	// admit would re-derive a different digest after the first Postgres
	// round-trip and supersede the row on its first decide. Negative zero
	// is never a meaningful lossless value — refuse it so the bind fails
	// closed instead.
	return !(neg && allZero)
}

const hexDigits = "0123456789abcdef"

func writeString(buf *bytes.Buffer, s string) {
	buf.WriteByte('"')
	for _, c := range s {
		switch c {
		case '"':
			buf.WriteString(`\"`)
		case '\\':
			buf.WriteString(`\\`)
		case '\b':
			buf.WriteString(`\b`)
		case '\f':
			buf.WriteString(`\f`)
		case '\n':
			buf.WriteString(`\n`)
		case '\r':
			buf.WriteString(`\r`)
		case '\t':
			buf.WriteString(`\t`)
		default:
			if c < 0x20 {
				fmt.Fprintf(buf, "\\u%c%c%c%c", hexDigits[(c>>12)&0xf], hexDigits[(c>>8)&0xf], hexDigits[(c>>4)&0xf], hexDigits[c&0xf])
			} else {
				buf.WriteRune(c)
			}
		}
	}
	buf.WriteByte('"')
}
