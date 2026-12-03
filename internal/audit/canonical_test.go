package audit

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestCanonicalizeBasics(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"object key sorting", `{"b":1,"a":2}`, `{"a":2,"b":1}`},
		{"nested sorting", `{"z":{"c":1,"a":2},"a":[]}`, `{"a":[],"z":{"a":2,"c":1}}`},
		{"whitespace stripped", `{ "a" : 1 , "b" : [ 2 ] }`, `{"a":1,"b":[2]}`},
		{"integer passthrough", `{"n":42}`, `{"n":42}`},
		{"negative integer", `{"n":-7}`, `{"n":-7}`},
		{"empty", ``, `{}`},
		{"null and bools", `{"a":null,"b":true,"c":false}`, `{"a":null,"b":true,"c":false}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := CanonicalEvidence([]byte(tt.in))
			if err != nil {
				t.Fatalf("CanonicalEvidence(%s): %v", tt.in, err)
			}
			if string(got) != tt.want {
				t.Errorf("CanonicalEvidence(%s) = %s, want %s", tt.in, got, tt.want)
			}
		})
	}
}

// RFC 8785 §3.2.3 string-escape vectors (subset): the shorthands and the
// \u00XX form for other control characters; non-ASCII passes through.
func TestCanonicalStringEscapes(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{`"line\nfeed"`, `"line\nfeed"`},
		{`"tab\there"`, `"tab\there"`},
		{`"back\bspace"`, `"back\bspace"`},
		{`"form\ffeed"`, `"form\ffeed"`},
		{`"carriage\rreturn"`, `"carriage\rreturn"`},
		{`"quote\"and\\slash"`, `"quote\"and\\slash"`},
		// JSON-escaped control input decodes to the raw char; canonical
		// output re-escapes <0x20 and passes 0x7f through.
		{`"ctl\u0001"`, "\"ctl\\u0001\""},
		{`"del\u007f"`, "\"del\x7f\""},
		{"\"café\"", `"café"`},
	}
	for _, tt := range tests {
		var v any
		dec := json.NewDecoder(strings.NewReader(tt.in))
		dec.UseNumber()
		if err := dec.Decode(&v); err != nil {
			t.Fatalf("decode %s: %v", tt.in, err)
		}
		got, err := Canonicalize(v)
		if err != nil {
			t.Fatalf("Canonicalize(%s): %v", tt.in, err)
		}
		if string(got) != tt.want {
			t.Errorf("Canonicalize(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestCanonicalRejectsFloats(t *testing.T) {
	for _, in := range []string{`{"a":1.5}`, `{"a":1e3}`, `{"a":-0.5}`} {
		if _, err := CanonicalEvidence([]byte(in)); err == nil {
			t.Errorf("CanonicalEvidence(%s) accepted a float", in)
		}
	}
}

// A negative zero integer cannot round-trip: jsonb renormalizes -0 to 0,
// so a "-0" bound at admit would re-derive a different digest after the
// first Postgres round-trip and supersede the row on its first decide.
// The canonical form refuses it at the bind; positive zero stays exact.
func TestCanonicalRejectsNegativeZero(t *testing.T) {
	for _, in := range []string{`{"a":-0}`, `{"spec":{"x":-0}}`} {
		if _, err := CanonicalEvidence([]byte(in)); err == nil {
			t.Errorf("CanonicalEvidence(%s) accepted a negative zero", in)
		}
	}
	for _, in := range []string{`{"a":0}`, `{"a":10}`, `{"a":-7}`, `{"spec":{"x":0}}`} {
		if _, err := CanonicalEvidence([]byte(in)); err != nil {
			t.Errorf("CanonicalEvidence(%s): %v", in, err)
		}
	}
	if _, err := ObjectSpecDigest([]byte(`{"spec":{"x":-0}}`)); err == nil {
		t.Error("ObjectSpecDigest must refuse a negative-zero spec integer")
	}
}

func TestCanonicalRejectsDeepTypes(t *testing.T) {
	if _, err := Canonicalize(make(chan int)); err == nil {
		t.Error("Canonicalize accepted a chan")
	}
}
