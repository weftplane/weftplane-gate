package leaderelection

import (
	"regexp"
	"testing"
	"time"
)

func TestFormatMicroAlwaysSixFractionalDigits(t *testing.T) {
	const microLayout = "2006-01-02T15:04:05.000000Z07:00"
	microDigits := regexp.MustCompile(`\.\d{6}Z$`)
	baseUTC := time.Date(2026, 12, 30, 12, 34, 56, 0, time.UTC)
	ist := time.FixedZone("IST", 5*3600+30*60)
	baseNonUTC := time.Date(2026, 12, 30, 18, 4, 56, 0, ist)

	cases := []struct {
		name string
		in   time.Time
		want string
	}{
		{"utc zero", baseUTC.Add(0 * time.Microsecond), "2026-12-30T12:34:56.000000Z"},
		{"utc 120000us", baseUTC.Add(120000 * time.Microsecond), "2026-12-30T12:34:56.120000Z"},
		{"utc 123450us", baseUTC.Add(123450 * time.Microsecond), "2026-12-30T12:34:56.123450Z"},
		{"utc 123456us", baseUTC.Add(123456 * time.Microsecond), "2026-12-30T12:34:56.123456Z"},
		{"utc sub-microsecond truncates", baseUTC.Add(123456789 * time.Nanosecond), "2026-12-30T12:34:56.123456Z"},
		{"non-utc zero", baseNonUTC, "2026-12-30T12:34:56.000000Z"},
		{"non-utc 120000us", baseNonUTC.Add(120000 * time.Microsecond), "2026-12-30T12:34:56.120000Z"},
		{"non-utc 123450us", baseNonUTC.Add(123450 * time.Microsecond), "2026-12-30T12:34:56.123450Z"},
		{"non-utc 123456us", baseNonUTC.Add(123456 * time.Microsecond), "2026-12-30T12:34:56.123456Z"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := formatMicro(tc.in)
			if got != tc.want {
				t.Fatalf("formatMicro(%v) = %q, want %q", tc.in, got, tc.want)
			}
			if !microDigits.MatchString(got) {
				t.Fatalf("formatMicro(%v) = %q: not exactly 6 fractional digits", tc.in, got)
			}
			parsed, err := time.Parse(time.RFC3339Nano, got)
			if err != nil {
				t.Fatalf("formatMicro(%v) = %q: not RFC3339Nano-parseable: %v", tc.in, got, err)
			}
			if !parsed.Equal(tc.in.UTC().Truncate(time.Microsecond)) {
				t.Fatalf("formatMicro(%v) = %q: parsed %v, want %v", tc.in, got, parsed, tc.in.UTC().Truncate(time.Microsecond))
			}
			// Kubernetes' MicroTime parser requires exactly six fractional digits.
			if _, err := time.Parse(microLayout, got); err != nil {
				t.Fatalf("formatMicro(%v) = %q: apiserver MicroTime parse would fail: %v", tc.in, got, err)
			}
		})
	}
}
