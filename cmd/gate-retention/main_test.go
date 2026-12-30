package main

import (
	"strings"
	"testing"
	"time"
)

func TestRunValidation(t *testing.T) {
	future := time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
	cases := []struct {
		name string
		args []string
		env  map[string]string
		want string
	}{
		{
			name: "non-positive months",
			args: []string{"--months", "0"},
			want: "--months must be positive",
		},
		{
			name: "negative months",
			args: []string{"--months", "-3"},
			want: "--months must be positive",
		},
		{
			name: "malformed before",
			args: []string{"--before", "yesterday"},
			want: "--before",
		},
		{
			name: "future cutoff",
			args: []string{"--before", future},
			want: "cutoff is in the future",
		},
		{
			name: "missing postgres url",
			args: []string{"--before", "2026-01-01T00:00:00Z"},
			want: "GATE_POSTGRES_URL is required",
		},
		{
			name: "apply missing core url",
			args: []string{"--apply", "--before", "2026-01-01T00:00:00Z"},
			env:  map[string]string{"GATE_POSTGRES_URL": "postgres://nobody@127.0.0.1:1/none"},
			want: "GATE_CORE_URL is required with --apply",
		},
		{
			name: "apply core transport failure",
			args: []string{"--apply", "--before", "2026-01-01T00:00:00Z"},
			env: map[string]string{
				"GATE_POSTGRES_URL":  "postgres://nobody@127.0.0.1:1/none",
				"GATE_CORE_URL":      "https://core.invalid",
				"GATE_CORE_TLS_CERT": "/nonexistent/gate.crt",
				"GATE_CORE_TLS_KEY":  "/nonexistent/gate.key",
			},
			want: "core transport",
		},
		{
			name: "apply core transport cert without key",
			args: []string{"--apply", "--before", "2026-01-01T00:00:00Z"},
			env: map[string]string{
				"GATE_POSTGRES_URL":  "postgres://nobody@127.0.0.1:1/none",
				"GATE_CORE_URL":      "https://core.invalid",
				"GATE_CORE_TLS_CERT": "/nonexistent/gate.crt",
			},
			want: "must be set together",
		},
		{
			name: "unknown flag",
			args: []string{"--bogus"},
			want: "flag provided but not defined",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("GATE_POSTGRES_URL", "")
			t.Setenv("GATE_CORE_URL", "")
			t.Setenv("GATE_CORE_TLS_CERT", "")
			t.Setenv("GATE_CORE_TLS_KEY", "")
			t.Setenv("GATE_CORE_TLS_CA", "")
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			err := run(tc.args)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %q, want substring %q", err, tc.want)
			}
		})
	}
}
