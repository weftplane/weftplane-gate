package main

import "testing"

func TestResolveTLSMode(t *testing.T) {
	cases := []struct {
		cert, key string
		wantTLS   bool
		wantErr   bool
	}{
		{"", "", false, false},
		{"/etc/weftplane-gate/tls/tls.crt", "", false, true},
		{"", "/etc/weftplane-gate/tls/tls.key", false, true},
		{"/etc/weftplane-gate/tls/tls.crt", "/etc/weftplane-gate/tls/tls.key", true, false},
	}
	for _, c := range cases {
		gotTLS, err := resolveTLSMode(c.cert, c.key)
		if (err != nil) != c.wantErr {
			t.Errorf("resolveTLSMode(%q, %q) err = %v, wantErr %v", c.cert, c.key, err, c.wantErr)
		}
		if gotTLS != c.wantTLS {
			t.Errorf("resolveTLSMode(%q, %q) tls = %v, want %v", c.cert, c.key, gotTLS, c.wantTLS)
		}
	}
}

func TestResolveWebhookCertPair(t *testing.T) {
	cases := []struct {
		cert, key string
		want      bool
		wantErr   bool
	}{
		{"", "", false, false},
		{"cert.pem", "", false, true},
		{"", "key.pem", false, true},
		{"cert.pem", "key.pem", true, false},
	}
	for _, c := range cases {
		got, err := resolveCertPair(c.cert, c.key, "WEFTPLANE_GATE_WEBHOOK_TLS_CERT", "WEFTPLANE_GATE_WEBHOOK_TLS_KEY")
		if (err != nil) != c.wantErr {
			t.Errorf("resolveCertPair(%q, %q) err = %v, wantErr %v", c.cert, c.key, err, c.wantErr)
		}
		if got != c.want {
			t.Errorf("resolveCertPair(%q, %q) = %v, want %v", c.cert, c.key, got, c.want)
		}
	}
}
