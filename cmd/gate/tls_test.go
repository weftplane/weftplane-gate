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
