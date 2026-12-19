// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

package emit

import (
	"net/http/httptest"
	"testing"
)

func trust(t *testing.T, cidrs string) {
	t.Helper()
	nets, invalid := ParseCIDRs(cidrs)
	if len(invalid) > 0 {
		t.Fatalf("invalid test CIDRs: %v", invalid)
	}
	SetTrustedProxies(nets)
	t.Cleanup(func() { SetTrustedProxies(nil) })
}

func TestSrcFromRequest(t *testing.T) {
	cases := []struct {
		name    string
		trusted string
		peer    string
		xff     []string
		want    string
	}{
		{"no trusted proxies ignores XFF", "", "198.51.100.7:4242", []string{"203.0.113.9"}, "198.51.100.7"},
		{"untrusted peer ignores XFF", "10.0.0.0/8", "198.51.100.7:4242", []string{"203.0.113.9"}, "198.51.100.7"},
		{"trusted peer uses XFF", "10.0.0.0/8", "10.1.2.3:80", []string{"203.0.113.9"}, "203.0.113.9"},
		{"client-prepended entries are ignored", "10.0.0.0/8", "10.1.2.3:80", []string{"192.0.2.1, 203.0.113.9"}, "203.0.113.9"},
		{"skips trusted hops from the right", "10.0.0.0/8,172.16.0.0/12", "10.1.2.3:80", []string{"192.0.2.1, 203.0.113.9, 172.16.0.5"}, "203.0.113.9"},
		{"joins repeated headers", "10.0.0.0/8", "10.1.2.3:80", []string{"192.0.2.1", "203.0.113.9"}, "203.0.113.9"},
		{"bare IP is trusted as /32", "10.1.2.3", "10.1.2.3:80", []string{"203.0.113.9"}, "203.0.113.9"},
		{"garbage from proxy falls back to peer", "10.0.0.0/8", "10.1.2.3:80", []string{"not-an-ip"}, "10.1.2.3"},
		{"trusted peer without XFF is the source", "10.0.0.0/8", "10.1.2.3:80", nil, "10.1.2.3"},
		{"IPv6 proxy and client", "2001:db8::/32", "[2001:db8::1]:80", []string{"2001:db9::7"}, "2001:db9::7"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			trust(t, tc.trusted)
			r := httptest.NewRequest("GET", "/", nil)
			r.RemoteAddr = tc.peer
			for _, v := range tc.xff {
				r.Header.Add("X-Forwarded-For", v)
			}
			if got := SrcFromRequest(r).IP; got != tc.want {
				t.Fatalf("source = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestParseCIDRsReportsInvalid(t *testing.T) {
	nets, invalid := ParseCIDRs(" 10.0.0.0/8 , bogus, 192.0.2.4 ,,2001:db8::1")
	if len(nets) != 3 {
		t.Fatalf("parsed %d nets, want 3", len(nets))
	}
	if len(invalid) != 1 || invalid[0] != "bogus" {
		t.Fatalf("invalid = %v, want [bogus]", invalid)
	}
}
