// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

package lure

import "testing"

// The worked example of the FoxIO JA4 spec (technical_details/JA4.md), with GREASE
// values added at the front of each list as browsers send them.
func specHello() TLSHello {
	return TLSHello{
		Versions: []uint16{0x2a2a, 0x0304, 0x0303},
		Ciphers: []uint16{0x0a0a, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9,
			0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035},
		Extensions: []uint16{0x3a3a, 0x001b, 0x0000, 0x0033, 0x0010, 0x4469, 0x0017, 0x002d,
			0x000d, 0x0005, 0x0023, 0x0012, 0x002b, 0xff01, 0x000b, 0x000a, 0x0015, 0xfafa},
		SigAlgs: []uint16{0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601},
		ALPN:    []string{"h2", "http/1.1"},
		SNI:     "portal.example.com",
	}
}

func TestJA4SpecExample(t *testing.T) {
	if got, want := JA4(specHello()), "t13d1516h2_8daaf6152771_e5627efa2ab1"; got != want {
		t.Fatalf("JA4 = %s, want %s", got, want)
	}
}

func TestJA4Variants(t *testing.T) {
	h := specHello()
	h.SigAlgs = nil
	if got := JA4(h); got != "t13d1516h2_8daaf6152771_6d807ffa2a79" {
		t.Fatalf("no signature algorithms: %s", got)
	}
	h = specHello()
	h.Extensions = []uint16{0x0000, 0x0010} // only SNI and ALPN: empty c list
	h.Ciphers = nil
	h.Versions = []uint16{0x0303}
	h.ALPN = nil
	if got := JA4(h); got != "t12d0002"+"00_000000000000_000000000000" {
		t.Fatalf("empty lists: %s", got)
	}
}

func TestALPNChars(t *testing.T) {
	cases := map[string]string{
		"h2": "h2", "http/1.1": "h1", "x": "xx",
		"\xab": "ab", "\x20": "20", "\xab\xcd": "ad", "\x20\x61": "21", "\x30\xab": "3b",
		"\x61\x20": "60", "\x30\x31\xab\xcd": "3d", "\x30\xab\xcd\x31": "01",
	}
	for in, want := range cases {
		if got := alpnChars([]string{in}); got != want {
			t.Errorf("alpnChars(%q) = %s, want %s", in, got, want)
		}
	}
	if got := alpnChars(nil); got != "00" {
		t.Errorf("no ALPN = %s", got)
	}
}

func TestJA4HSwitch(t *testing.T) {
	hs := []Header{{Name: "Host", Value: "a.example.com"}, {Name: "Accept", Value: "*/*"}}
	if fp := Fingerprint("GET", "11", hs, nil); fp.JA4H == nil || fp.HeaderOrder == nil {
		t.Fatal("JA4H is on by default")
	}
	JA4HEnabled = false
	defer func() { JA4HEnabled = true }()
	if fp := Fingerprint("GET", "11", hs, nil); fp.JA4H != nil || fp.HeaderOrder == nil || *fp.HeaderOrder != "host,accept" {
		t.Fatalf("off: %+v", fp)
	}
}
