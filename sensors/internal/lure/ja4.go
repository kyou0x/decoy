// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

package lure

import (
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
)

// TLSHello is the part of a TLS ClientHello that JA4 and the SNI field need. Values are
// as sent, GREASE included; JA4 drops GREASE itself.
type TLSHello struct {
	Versions   []uint16 // supported_versions, or the legacy version when absent
	Ciphers    []uint16
	Extensions []uint16 // extension types in wire order
	SigAlgs    []uint16 // signature_algorithms in wire order
	ALPN       []string
	SNI        string
}

// HelloFrom copies what JA4 needs from the ClientHello Go's TLS server received.
func HelloFrom(chi *tls.ClientHelloInfo) TLSHello {
	sig := make([]uint16, len(chi.SignatureSchemes))
	for i, s := range chi.SignatureSchemes {
		sig[i] = uint16(s)
	}
	return TLSHello{
		Versions:   slices.Clone(chi.SupportedVersions),
		Ciphers:    slices.Clone(chi.CipherSuites),
		Extensions: slices.Clone(chi.Extensions),
		SigAlgs:    sig,
		ALPN:       slices.Clone(chi.SupportedProtos),
		SNI:        chi.ServerName,
	}
}

// isGREASE reports RFC 8701 GREASE values (0x0a0a, 0x1a1a, ..., 0xfafa).
func isGREASE(v uint16) bool { return v&0x0f0f == 0x0a0a && v>>8 == v&0xff }

func noGREASE(vs []uint16) []uint16 {
	out := make([]uint16, 0, len(vs))
	for _, v := range vs {
		if !isGREASE(v) {
			out = append(out, v)
		}
	}
	return out
}

var tlsVersions = map[uint16]string{
	0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10", 0x0300: "s3", 0x0002: "s2",
	0xfeff: "d1", 0xfefd: "d2", 0xfefc: "d3",
}

func hexList(vs []uint16) string {
	parts := make([]string, len(vs))
	for i, v := range vs {
		parts[i] = fmt.Sprintf("%04x", v)
	}
	return strings.Join(parts, ",")
}

func count2(n int) string { return fmt.Sprintf("%02d", min(n, 99)) }

func isAlnum(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z')
}

// alpnChars is the first and last character of the first ALPN value; the first and last
// hex digits when either end byte is not ASCII alphanumeric; "00" when there is none.
func alpnChars(alpn []string) string {
	if len(alpn) == 0 || alpn[0] == "" {
		return "00"
	}
	v := alpn[0]
	first, last := v[0], v[len(v)-1]
	if isAlnum(first) && isAlnum(last) {
		return string([]byte{first, last})
	}
	h := hex.EncodeToString([]byte(v))
	return string([]byte{h[0], h[len(h)-1]})
}

// JA4 computes the JA4 TLS client fingerprint (FoxIO JA4 spec, BSD 3-Clause) of a
// ClientHello received over TCP: `t13d1516h2_8daaf6152771_e5627efa2ab1`.
func JA4(h TLSHello) string {
	version := "00"
	if vs := noGREASE(h.Versions); len(vs) > 0 {
		if v, ok := tlsVersions[slices.Max(vs)]; ok {
			version = v
		}
	}
	exts := noGREASE(h.Extensions)
	sni := "i"
	if slices.Contains(exts, 0x0000) {
		sni = "d"
	}
	ciphers := noGREASE(h.Ciphers)
	a := "t" + version + sni + count2(len(ciphers)) + count2(len(exts)) + alpnChars(h.ALPN)

	b := "000000000000"
	if len(ciphers) > 0 {
		sorted := slices.Clone(ciphers)
		slices.Sort(sorted)
		b = hash12(hexList(sorted))
	}

	var rest []uint16
	for _, e := range exts {
		if e != 0x0000 && e != 0x0010 {
			rest = append(rest, e)
		}
	}
	c := "000000000000"
	if len(rest) > 0 {
		slices.Sort(rest)
		s := hexList(rest)
		if sig := noGREASE(h.SigAlgs); len(sig) > 0 {
			s += "_" + hexList(sig)
		}
		c = hash12(s)
	}
	return a + "_" + b + "_" + c
}
