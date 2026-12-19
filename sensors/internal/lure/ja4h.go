// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

package lure

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"

	"github.com/decoy/sensors/internal/contract"
)

// Header is one request header as seen on the wire.
type Header struct{ Name, Value string }

func hash12(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])[:12]
}

// JA4H computes the JA4H HTTP client fingerprint (public FoxIO JA4+ spec):
//
//	a: 2-char method, 2-digit version, cookie flag c|n, referer flag r|n,
//	   2-digit header count (Cookie and Referer excluded), 4-char primary
//	   Accept-Language (lowercase, '-' removed, zero padded)
//	b: first 12 hex of sha256 over header names in wire order (comma joined,
//	   Cookie and Referer excluded)
//	c: first 12 hex of sha256 over sorted cookie names ("000000000000" if none)
//	d: first 12 hex of sha256 over sorted name=value cookie pairs (zeros if none)
//
// version is "11", "20", "10", ... ; headers are in wire order.
func JA4H(method, version string, headers []Header) string {
	m := strings.ToLower(method)
	if len(m) < 2 {
		m = m + strings.Repeat("0", 2-len(m))
	}
	m = m[:2]
	cookie, referer := "n", "n"
	var names []string
	var cookies []string
	lang := ""
	for _, h := range headers {
		switch strings.ToLower(h.Name) {
		case "cookie":
			cookie = "c"
			for _, part := range strings.Split(h.Value, ";") {
				if p := strings.TrimSpace(part); p != "" {
					cookies = append(cookies, p)
				}
			}
			continue
		case "referer":
			referer = "r"
			continue
		case "accept-language":
			if lang == "" {
				lang = h.Value
			}
		}
		names = append(names, h.Name)
	}
	count := len(names)
	if count > 99 {
		count = 99
	}
	l := "0000"
	if lang != "" {
		first := strings.TrimSpace(strings.SplitN(strings.SplitN(lang, ",", 2)[0], ";", 2)[0])
		first = strings.ToLower(strings.ReplaceAll(first, "-", ""))
		if len(first) > 4 {
			first = first[:4]
		}
		l = first + strings.Repeat("0", 4-len(first))
	}
	a := fmt.Sprintf("%s%s%s%s%02d%s", m, version, cookie, referer, count, l)
	b := hash12(strings.Join(names, ","))
	c, d := "000000000000", "000000000000"
	if len(cookies) > 0 {
		cn := make([]string, len(cookies))
		for i, ck := range cookies {
			cn[i], _, _ = strings.Cut(ck, "=")
		}
		sort.Strings(cn)
		sorted := append([]string(nil), cookies...)
		sort.Strings(sorted)
		c, d = hash12(strings.Join(cn, ",")), hash12(strings.Join(sorted, ","))
	}
	return a + "_" + b + "_" + c + "_" + d
}

// HeaderOrder is the lowercased header names in wire order, comma separated.
func HeaderOrder(headers []Header) string {
	names := make([]string, len(headers))
	for i, h := range headers {
		names[i] = strings.ToLower(h.Name)
	}
	s := strings.Join(names, ",")
	if len(s) > contract.HeaderOrderMax {
		s = s[:contract.HeaderOrderMax]
	}
	return s
}

// JA4HEnabled turns the JA4H field on (DECOY_JA4H_ENABLED, default true). JA4H is part of
// FoxIO's JA4+ suite (FoxIO License 1.1, see NOTICE); operators who monetize Decoy-based
// services can turn it off and keep header_order.
var JA4HEnabled = true

// Fingerprint builds the event fingerprint for an HTTP request. ja4 and tls_sni are set
// only when this sensor terminated TLS (hello non-nil).
func Fingerprint(method, version string, headers []Header, hello *TLSHello) *contract.ClientFingerprint {
	o := HeaderOrder(headers)
	fp := &contract.ClientFingerprint{HeaderOrder: &o}
	if JA4HEnabled {
		j := JA4H(method, version, headers)
		fp.JA4H = &j
	}
	if hello != nil {
		ja4 := JA4(*hello)
		fp.JA4 = &ja4
		if sni := strings.ToLower(hello.SNI); sni != "" {
			if len(sni) > contract.FingerprintMax {
				sni = sni[:contract.FingerprintMax]
			}
			fp.TLSSNI = &sni
		}
	}
	return fp
}
