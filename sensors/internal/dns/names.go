// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

package dns

import (
	"encoding/binary"
	"net/netip"
	"strconv"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
)

// ednsClientSubnet is the EDNS option code of Client Subnet (RFC 7871).
const ednsClientSubnet = 8

var typeNames = map[dnsmessage.Type]string{
	1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 10: "NULL", 12: "PTR", 13: "HINFO", 15: "MX",
	16: "TXT", 28: "AAAA", 33: "SRV", 35: "NAPTR", 43: "DS", 46: "RRSIG", 48: "DNSKEY",
	64: "SVCB", 65: "HTTPS", 251: "IXFR", 252: "AXFR", 255: "ANY", 257: "CAA",
}

// TypeName is the mnemonic of a query type, or "TYPE<n>" (RFC 3597) when unknown.
func TypeName(t dnsmessage.Type) string {
	if n, ok := typeNames[t]; ok {
		return n
	}
	return "TYPE" + strconv.Itoa(int(t))
}

var rcodeNames = map[dnsmessage.RCode]string{
	dnsmessage.RCodeSuccess:        "NOERROR",
	dnsmessage.RCodeFormatError:    "FORMERR",
	dnsmessage.RCodeServerFailure:  "SERVFAIL",
	dnsmessage.RCodeNameError:      "NXDOMAIN",
	dnsmessage.RCodeNotImplemented: "NOTIMP",
	dnsmessage.RCodeRefused:        "REFUSED",
}

// RCodeName is the mnemonic of a response code.
func RCodeName(r dnsmessage.RCode) string {
	if n, ok := rcodeNames[r]; ok {
		return n
	}
	return "RCODE" + strconv.Itoa(int(r))
}

// PresentName renders a wire name in presentation form: ASCII lowercased, no trailing dot,
// and every byte outside printable ASCII (plus the backslash) escaped as \DDD. Query
// names are attacker data; the escaped form is safe to log, store and display.
func PresentName(n dnsmessage.Name) string {
	raw := n.Data[:n.Length]
	var b strings.Builder
	b.Grow(len(raw))
	for _, c := range raw {
		switch {
		case c >= 'A' && c <= 'Z':
			b.WriteByte(c + ('a' - 'A'))
		case c > 0x20 && c < 0x7f && c != '\\':
			b.WriteByte(c)
		default:
			b.WriteByte('\\')
			s := strconv.Itoa(int(c))
			b.WriteString(strings.Repeat("0", 3-len(s)))
			b.WriteString(s)
		}
	}
	return strings.TrimSuffix(b.String(), ".")
}

// ParseECS decodes an EDNS Client Subnet option into its masked prefix
// ("203.0.113.0/24"). ok is false when the option is malformed.
func ParseECS(data []byte) (netip.Prefix, bool) {
	if len(data) < 4 {
		return netip.Prefix{}, false
	}
	family := binary.BigEndian.Uint16(data[0:2])
	bits := int(data[2])
	addr := data[4:]
	var size int
	switch family {
	case 1:
		size = 4
	case 2:
		size = 16
	default:
		return netip.Prefix{}, false
	}
	if bits > size*8 || len(addr) != (bits+7)/8 {
		return netip.Prefix{}, false
	}
	buf := make([]byte, size)
	copy(buf, addr)
	ip, _ := netip.AddrFromSlice(buf)
	p, err := ip.Prefix(bits)
	if err != nil {
		return netip.Prefix{}, false
	}
	return p, true
}
