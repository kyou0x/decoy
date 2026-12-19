// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

package dns

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/decoy/sensors/internal/contract"
)

const (
	zone   = "canary.example.com"
	canary = "abcdefgh23"
)

type sink struct {
	mu  sync.Mutex
	evs []contract.Event
}

func (s *sink) Emit(e contract.Event) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.evs = append(s.evs, e)
}

func (s *sink) events() []contract.Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]contract.Event(nil), s.evs...)
}

func newServer(t *testing.T, ans Answers) (*Server, *sink) {
	t.Helper()
	h := NewHolder()
	h.Apply(contract.SensorConfig{
		ConfigVersion: "v1",
		DNSZone:       "Canary.Example.com.",
		Decoys: []contract.SensorDecoyConfig{
			{CanaryID: canary, Status: contract.DecoyStatusActive},
			{CanaryID: "zzzzzzzzzz", Status: contract.DecoyStatusDisabled},
		},
	})
	out := &sink{}
	if ans.TTL == 0 {
		ans.TTL = 60
	}
	return &Server{State: h, Out: out, Limit: NewLimiter(0, 0), Answers: ans}, out
}

type opts struct {
	ecs    []byte
	edns   bool
	opcode dnsmessage.OpCode
}

func mkQuery(t *testing.T, name string, qt dnsmessage.Type, o opts) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 0x1234, RecursionDesired: true, OpCode: o.opcode})
	must(t, b.StartQuestions())
	must(t, b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: qt, Class: dnsmessage.ClassINET}))
	if o.edns || o.ecs != nil {
		must(t, b.StartAdditionals())
		var h dnsmessage.ResourceHeader
		must(t, h.SetEDNS0(4096, dnsmessage.RCodeSuccess, false))
		var opt dnsmessage.OPTResource
		if o.ecs != nil {
			opt.Options = []dnsmessage.Option{{Code: ednsClientSubnet, Data: o.ecs}}
		}
		must(t, b.OPTResource(h, opt))
	}
	msg, err := b.Finish()
	must(t, err)
	return msg
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func parse(t *testing.T, msg []byte) dnsmessage.Message {
	t.Helper()
	if msg == nil {
		t.Fatal("no response")
	}
	var m dnsmessage.Message
	must(t, m.Unpack(msg))
	return m
}

var resolver = netip.MustParseAddrPort("198.51.100.7:40000")

func TestCanaryQueryEmitsEventAndInertAnswer(t *testing.T) {
	s, out := newServer(t, Answers{A: netip.MustParseAddr("192.0.2.53")})
	// Resolvers randomize case (0x20); matching is case-insensitive and the question echoes.
	m := parse(t, s.Handle(mkQuery(t, "WWW.AbCdEfGh23.canary.EXAMPLE.com.", dnsmessage.TypeA, opts{}), resolver, false))
	if m.RCode != dnsmessage.RCodeSuccess || !m.Authoritative || m.RecursionAvailable || m.ID != 0x1234 {
		t.Fatalf("header: %+v", m.Header)
	}
	if len(m.Answers) != 1 || m.Answers[0].Body.(*dnsmessage.AResource).A != [4]byte{192, 0, 2, 53} {
		t.Fatalf("answers: %+v", m.Answers)
	}
	if got := m.Questions[0].Name.String(); got != "WWW.AbCdEfGh23.canary.EXAMPLE.com." {
		t.Fatalf("question not echoed: %q", got)
	}
	evs := out.events()
	if len(evs) != 1 {
		t.Fatalf("events: %d", len(evs))
	}
	e := evs[0]
	if e.Protocol != contract.ProtocolDNS || e.Action != contract.ActionDNSQuery || e.CanaryID == nil || *e.CanaryID != canary {
		t.Fatalf("event: %+v", e)
	}
	d := e.DNS
	if d.QName != "www.abcdefgh23."+zone || d.QType != "A" || d.RCode != "NOERROR" || d.ResolverIP != "198.51.100.7" || d.ECS != nil {
		t.Fatalf("dns: %+v", d)
	}
	if strings.Join(d.Labels, ",") != "www,"+canary || e.Src.IP != "198.51.100.7" || e.Response.Status != 0 {
		t.Fatalf("labels/src/status: %+v %+v %+v", d.Labels, e.Src, e.Response)
	}
}

func TestCanaryWithoutAnswerIsNoData(t *testing.T) {
	s, out := newServer(t, Answers{})
	for _, qt := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA, dnsmessage.TypeMX, 10 /* NULL */} {
		m := parse(t, s.Handle(mkQuery(t, canary+"."+zone+".", qt, opts{}), resolver, false))
		if m.RCode != dnsmessage.RCodeSuccess || len(m.Answers) != 0 || len(m.Authorities) != 1 {
			t.Fatalf("%v: want NODATA with SOA, got %+v", qt, m)
		}
		if _, ok := m.Authorities[0].Body.(*dnsmessage.SOAResource); !ok {
			t.Fatalf("authority is not SOA: %+v", m.Authorities[0])
		}
	}
	if evs := out.events(); len(evs) != 4 || evs[3].DNS.QType != "NULL" {
		t.Fatalf("events: %+v", evs)
	}
	// TXT is answered with a single empty string.
	m := parse(t, s.Handle(mkQuery(t, canary+"."+zone+".", dnsmessage.TypeTXT, opts{}), resolver, false))
	if len(m.Answers) != 1 || strings.Join(m.Answers[0].Body.(*dnsmessage.TXTResource).TXT, "") != "" {
		t.Fatalf("txt: %+v", m.Answers)
	}
}

func TestUnknownLabelIsNXDomainAndStillEmits(t *testing.T) {
	s, out := newServer(t, Answers{A: netip.MustParseAddr("192.0.2.53")})
	m := parse(t, s.Handle(mkQuery(t, "mzxw6ytboi.data.canary.example.com.", dnsmessage.TypeTXT, opts{}), resolver, false))
	if m.RCode != dnsmessage.RCodeNameError || !m.Authoritative || len(m.Answers) != 0 || len(m.Authorities) != 1 {
		t.Fatalf("want NXDOMAIN with SOA: %+v", m)
	}
	evs := out.events()
	if len(evs) != 1 || evs[0].CanaryID != nil || evs[0].DNS.RCode != "NXDOMAIN" || evs[0].Response.Status != 1 {
		t.Fatalf("event: %+v", evs)
	}
	if strings.Join(evs[0].DNS.Labels, ".") != "mzxw6ytboi.data" {
		t.Fatalf("labels: %v", evs[0].DNS.Labels)
	}
	// A disabled decoy's canary is an unknown label.
	m = parse(t, s.Handle(mkQuery(t, "zzzzzzzzzz."+zone+".", dnsmessage.TypeA, opts{}), resolver, false))
	if m.RCode != dnsmessage.RCodeNameError {
		t.Fatalf("disabled canary: %v", m.RCode)
	}
}

func TestOutOfZoneIsRefusedWithoutEvent(t *testing.T) {
	s, out := newServer(t, Answers{A: netip.MustParseAddr("192.0.2.53")})
	for _, name := range []string{"example.com.", "www.example.org.", "evilcanary.example.com.", canary + ".example.com.", "."} {
		m := parse(t, s.Handle(mkQuery(t, name, dnsmessage.TypeA, opts{}), resolver, false))
		if m.RCode != dnsmessage.RCodeRefused || m.Authoritative || m.RecursionAvailable || len(m.Answers) != 0 {
			t.Fatalf("%s: %+v", name, m.Header)
		}
	}
	if n := len(out.events()); n != 0 {
		t.Fatalf("out-of-zone queries emitted %d events", n)
	}
	// No zone configured yet: everything is refused.
	empty := &Server{State: NewHolder(), Out: out}
	m := parse(t, empty.Handle(mkQuery(t, canary+"."+zone+".", dnsmessage.TypeA, opts{}), resolver, false))
	if m.RCode != dnsmessage.RCodeRefused || len(out.events()) != 0 {
		t.Fatalf("no zone: %+v", m.Header)
	}
}

func TestApexSOAAndNS(t *testing.T) {
	s, out := newServer(t, Answers{NSA: netip.MustParseAddr("192.0.2.1")})
	m := parse(t, s.Handle(mkQuery(t, zone+".", dnsmessage.TypeSOA, opts{}), resolver, false))
	soa, ok := m.Answers[0].Body.(*dnsmessage.SOAResource)
	if !ok || len(m.Answers) != 1 || soa.NS.String() != "ns1."+zone+"." || soa.MinTTL != 60 {
		t.Fatalf("soa: %+v", m.Answers)
	}
	m = parse(t, s.Handle(mkQuery(t, zone+".", dnsmessage.TypeNS, opts{}), resolver, false))
	if ns, ok := m.Answers[0].Body.(*dnsmessage.NSResource); !ok || ns.NS.String() != "ns1."+zone+"." {
		t.Fatalf("ns: %+v", m.Answers)
	}
	m = parse(t, s.Handle(mkQuery(t, "ns1."+zone+".", dnsmessage.TypeA, opts{}), resolver, false))
	if len(m.Answers) != 1 || m.Answers[0].Body.(*dnsmessage.AResource).A != [4]byte{192, 0, 2, 1} {
		t.Fatalf("ns glue: %+v", m.Answers)
	}
	if evs := out.events(); len(evs) != 3 || len(evs[0].DNS.Labels) != 0 || evs[0].DNS.Labels == nil {
		t.Fatalf("apex events: %+v", evs)
	}
}

func TestAnyIsMinimal(t *testing.T) {
	s, _ := newServer(t, Answers{A: netip.MustParseAddr("192.0.2.53"), AAAA: netip.MustParseAddr("2001:db8::53")})
	for _, name := range []string{zone + ".", canary + "." + zone + "."} {
		m := parse(t, s.Handle(mkQuery(t, name, dnsmessage.TypeALL, opts{}), resolver, false))
		if m.RCode != dnsmessage.RCodeSuccess || len(m.Answers) != 1 || len(m.Authorities)+len(m.Additionals) != 0 {
			t.Fatalf("%s ANY: %d answers, %d authorities", name, len(m.Answers), len(m.Authorities))
		}
	}
	// Zone transfers are refused (and recorded).
	m := parse(t, s.Handle(mkQuery(t, zone+".", dnsmessage.TypeAXFR, opts{}), resolver, false))
	if m.RCode != dnsmessage.RCodeRefused {
		t.Fatalf("axfr: %v", m.RCode)
	}
}

func TestTruncatesLargeUDPResponses(t *testing.T) {
	s, _ := newServer(t, Answers{})
	q := dnsmessage.Question{Name: dnsmessage.MustNewName(canary + "." + zone + "."), Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET}
	var recs []record
	for range 10 {
		recs = append(recs, record{
			h:    dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 60},
			body: &dnsmessage.TXTResource{TXT: []string{strings.Repeat("x", 200)}},
		})
	}
	h := dnsmessage.Header{ID: 1, Response: true, Authoritative: true}
	udp := parse(t, s.pack(h, &q, recs, nil, false, false, minUDPPayload))
	if !udp.Truncated || len(udp.Answers) != 0 || len(udp.Questions) != 1 {
		t.Fatalf("udp: TC=%v answers=%d", udp.Truncated, len(udp.Answers))
	}
	tcp := parse(t, s.pack(h, &q, recs, nil, false, true, minUDPPayload))
	if tcp.Truncated || len(tcp.Answers) != 10 {
		t.Fatalf("tcp: TC=%v answers=%d", tcp.Truncated, len(tcp.Answers))
	}
}

func TestRateLimitPerSourcePrefix(t *testing.T) {
	s, out := newServer(t, Answers{})
	s.Limit = NewLimiter(1, 2)
	now := time.Unix(1_800_000_000, 0)
	s.Limit.now = func() time.Time { return now }
	q := mkQuery(t, canary+"."+zone+".", dnsmessage.TypeA, opts{})
	same := netip.MustParseAddrPort("198.51.100.200:53000") // same /24 as resolver
	if s.Handle(q, resolver, false) == nil || s.Handle(q, same, false) == nil {
		t.Fatal("burst should be allowed")
	}
	if s.Handle(q, resolver, false) != nil || s.Limited() != 1 {
		t.Fatalf("third query in the same /24 should be dropped (limited=%d)", s.Limited())
	}
	if s.Handle(q, netip.MustParseAddrPort("203.0.113.9:53"), false) == nil {
		t.Fatal("another prefix has its own budget")
	}
	now = now.Add(time.Second)
	if s.Handle(q, resolver, false) == nil {
		t.Fatal("tokens refill over time")
	}
	if n := len(out.events()); n != 4 {
		t.Fatalf("dropped queries must not emit: %d events", n)
	}
}

func TestECSParsing(t *testing.T) {
	s, out := newServer(t, Answers{})
	ecs := []byte{0, 1, 24, 0, 203, 0, 113} // IPv4 /24
	parse(t, s.Handle(mkQuery(t, canary+"."+zone+".", dnsmessage.TypeA, opts{ecs: ecs}), resolver, false))
	if e := out.events()[0]; e.DNS.ECS == nil || *e.DNS.ECS != "203.0.113.0/24" {
		t.Fatalf("ecs: %v", e.DNS.ECS)
	}
	cases := map[string]struct {
		data []byte
		want string
	}{
		"v6 /56":           {[]byte{0, 2, 56, 0, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0x01}, "2001:db8:0:100::/56"},
		"host bits masked": {[]byte{0, 1, 20, 0, 198, 51, 127}, "198.51.112.0/20"},
		"zero prefix":      {[]byte{0, 1, 0, 0}, "0.0.0.0/0"},
		"short address":    {[]byte{0, 1, 24, 0, 203, 0}, ""},
		"prefix too long":  {[]byte{0, 1, 33, 0, 1, 2, 3, 4, 5}, ""},
		"unknown family":   {[]byte{0, 3, 8, 0, 1}, ""},
		"truncated":        {[]byte{0, 1}, ""},
	}
	for name, c := range cases {
		p, ok := ParseECS(c.data)
		got := ""
		if ok {
			got = p.String()
		}
		if got != c.want {
			t.Errorf("%s: got %q want %q", name, got, c.want)
		}
	}
}

func TestMalformedAndNonQueryMessages(t *testing.T) {
	s, out := newServer(t, Answers{})
	if s.Handle([]byte{1, 2, 3}, resolver, false) != nil {
		t.Fatal("garbage must be dropped")
	}
	resp := mkQuery(t, canary+"."+zone+".", dnsmessage.TypeA, opts{})
	resp[2] |= 0x80 // QR bit: a response, never answered (no reflection loops)
	if s.Handle(resp, resolver, false) != nil {
		t.Fatal("responses must be dropped")
	}
	m := parse(t, s.Handle(mkQuery(t, canary+"."+zone+".", dnsmessage.TypeA, opts{opcode: 2}), resolver, false))
	if m.RCode != dnsmessage.RCodeNotImplemented {
		t.Fatalf("opcode status: %v", m.RCode)
	}
	if len(out.events()) != 0 {
		t.Fatal("non-queries must not emit")
	}
	// EDNS queries get an OPT record back.
	m = parse(t, s.Handle(mkQuery(t, canary+"."+zone+".", dnsmessage.TypeA, opts{edns: true}), resolver, false))
	if len(m.Additionals) != 1 || m.Additionals[0].Header.Type != dnsmessage.TypeOPT {
		t.Fatalf("edns: %+v", m.Additionals)
	}
}

func TestPresentNameEscapes(t *testing.T) {
	n := dnsmessage.Name{Length: 9}
	copy(n.Data[:], "a\x00B\\ c.d.")
	if got := PresentName(n); got != `a\000b\092\032c.d` {
		t.Fatalf("got %q", got)
	}
}

func TestUDPAndTCPListeners(t *testing.T) {
	s, out := newServer(t, Answers{A: netip.MustParseAddr("192.0.2.53")})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	must(t, err)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	must(t, err)
	done := make(chan struct{}, 2)
	go func() { _ = s.ServeUDP(ctx, pc); done <- struct{}{} }()
	go func() { _ = s.ServeTCP(ctx, ln); done <- struct{}{} }()

	// UDP
	uc, err := net.Dial("udp", pc.LocalAddr().String())
	must(t, err)
	defer uc.Close()
	_ = uc.SetDeadline(time.Now().Add(5 * time.Second))
	_, err = uc.Write(mkQuery(t, canary+"."+zone+".", dnsmessage.TypeA, opts{}))
	must(t, err)
	buf := make([]byte, 1500)
	n, err := uc.Read(buf)
	must(t, err)
	if m := parse(t, buf[:n]); len(m.Answers) != 1 {
		t.Fatalf("udp answers: %+v", m.Answers)
	}

	// TCP: two queries on one connection, length-prefixed.
	tc, err := net.Dial("tcp", ln.Addr().String())
	must(t, err)
	defer tc.Close()
	_ = tc.SetDeadline(time.Now().Add(5 * time.Second))
	for _, name := range []string{canary + "." + zone + ".", "nope." + zone + "."} {
		q := mkQuery(t, name, dnsmessage.TypeA, opts{})
		frame := binary.BigEndian.AppendUint16(nil, uint16(len(q)))
		_, err = tc.Write(append(frame, q...))
		must(t, err)
		var l [2]byte
		_, err = io.ReadFull(tc, l[:])
		must(t, err)
		resp := make([]byte, binary.BigEndian.Uint16(l[:]))
		_, err = io.ReadFull(tc, resp)
		must(t, err)
		parse(t, resp)
	}
	evs := out.events()
	if len(evs) != 3 || evs[1].Src.IP != "127.0.0.1" || evs[2].DNS.RCode != "NXDOMAIN" {
		t.Fatalf("events: %+v", evs)
	}
	cancel()
	for range 2 {
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("listeners did not stop")
		}
	}
}
