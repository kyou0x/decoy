// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

package dns

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/decoy/sensors/internal/contract"
	"github.com/decoy/sensors/internal/emit"
)

const (
	// MaxUDPPayload is the largest UDP response we send (DNS flag day 2020); larger
	// answers are truncated (TC) so the resolver retries over TCP.
	MaxUDPPayload = 1232
	minUDPPayload = 512
	tcpMaxConns   = 64
	tcpMaxQueries = 32
	tcpIdle       = 10 * time.Second
	readBuf       = 4096
)

// Answers configures the inert records the sensor serves.
type Answers struct {
	A    netip.Addr // answer for A queries on canary names; invalid = none (NODATA)
	AAAA netip.Addr // answer for AAAA queries on canary names; invalid = none (NODATA)
	// NSName is the zone's name server host; "" = "ns1.<zone>".
	NSName string
	NSA    netip.Addr // glue answer for NSName when it is inside the zone
	NSAAAA netip.Addr
	TTL    uint32 // TTL of every answer and of negative answers (SOA minimum)
}

// Server answers DNS queries for the configured zone over UDP and TCP.
type Server struct {
	State   *Holder
	Out     emit.Emitter
	Log     *slog.Logger
	Limit   *Limiter
	Answers Answers

	limited atomic.Int64
}

// Limited is the number of queries dropped by the rate limiter since start.
func (s *Server) Limited() int64 { return s.limited.Load() }

type record struct {
	h    dnsmessage.ResourceHeader
	body dnsmessage.ResourceBody
}

type query struct {
	header dnsmessage.Header
	q      dnsmessage.Question
	edns   bool
	udpMax int
	ecs    *string
}

// Handle answers one wire-format query from src. It returns the response, or nil to
// drop the query (rate limited, unparseable, or itself a response). Every question
// inside the zone emits a `dns.query` event; everything else is refused silently.
func (s *Server) Handle(req []byte, src netip.AddrPort, tcp bool) []byte {
	if !s.Limit.Allow(src.Addr()) {
		s.limited.Add(1)
		return nil
	}
	start := time.Now()
	var p dnsmessage.Parser
	h, err := p.Start(req)
	if err != nil || h.Response {
		return nil
	}
	resp := dnsmessage.Header{ID: h.ID, Response: true, OpCode: h.OpCode, RecursionDesired: h.RecursionDesired}
	qs, err := p.AllQuestions()
	if err != nil || len(qs) != 1 {
		resp.RCode = dnsmessage.RCodeFormatError
		return s.pack(resp, nil, nil, nil, false, tcp, minUDPPayload)
	}
	in := query{header: h, q: qs[0], udpMax: minUDPPayload}
	parseEDNS(&p, &in)
	if h.OpCode != 0 {
		resp.RCode = dnsmessage.RCodeNotImplemented
		return s.pack(resp, &in.q, nil, nil, in.edns, tcp, in.udpMax)
	}
	st := s.State.Get()
	qname := PresentName(in.q.Name)
	labels, inZone := st.Labels(qname)
	if !inZone {
		resp.RCode = dnsmessage.RCodeRefused
		return s.pack(resp, &in.q, nil, nil, in.edns, tcp, in.udpMax)
	}
	resp.Authoritative = true
	canary := st.Canary(labels)
	rcode, answers, authority := s.answer(st, qname, labels, canary, in.q)
	resp.RCode = rcode
	out := s.pack(resp, &in.q, answers, authority, in.edns, tcp, in.udpMax)
	s.emit(src, &in, qname, labels, canary, rcode, start)
	return out
}

func parseEDNS(p *dnsmessage.Parser, in *query) {
	if p.SkipAllAnswers() != nil || p.SkipAllAuthorities() != nil {
		return
	}
	for {
		h, err := p.AdditionalHeader()
		if err != nil {
			return
		}
		if h.Type != dnsmessage.TypeOPT {
			if p.SkipAdditional() != nil {
				return
			}
			continue
		}
		opt, err := p.OPTResource()
		if err != nil {
			return
		}
		in.edns = true
		in.udpMax = min(max(int(h.Class), minUDPPayload), MaxUDPPayload)
		for _, o := range opt.Options {
			if o.Code != ednsClientSubnet {
				continue
			}
			if pfx, ok := ParseECS(o.Data); ok {
				v := pfx.String()
				in.ecs = &v
			}
		}
		return
	}
}

func (s *Server) nsName(zone string) string {
	if n := NormalizeName(s.Answers.NSName); n != "" {
		return n
	}
	return "ns1." + zone
}

func fqdn(name string) dnsmessage.Name {
	n, err := dnsmessage.NewName(name + ".")
	if err != nil {
		return dnsmessage.MustNewName(".")
	}
	return n
}

// answer decides the rcode and records for an in-zone question. Names that exist: the
// apex, the name server host, and any name with a canary label. Answers stay inert.
func (s *Server) answer(st *State, qname string, labels []string, canary string, q dnsmessage.Question) (dnsmessage.RCode, []record, []record) {
	ttl := s.Answers.TTL
	ns := s.nsName(st.Zone)
	soa := record{
		h: dnsmessage.ResourceHeader{Name: fqdn(st.Zone), Class: dnsmessage.ClassINET, TTL: ttl},
		body: &dnsmessage.SOAResource{
			NS: fqdn(ns), MBox: fqdn("hostmaster." + st.Zone), Serial: 1,
			Refresh: 3600, Retry: 900, Expire: 604800, MinTTL: ttl,
		},
	}
	negative := []record{soa}
	if q.Class != dnsmessage.ClassINET && q.Class != dnsmessage.ClassANY {
		return dnsmessage.RCodeRefused, nil, nil
	}
	switch q.Type {
	case dnsmessage.TypeAXFR, 251: // AXFR, IXFR: no zone transfers
		return dnsmessage.RCodeRefused, nil, nil
	}
	hdr := dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: ttl}
	addr := func(a netip.Addr) []record {
		switch {
		case a.Is4():
			return []record{{h: hdr, body: &dnsmessage.AResource{A: a.As4()}}}
		case a.Is6():
			return []record{{h: hdr, body: &dnsmessage.AAAAResource{AAAA: a.As16()}}}
		}
		return nil
	}
	// ANY gets one record at most (RFC 8482): no amplification.
	first := func(a, b netip.Addr) []record {
		if r := addr(a); r != nil {
			return r
		}
		return addr(b)
	}
	var answers []record
	switch {
	case len(labels) == 0:
		switch q.Type {
		case dnsmessage.TypeSOA, dnsmessage.TypeALL:
			answers = []record{soa}
		case dnsmessage.TypeNS:
			answers = []record{{h: hdr, body: &dnsmessage.NSResource{NS: fqdn(ns)}}}
		}
	case qname == ns:
		switch q.Type {
		case dnsmessage.TypeA:
			answers = addr(s.Answers.NSA.Unmap())
		case dnsmessage.TypeAAAA:
			answers = addr(s.Answers.NSAAAA)
		case dnsmessage.TypeALL:
			answers = first(s.Answers.NSA.Unmap(), s.Answers.NSAAAA)
		}
	case canary != "":
		switch q.Type {
		case dnsmessage.TypeA:
			answers = addr(s.Answers.A.Unmap())
		case dnsmessage.TypeAAAA:
			answers = addr(s.Answers.AAAA)
		case dnsmessage.TypeTXT:
			answers = []record{{h: hdr, body: &dnsmessage.TXTResource{TXT: []string{""}}}}
		case dnsmessage.TypeALL:
			answers = first(s.Answers.A.Unmap(), s.Answers.AAAA)
		}
	default:
		return dnsmessage.RCodeNameError, nil, negative
	}
	if len(answers) == 0 {
		return dnsmessage.RCodeSuccess, nil, negative // NODATA
	}
	return dnsmessage.RCodeSuccess, answers, nil
}

// pack builds the response. Over UDP, a response larger than the client's payload size
// is sent truncated (TC, no records) so the resolver retries over TCP.
func (s *Server) pack(h dnsmessage.Header, q *dnsmessage.Question, answers, authority []record, edns, tcp bool, udpMax int) []byte {
	out, err := build(h, q, answers, authority, edns)
	if err != nil {
		s.log().Warn("dns pack", "err", err)
		h.RCode, answers, authority = dnsmessage.RCodeServerFailure, nil, nil
		if out, err = build(h, q, nil, nil, edns); err != nil {
			return nil
		}
	}
	if !tcp && len(out) > udpMax {
		h.Truncated = true
		if out, err = build(h, q, nil, nil, edns); err != nil {
			return nil
		}
	}
	return out
}

func build(h dnsmessage.Header, q *dnsmessage.Question, answers, authority []record, edns bool) ([]byte, error) {
	b := dnsmessage.NewBuilder(make([]byte, 0, minUDPPayload), h)
	b.EnableCompression()
	if err := b.StartQuestions(); err != nil {
		return nil, err
	}
	if q != nil {
		if err := b.Question(*q); err != nil {
			return nil, err
		}
	}
	if err := b.StartAnswers(); err != nil {
		return nil, err
	}
	for _, r := range answers {
		if err := add(&b, r); err != nil {
			return nil, err
		}
	}
	if err := b.StartAuthorities(); err != nil {
		return nil, err
	}
	for _, r := range authority {
		if err := add(&b, r); err != nil {
			return nil, err
		}
	}
	if err := b.StartAdditionals(); err != nil {
		return nil, err
	}
	if edns {
		var oh dnsmessage.ResourceHeader
		if err := oh.SetEDNS0(MaxUDPPayload, dnsmessage.RCodeSuccess, false); err != nil {
			return nil, err
		}
		if err := b.OPTResource(oh, dnsmessage.OPTResource{}); err != nil {
			return nil, err
		}
	}
	return b.Finish()
}

func add(b *dnsmessage.Builder, r record) error {
	switch body := r.body.(type) {
	case *dnsmessage.AResource:
		return b.AResource(r.h, *body)
	case *dnsmessage.AAAAResource:
		return b.AAAAResource(r.h, *body)
	case *dnsmessage.NSResource:
		return b.NSResource(r.h, *body)
	case *dnsmessage.SOAResource:
		return b.SOAResource(r.h, *body)
	case *dnsmessage.TXTResource:
		return b.TXTResource(r.h, *body)
	}
	return errors.New("unsupported record type")
}

func (s *Server) emit(src netip.AddrPort, in *query, qname string, labels []string, canary string, rcode dnsmessage.RCode, start time.Time) {
	ip := src.Addr().Unmap().String()
	ev := emit.New(contract.ProtocolDNS, contract.ActionDNSQuery, contract.EventSource{IP: ip, Port: int(src.Port())})
	ev.CanaryID = contract.StrPtr(canary)
	ev.DNS = &contract.DNSDetails{
		QName: qname, QType: TypeName(in.q.Type), Labels: labels,
		RCode: RCodeName(rcode), ResolverIP: ip, ECS: in.ecs,
	}
	status := 0
	if rcode != dnsmessage.RCodeSuccess {
		status = 1
	}
	ev.Response = &contract.ResponseDetails{Status: status, LatencyMS: int(time.Since(start).Milliseconds())}
	s.Out.Emit(ev)
}

func (s *Server) log() *slog.Logger {
	if s.Log == nil {
		return slog.Default()
	}
	return s.Log
}

// Serve listens on UDP and TCP at listen until ctx is done.
func (s *Server) Serve(ctx context.Context, listen string) error {
	addr, err := net.ResolveUDPAddr("udp", listen)
	if err != nil {
		return err
	}
	pc, err := net.ListenUDP("udp", addr)
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		_ = pc.Close()
		return err
	}
	var wg sync.WaitGroup
	wg.Add(2)
	errs := make(chan error, 2)
	go func() { defer wg.Done(); errs <- s.ServeUDP(ctx, pc) }()
	go func() { defer wg.Done(); errs <- s.ServeTCP(ctx, ln) }()
	var first error
	select {
	case <-ctx.Done():
	case first = <-errs:
	}
	_ = pc.Close()
	_ = ln.Close()
	wg.Wait()
	if ctx.Err() != nil {
		return nil
	}
	return first
}

// ServeUDP answers queries on pc until ctx is done or pc is closed.
func (s *Server) ServeUDP(ctx context.Context, pc *net.UDPConn) error {
	stop := context.AfterFunc(ctx, func() { _ = pc.Close() })
	defer stop()
	buf := make([]byte, readBuf)
	for {
		n, src, err := pc.ReadFromUDPAddrPort(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			s.log().Warn("dns udp read", "err", err)
			continue
		}
		if out := s.Handle(buf[:n], src, false); out != nil {
			if _, err := pc.WriteToUDPAddrPort(out, src); err != nil {
				s.log().Debug("dns udp write", "err", err)
			}
		}
	}
}

// ServeTCP answers length-prefixed queries on ln until ctx is done or ln is closed.
func (s *Server) ServeTCP(ctx context.Context, ln net.Listener) error {
	stop := context.AfterFunc(ctx, func() { _ = ln.Close() })
	defer stop()
	sem := make(chan struct{}, tcpMaxConns)
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			s.log().Warn("dns tcp accept", "err", err)
			continue
		}
		select {
		case sem <- struct{}{}:
			go func() {
				defer func() { <-sem }()
				s.serveConn(c)
			}()
		default:
			_ = c.Close() // too many connections
		}
	}
}

func (s *Server) serveConn(c net.Conn) {
	defer func() { _ = c.Close() }()
	src, err := netip.ParseAddrPort(c.RemoteAddr().String())
	if err != nil {
		return
	}
	var lenBuf [2]byte
	for range tcpMaxQueries {
		_ = c.SetDeadline(time.Now().Add(tcpIdle))
		if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
			return
		}
		n := int(binary.BigEndian.Uint16(lenBuf[:]))
		if n < 12 {
			return
		}
		msg := make([]byte, n)
		if _, err := io.ReadFull(c, msg); err != nil {
			return
		}
		out := s.Handle(msg, src, true)
		if out == nil || len(out) > 0xFFFF {
			return
		}
		frame := binary.BigEndian.AppendUint16(make([]byte, 0, 2+len(out)), uint16(len(out))) // #nosec G115 -- bounded to 0xFFFF above
		frame = append(frame, out...)
		if _, err := c.Write(frame); err != nil {
			return
		}
	}
}
