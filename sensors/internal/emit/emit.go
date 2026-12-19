// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

// Package emit defines the event sink used by every decoy handler.
package emit

import (
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/decoy/sensors/internal/contract"
	"github.com/google/uuid"
)

// Emitter receives finished events. The ingest client implements it.
type Emitter interface{ Emit(contract.Event) }

// NewID returns a fresh event id (UUID v7).
func NewID() string {
	id, err := uuid.NewV7()
	if err != nil {
		id = uuid.New()
	}
	return id.String()
}

// New returns an event with id and timestamp set.
func New(p contract.Protocol, a contract.Action, src contract.EventSource) contract.Event {
	return contract.Event{
		EventID:    NewID(),
		OccurredAt: contract.Now(),
		Protocol:   p,
		Action:     a,
		Src:        src,
	}
}

// SrcFromAddr parses "ip:port".
func SrcFromAddr(addr string) contract.EventSource {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return contract.EventSource{IP: addr}
	}
	p, _ := strconv.Atoi(port)
	return contract.EventSource{IP: host, Port: p}
}

var trusted atomic.Pointer[[]*net.IPNet]

// ParseCIDRs parses comma-separated CIDRs; bare IPs become /32 or /128.
// Invalid entries are returned separately so callers can report them.
func ParseCIDRs(list string) (nets []*net.IPNet, invalid []string) {
	for _, c := range strings.Split(list, ",") {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		if !strings.Contains(c, "/") {
			if ip := net.ParseIP(c); ip != nil && ip.To4() != nil {
				c += "/32"
			} else if ip != nil {
				c += "/128"
			}
		}
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			invalid = append(invalid, c)
			continue
		}
		nets = append(nets, n)
	}
	return nets, invalid
}

// SetTrustedProxies sets the reverse proxies whose X-Forwarded-For is honored.
// Empty means no proxy is trusted and the TCP peer is always the source.
func SetTrustedProxies(nets []*net.IPNet) { trusted.Store(&nets) }

func isTrusted(ip net.IP) bool {
	p := trusted.Load()
	if p == nil {
		return false
	}
	for _, n := range *p {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// SrcFromRequest returns the client address. X-Forwarded-For is honored only
// when the TCP peer is a trusted proxy; the client is then the rightmost entry
// that is not itself a trusted proxy, so a client cannot forge its address by
// prepending entries.
func SrcFromRequest(r *http.Request) contract.EventSource {
	src := SrcFromAddr(r.RemoteAddr)
	peer := net.ParseIP(src.IP)
	if peer == nil || !isTrusted(peer) {
		return src
	}
	var hops []string
	for _, v := range r.Header.Values("X-Forwarded-For") {
		hops = append(hops, strings.Split(v, ",")...)
	}
	client := src
	for i := len(hops) - 1; i >= 0; i-- {
		ip := net.ParseIP(strings.TrimSpace(hops[i]))
		if ip == nil {
			break
		}
		client = contract.EventSource{IP: ip.String()}
		if !isTrusted(ip) {
			break
		}
	}
	return client
}

// Recorder collects events in memory (tests, dev).
type Recorder struct {
	mu     sync.Mutex
	Events []contract.Event
}

func (r *Recorder) Emit(e contract.Event) {
	r.mu.Lock()
	r.Events = append(r.Events, e)
	r.mu.Unlock()
}

func (r *Recorder) All() []contract.Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]contract.Event(nil), r.Events...)
}
