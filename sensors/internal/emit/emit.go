// Package emit defines the event sink used by every decoy handler.
package emit

import (
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"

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

// SrcFromRequest uses the first X-Forwarded-For entry (set by the Caddy front
// door) when present, otherwise the TCP peer.
func SrcFromRequest(r *http.Request) contract.EventSource {
	src := SrcFromAddr(r.RemoteAddr)
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		first := strings.TrimSpace(strings.Split(xff, ",")[0])
		if ip := net.ParseIP(first); ip != nil {
			return contract.EventSource{IP: ip.String(), Port: 0}
		}
	}
	return src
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
