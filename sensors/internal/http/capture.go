// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

// Package http hosts the trap's HTTP handlers: router, URL canaries, fake
// admin login, and the fake REST/GraphQL API.
package http

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"math/rand/v2"
	nethttp "net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/decoy/sensors/internal/contract"
	"github.com/decoy/sensors/internal/emit"
	"github.com/decoy/sensors/internal/lure"
)

const maxBodyRead = 1 << 20 // read at most 1 MiB; only 4 KiB is kept

// Captured is the request material every handler records.
type Captured struct {
	Details contract.HTTPDetails
	Body    []byte
	Start   time.Time

	// Agent deception: wire-order headers, HTTP version ("11", "20"), and the
	// objects handlers attach to the event.
	Wire    []lure.Header
	Version string
	TLS     *lure.TLSHello // ClientHello when this sensor terminated TLS
	SrcIP   string
	UA      string
	X       Extras
}

// Extras are the agent-deception objects a handler attaches to its event.
type Extras struct {
	EventID    string // pre-generated event id (L2 handoff trigger)
	Lure       *contract.LureHit
	Disclosure *contract.Disclosure
	Tarpit     *contract.TarpitStats
	Exempt     bool     // matched the lure exemptions (event exempt flag)
	Plain      bool     // no lures, no tarpit: exempt or engagement observe
	Burn       bool     // engagement burn: tarpit drip and earlier rate limits (within caps)
	Served     []string // lure ids placed in the response (event lures_served)
}

// Capture reads (and restores) the body and builds HTTPDetails.
func Capture(r *nethttp.Request) *Captured {
	var body []byte
	if r.Body != nil {
		body, _ = io.ReadAll(io.LimitReader(r.Body, maxBodyRead))
		r.Body = io.NopCloser(bytes.NewReader(body))
	}
	sum := sha256.Sum256(body)
	prev := body
	if len(prev) > contract.BodyPreviewMax {
		prev = prev[:contract.BodyPreviewMax]
	}
	names := make([]string, 0, len(r.Header))
	for k := range r.Header {
		names = append(names, k)
	}
	sort.Strings(names)
	hdr := map[string]string{}
	for _, k := range names {
		if len(hdr) >= contract.HeadersMax {
			break
		}
		hdr[k] = r.Header.Get(k)
	}
	return &Captured{
		Start:   time.Now(),
		Body:    body,
		Wire:    wireHeaders(r),
		Version: fmt.Sprintf("%d%d", r.ProtoMajor, r.ProtoMinor),
		TLS:     tlsHello(r),
		SrcIP:   emit.SrcFromRequest(r).IP,
		UA:      r.Header.Get("User-Agent"),
		Details: contract.HTTPDetails{
			Method: r.Method, Host: r.Host, Path: r.URL.Path, Query: r.URL.RawQuery,
			Headers: hdr, BodySHA256: hex.EncodeToString(sum[:]), BodyPreview: strings.ToValidUTF8(string(prev), "?"),
		},
	}
}

// Haystack is every string a canary token could hide in.
func (c *Captured) Haystack() []string {
	hs := []string{c.Details.Path, c.Details.Query, string(c.Body)}
	for _, v := range c.Details.Headers {
		hs = append(hs, v)
	}
	return hs
}

// Delay sleeps a random duration in [min,max].
func Delay(minD, maxD time.Duration) {
	if maxD <= minD {
		time.Sleep(minD)
		return
	}
	time.Sleep(minD + time.Duration(rand.Int64N(int64(maxD-minD)))) // #nosec G404 -- latency jitter, not a secret
}

// statusRecorder captures the status code written by a handler.
type statusRecorder struct {
	nethttp.ResponseWriter
	status int
}

func (s *statusRecorder) WriteHeader(code int) {
	if s.status == 0 {
		s.status = code
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusRecorder) Write(b []byte) (int, error) {
	if s.status == 0 {
		s.status = nethttp.StatusOK
	}
	return s.ResponseWriter.Write(b)
}

func (s *statusRecorder) Flush() {
	if f, ok := s.ResponseWriter.(nethttp.Flusher); ok {
		f.Flush()
	}
}

// QueryValues parses a raw query leniently.
func QueryValues(raw string) url.Values {
	v, _ := url.ParseQuery(raw)
	return v
}

// Unwrap lets http.ResponseController reach the real writer.
func (s *statusRecorder) Unwrap() nethttp.ResponseWriter { return s.ResponseWriter }
