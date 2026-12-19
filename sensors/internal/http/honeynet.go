// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

package http

import (
	"bytes"
	"context"
	"io"
	"net"
	nethttp "net/http"
	"net/url"
	"strings"
	"time"

	"github.com/decoy/sensors/internal/contract"
	"github.com/decoy/sensors/internal/registry"
)

// cellResponseMax caps the bytes relayed back from a cell per response.
const cellResponseMax = 32 << 20

var hopHeaders = []string{
	"Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "Proxy-Connection",
	"Te", "Trailer", "Transfer-Encoding", "Upgrade",
}

// cellClient talks to cell web apps on the cell network: short dial timeout so a missing
// cell falls back fast, no proxy from the environment, redirects passed through as is.
var cellClient = &nethttp.Client{
	Timeout: 30 * time.Second,
	Transport: &nethttp.Transport{
		Proxy:                 nil,
		DialContext:           (&net.Dialer{Timeout: 2 * time.Second}).DialContext,
		ResponseHeaderTimeout: 20 * time.Second,
		MaxIdleConnsPerHost:   4,
		IdleConnTimeout:       30 * time.Second,
	},
	CheckRedirect: func(*nethttp.Request, []*nethttp.Request) error { return nethttp.ErrUseLastResponse },
}

// cellUpstream validates the route's upstream: plain HTTP on the cell network only.
func cellUpstream(route *contract.HoneynetRoute) *url.URL {
	if route == nil || route.HTTPUpstream == nil {
		return nil
	}
	u, err := url.Parse(*route.HTTPUpstream)
	if err != nil || u.Scheme != "http" || u.Host == "" {
		return nil
	}
	return u
}

// forwardToCell relays the request to the source's high-interaction cell and records it.
// It returns false without writing anything when the source has no live cell or the cell
// does not answer, so the caller serves the normal low-interaction decoy instead.
func (rt *Router) forwardToCell(w nethttp.ResponseWriter, r *nethttp.Request, c *Captured, reg *registry.Registry) bool {
	route := reg.CellFor(c.SrcIP, time.Now())
	up := cellUpstream(route)
	if up == nil {
		return false
	}
	ctx, cancel := context.WithDeadline(r.Context(), route.ExpiresAt.Time)
	defer cancel()
	target := *up
	target.Path = r.URL.Path
	target.RawQuery = r.URL.RawQuery
	// Reverse proxy by design: scheme and host come from the control plane's cell route
	// (validated by cellUpstream); only the path and query are the client's.
	out, err := nethttp.NewRequestWithContext(ctx, r.Method, target.String(), bytes.NewReader(c.Body)) // #nosec G704 -- fixed cell upstream, see above
	if err != nil {
		return false
	}
	out.Header = r.Header.Clone()
	for _, h := range hopHeaders {
		out.Header.Del(h)
	}
	out.Host = r.Host
	resp, err := cellClient.Do(out) // #nosec G704 -- fixed cell upstream (cellUpstream)
	if err != nil {
		rt.Log.Warn("honeynet cell unreachable, serving the normal decoy", "cell", route.CellID, "err", err)
		return false
	}
	defer resp.Body.Close()
	for k, vs := range resp.Header {
		if isHop(k) {
			continue
		}
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, io.LimitReader(resp.Body, cellResponseMax))

	ev := rt.base(r, c, nil, reg)
	ev.CellID = contract.StrPtr(route.CellID)
	finish(&ev, resp.StatusCode, c.Start)
	rt.Out.Emit(ev)
	return true
}

func isHop(name string) bool {
	for _, h := range hopHeaders {
		if strings.EqualFold(h, name) {
			return true
		}
	}
	return false
}
