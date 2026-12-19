// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

package http

import (
	"bytes"
	"context"
	"crypto/tls"
	"net"
	nethttp "net/http"
	"sort"
	"strings"
	"sync"

	"github.com/decoy/sensors/internal/lure"
)

// Go's net/http stores headers in a map, which loses wire order. The sniffing
// listener keeps the last bytes read from each connection so the handler can
// recover the header names in the order the client sent them (JA4H, header_order).

const sniffCap = 64 << 10

type sniffConn struct {
	net.Conn
	mu  sync.Mutex
	buf []byte
}

func (c *sniffConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.mu.Lock()
		c.buf = append(c.buf, p[:n]...)
		if len(c.buf) > sniffCap {
			c.buf = append([]byte(nil), c.buf[len(c.buf)-sniffCap:]...)
		}
		c.mu.Unlock()
	}
	return n, err
}

// take finds the header block of the request line and drops everything up to
// its end. Returns nil when the block is not in the buffer.
func (c *sniffConn) take(method, uri string) []lure.Header {
	c.mu.Lock()
	defer c.mu.Unlock()
	needle := []byte(method + " " + uri + " HTTP/")
	i := bytes.Index(c.buf, needle)
	if i < 0 {
		return nil
	}
	rest := c.buf[i:]
	end := bytes.Index(rest, []byte("\r\n\r\n"))
	if end < 0 {
		return nil
	}
	block := string(rest[:end])
	c.buf = append([]byte(nil), rest[end+4:]...)
	lines := strings.Split(block, "\r\n")
	var out []lure.Header
	for _, ln := range lines[1:] {
		if name, val, ok := strings.Cut(ln, ":"); ok && name != "" && !strings.ContainsAny(name, " \t") {
			if len(out) < 256 {
				out = append(out, lure.Header{Name: name, Value: strings.TrimSpace(val)})
			}
		}
	}
	return out
}

type sniffListener struct{ net.Listener }

func (l sniffListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &sniffConn{Conn: c}, nil
}

// WrapListener makes accepted connections record request header order. Pair
// with Server.ConnContext = ConnContext.
func WrapListener(l net.Listener) net.Listener { return sniffListener{l} }

type connKey struct{}

type helloKey struct{}

// ConnContext stores the sniffing connection, and for TLS connections terminated here
// the connection that records the ClientHello, in the request context.
func ConnContext(ctx context.Context, c net.Conn) context.Context {
	sc, ok := c.(*sniffConn)
	if !ok {
		return ctx
	}
	ctx = context.WithValue(ctx, connKey{}, sc)
	if tc, ok := sc.Conn.(*tls.Conn); ok {
		if hc, ok := tc.NetConn().(*helloConn); ok {
			ctx = context.WithValue(ctx, helloKey{}, hc)
		}
	}
	return ctx
}

// tlsHello is the ClientHello of the request's connection; nil without TLS termination.
func tlsHello(r *nethttp.Request) *lure.TLSHello {
	if hc, ok := r.Context().Value(helloKey{}).(*helloConn); ok {
		return hc.get()
	}
	return nil
}

// wireHeaders returns headers in wire order, falling back to Host followed by
// the sorted header names when the connection is not sniffed (tests, HTTP/2).
func wireHeaders(r *nethttp.Request) []lure.Header {
	if sc, ok := r.Context().Value(connKey{}).(*sniffConn); ok && r.ProtoMajor == 1 {
		if hs := sc.take(r.Method, r.RequestURI); len(hs) > 0 {
			return hs
		}
	}
	names := make([]string, 0, len(r.Header))
	for k := range r.Header {
		names = append(names, k)
	}
	sort.Strings(names)
	out := []lure.Header{{Name: "Host", Value: r.Host}}
	for _, k := range names {
		for _, v := range r.Header[k] {
			out = append(out, lure.Header{Name: k, Value: v})
		}
	}
	return out
}
