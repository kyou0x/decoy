// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

package http

import (
	"crypto/tls"
	"io"
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/decoy/sensors/internal/emit"
	"github.com/decoy/sensors/internal/registry"
)

func TestTLSTerminationRecordsJA4AndSNI(t *testing.T) {
	cert, generated, err := LoadOrGenerateCert("", "", SplitHosts(" api.trap.localhost, ,127.0.0.1"))
	if err != nil || !generated {
		t.Fatal(err, generated)
	}
	h := registry.NewHolder()
	h.Apply(luredConfig())
	rec := &emit.Recorder{}
	rt := NewRouter(h, rec, slog.Default())
	srv := httptest.NewUnstartedServer(rt)
	srv.Listener = WrapTLS(srv.Listener, TLSConfig(cert))
	srv.Config.ConnContext = ConnContext
	srv.Start()
	defer srv.Close()

	get := func(sni string) string {
		t.Helper()
		conn, err := tls.Dial("tcp", srv.Listener.Addr().String(), &tls.Config{
			ServerName:         sni,
			InsecureSkipVerify: true, //nolint:gosec // self-signed test certificate
			NextProtos:         []string{"h2", "http/1.1"},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_, _ = conn.Write([]byte("GET /openapi.json HTTP/1.1\r\nHost: api.trap.localhost\r\nUser-Agent: agent-sdk/1.2\r\nAccept: */*\r\nConnection: close\r\n\r\n"))
		b, _ := io.ReadAll(conn)
		return string(b)
	}

	body := get("API.trap.localhost")
	if !strings.Contains(body, "https://api.trap.localhost/api/agent-compliance/register") {
		t.Fatalf("lure URLs must use https behind sensor TLS: %s", body)
	}
	fp := lastEvent(rec).Fingerprint
	if fp == nil || fp.JA4 == nil || fp.TLSSNI == nil || fp.JA4H == nil || fp.HeaderOrder == nil {
		t.Fatalf("fingerprint %+v", fp)
	}
	if !strings.HasPrefix(*fp.JA4, "t13d") || !strings.Contains(*fp.JA4, "h2_") || *fp.TLSSNI != "api.trap.localhost" {
		t.Fatalf("ja4=%s sni=%s", *fp.JA4, *fp.TLSSNI)
	}
	if *fp.HeaderOrder != "host,user-agent,accept,connection" {
		t.Fatalf("header order through TLS: %s", *fp.HeaderOrder)
	}

	get("") // no SNI: the client connected to an address
	fp = lastEvent(rec).Fingerprint
	if fp.JA4 == nil || !strings.HasPrefix(*fp.JA4, "t13i") || fp.TLSSNI != nil {
		t.Fatalf("no SNI: ja4=%v sni=%v", fp.JA4, fp.TLSSNI)
	}
}

func TestLoadCertRejectsHalfPair(t *testing.T) {
	if _, _, err := LoadOrGenerateCert("/nonexistent/cert.pem", "", nil); err == nil {
		t.Fatal("a cert path without a key must fail, not fall back to self-signed")
	}
}
