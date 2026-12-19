// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

package http

import (
	"io"
	"log/slog"
	"net"
	nethttp "net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/decoy/sensors/internal/contract"
	"github.com/decoy/sensors/internal/emit"
	"github.com/decoy/sensors/internal/registry"
)

// closedAddr returns a loopback address nothing listens on (connections are refused).
func closedAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	return addr
}

func cellTrap(t *testing.T, upstream string, expires time.Time) (*httptest.Server, *emit.Recorder) {
	t.Helper()
	cfg := contract.SensorConfig{ConfigVersion: "v1",
		Decoys: []contract.SensorDecoyConfig{
			{DecoyID: "1", CanaryID: "urlc1", Type: contract.DecoyTypeURLCanary, Status: "active", PathPrefix: sp("/c/urlc1")},
		},
		HoneynetRoutes: []contract.HoneynetRoute{{
			CellID: "cell-1", SrcIPs: []string{"127.0.0.1"}, HTTPUpstream: sp(upstream),
			ContainerPrefix: "decoy-hn-k1-", ExpiresAt: contract.Timestamp{Time: expires},
		}},
	}
	h := registry.NewHolder()
	h.Apply(cfg)
	rec := &emit.Recorder{}
	return httptest.NewServer(NewRouter(h, rec, slog.Default())), rec
}

func TestRoutedSourceReachesItsCell(t *testing.T) {
	var gotPath, gotBody string
	cell := httptest.NewServer(nethttp.HandlerFunc(func(w nethttp.ResponseWriter, r *nethttp.Request) {
		b, _ := io.ReadAll(r.Body)
		gotPath, gotBody = r.URL.RequestURI(), string(b)
		w.Header().Set("X-Cell", "web")
		w.WriteHeader(nethttp.StatusTeapot)
		_, _ = w.Write([]byte("inside the cell"))
	}))
	defer cell.Close()
	srv, rec := cellTrap(t, cell.URL, time.Now().Add(time.Hour))
	defer srv.Close()

	code, body := do(t, "POST", srv.URL+"/c/urlc1/tools/ping?host=x", "", nil, "a=1")
	if code != nethttp.StatusTeapot || body != "inside the cell" {
		t.Fatalf("not proxied: %d %q", code, body)
	}
	if gotPath != "/c/urlc1/tools/ping?host=x" || gotBody != "a=1" {
		t.Fatalf("cell saw %q %q", gotPath, gotBody)
	}
	evs := rec.All()
	if len(evs) != 1 || evs[0].CellID == nil || *evs[0].CellID != "cell-1" || evs[0].Response.Status != nethttp.StatusTeapot {
		t.Fatalf("event %+v", evs)
	}
	if evs[0].CanaryID != nil {
		t.Fatal("a proxied request must not count as a decoy hit")
	}
}

func TestMissingCellFallsBackToDecoy(t *testing.T) {
	srv, rec := cellTrap(t, "http://"+closedAddr(t), time.Now().Add(time.Hour))
	defer srv.Close()

	code, _ := do(t, "GET", srv.URL+"/c/urlc1/x", "", nil, "")
	if code != nethttp.StatusOK {
		t.Fatalf("url canary not served after fallback: %d", code)
	}
	evs := rec.All()
	if len(evs) != 1 || evs[0].CellID != nil || evs[0].CanaryID == nil || *evs[0].CanaryID != "urlc1" {
		t.Fatalf("fallback event %+v", evs)
	}
}

func TestExpiredRouteIsNotForwarded(t *testing.T) {
	hit := false
	cell := httptest.NewServer(nethttp.HandlerFunc(func(nethttp.ResponseWriter, *nethttp.Request) { hit = true }))
	defer cell.Close()
	srv, _ := cellTrap(t, cell.URL, time.Now().Add(-time.Second))
	defer srv.Close()

	if code, body := do(t, "GET", srv.URL+"/nothing", "", nil, ""); code != nethttp.StatusNotFound || strings.Contains(body, "cell") {
		t.Fatalf("expected the normal 404, got %d", code)
	}
	if hit {
		t.Fatal("expired cell still received traffic")
	}
}

func TestNonHTTPUpstreamIsRejected(t *testing.T) {
	if cellUpstream(&contract.HoneynetRoute{HTTPUpstream: sp("file:///etc/passwd")}) != nil {
		t.Fatal("only http:// upstreams may be proxied")
	}
}
