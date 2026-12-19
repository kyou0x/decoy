// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

package client

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/decoy/sensors/internal/contract"
	"github.com/decoy/sensors/internal/emit"
)

const tok = "ds_testtoken"

func TestSign(t *testing.T) {
	m := hmac.New(sha256.New, []byte(tok))
	m.Write([]byte("body"))
	if Sign(tok, []byte("body")) != "sha256="+hex.EncodeToString(m.Sum(nil)) {
		t.Fatal("signature mismatch")
	}
}

type fakeAPI struct {
	mu       sync.Mutex
	events   []contract.Event
	failNext int
	hb       int
}

func (f *fakeAPI) handler(t *testing.T) http.Handler {
	mux := http.NewServeMux()
	auth := func(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
		if r.Header.Get("Authorization") != "Bearer "+tok {
			w.WriteHeader(401)
			return nil, false
		}
		b, _ := io.ReadAll(r.Body)
		if r.Method == http.MethodPost && r.Header.Get(contract.SignatureHeader) != Sign(tok, b) {
			t.Errorf("bad signature on %s", r.URL.Path)
			w.WriteHeader(401)
			return nil, false
		}
		return b, true
	}
	mux.HandleFunc(contract.PathConfig, func(w http.ResponseWriter, r *http.Request) {
		if _, ok := auth(w, r); !ok {
			return
		}
		_ = json.NewEncoder(w).Encode(contract.SensorConfig{SensorID: "11111111-1111-1111-1111-111111111111", Kind: "trap", ConfigVersion: "v1", PollIntervalS: 30})
	})
	mux.HandleFunc(contract.PathHeartbeat, func(w http.ResponseWriter, r *http.Request) {
		if _, ok := auth(w, r); !ok {
			return
		}
		f.mu.Lock()
		f.hb++
		f.mu.Unlock()
		_ = json.NewEncoder(w).Encode(contract.HeartbeatResponse{Status: "ok", ConfigVersion: "v1"})
	})
	mux.HandleFunc(contract.PathEvents, func(w http.ResponseWriter, r *http.Request) {
		b, ok := auth(w, r)
		if !ok {
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.failNext > 0 {
			f.failNext--
			w.WriteHeader(503)
			return
		}
		var batch contract.EventBatch
		_ = json.Unmarshal(b, &batch)
		f.events = append(f.events, batch.Events...)
		w.WriteHeader(202)
		_ = json.NewEncoder(w).Encode(contract.IngestAccepted{Accepted: len(batch.Events)})
	})
	return mux
}

func ev() contract.Event {
	return emit.New(contract.ProtocolHTTP, contract.ActionHTTPRequest, contract.EventSource{IP: "192.0.2.1"})
}

func TestClientDeliversWithRetry(t *testing.T) {
	f := &fakeAPI{failNext: 1}
	srv := httptest.NewServer(f.handler(t))
	defer srv.Close()
	c := New(Options{BaseURL: srv.URL, Token: tok, Kind: contract.SensorKindTrap, Version: "t", FlushEvery: 50 * time.Millisecond})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { c.Run(ctx); close(done) }()
	for i := 0; i < 3; i++ {
		c.Emit(ev())
	}
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		f.mu.Lock()
		n := len(f.events)
		f.mu.Unlock()
		if n == 3 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	cancel()
	<-done
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.events) != 3 {
		t.Fatalf("delivered %d events", len(f.events))
	}
	if f.events[0].SensorID != "11111111-1111-1111-1111-111111111111" {
		t.Fatalf("sensor id not stamped: %q", f.events[0].SensorID)
	}
	if f.hb == 0 {
		t.Fatal("no heartbeat")
	}
}

func TestQueueDropsOldest(t *testing.T) {
	c := New(Options{QueueCap: 3})
	for i := 0; i < 5; i++ {
		c.Emit(ev())
	}
	if c.QueueDepth() != 3 || c.Dropped() != 2 {
		t.Fatalf("depth=%d dropped=%d", c.QueueDepth(), c.Dropped())
	}
}
